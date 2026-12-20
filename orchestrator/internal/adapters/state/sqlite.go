// SPDX-License-Identifier: MPL-2.0

package state

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

var _ ports.StatePort = (*SQLiteStore)(nil)

const secretEncPrefix = "enc:v1:"

// SQLiteStore implements ports.StatePort using GORM and a pure-Go SQLite driver.
type SQLiteStore struct {
	db     *gorm.DB
	path   string
	encKey []byte
}

type rangeModel struct {
	RangeID         string `gorm:"primaryKey;column:range_id"`
	Name            string `gorm:"not null"`
	Status          string `gorm:"not null"`
	TopologyJSON    string `gorm:"type:text;not null"`
	HandlesJSON     string `gorm:"type:text;not null"`
	CreatedAt       time.Time
	UpdatedAt       time.Time
	MTTDRecords     []mttdRecordModel     `gorm:"foreignKey:RangeID;references:RangeID;constraint:OnDelete:CASCADE"`
	RangeSecrets    *rangeSecretsModel    `gorm:"foreignKey:RangeID;references:RangeID;constraint:OnDelete:CASCADE"`
	ExecutionLogs   []executionLogModel   `gorm:"foreignKey:RangeID;references:RangeID;constraint:OnDelete:CASCADE"`
	AgentHeartbeats []agentHeartbeatModel `gorm:"foreignKey:RangeID;references:RangeID;constraint:OnDelete:CASCADE"`
}

func (rangeModel) TableName() string {
	return "ranges"
}

type mttdRecordModel struct {
	ID               uint   `gorm:"primaryKey;autoIncrement"`
	RangeID          string `gorm:"uniqueIndex:idx_mttd_range_task;not null;column:range_id"`
	TaskID           string `gorm:"uniqueIndex:idx_mttd_range_task;not null;column:task_id"`
	TargetHost       string `gorm:"not null"`
	MitreTechniqueID string `gorm:"not null"`
	CommandHash      string
	StartedAt        time.Time `gorm:"not null"`
	AlertedAt        *time.Time
	TriagedAt        *time.Time
	ContainedAt      *time.Time
}

func (mttdRecordModel) TableName() string {
	return "mttd_records"
}

type rangeSecretsModel struct {
	RangeID              string `gorm:"primaryKey;column:range_id"`
	CACertPEM            []byte `gorm:"type:blob"`
	CAKeyPEM             []byte `gorm:"type:blob"`
	ServerCertPEM        []byte `gorm:"type:blob"`
	ServerKeyPEM         []byte `gorm:"type:blob"`
	WebhookToken         string `gorm:"type:text"`
	SSHPrivateKeyPEM     []byte `gorm:"type:blob"`
	SSHPublicKey         string `gorm:"type:text"`
	WindowsAdminPassword string `gorm:"type:text"`
	UpdatedAt            time.Time
}

func (rangeSecretsModel) TableName() string {
	return "range_secrets"
}

type executionLogModel struct {
	ID        uint      `gorm:"primaryKey;autoIncrement"`
	RangeID   string    `gorm:"index:idx_logs_range_ts;not null;column:range_id"`
	TaskID    string    `gorm:"index;not null;column:task_id"`
	AgentID   string    `gorm:"not null"`
	Stream    string    `gorm:"not null"`
	Chunk     string    `gorm:"type:text;not null"`
	Timestamp time.Time `gorm:"index:idx_logs_range_ts;not null"`
}

func (executionLogModel) TableName() string {
	return "execution_logs"
}

type agentHeartbeatModel struct {
	ID            uint      `gorm:"primaryKey;autoIncrement"`
	RangeID       string    `gorm:"index:idx_hb_range_ts;not null;column:range_id"`
	AgentID       string    `gorm:"index;not null;column:agent_id"`
	CPUPct        float64   `gorm:"not null"`
	MemoryMB      uint64    `gorm:"not null"`
	ActiveWorkers uint32    `gorm:"not null"`
	QueueDepth    uint32    `gorm:"not null"`
	Timestamp     time.Time `gorm:"index:idx_hb_range_ts;not null"`
}

func (agentHeartbeatModel) TableName() string {
	return "agent_heartbeats"
}

// OpenSQLite opens or creates a pure-Go SQLite state database at path and applies schema migrations.
func OpenSQLite(path string) (*SQLiteStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("state: sqlite path must not be empty")
	}

	isMemory := path == ":memory:" || strings.HasPrefix(path, "file::memory:")
	if !isMemory {
		dir := filepath.Dir(path)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return nil, fmt.Errorf("state: create sqlite directory %q: %w", dir, err)
			}
		}
	}

	db, err := gorm.Open(sqlite.Open(path), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return nil, fmt.Errorf("state: open sqlite %q: %w", path, err)
	}

	sqlDB, err := db.DB()
	if err != nil {
		return nil, fmt.Errorf("state: unwrap sql.DB: %w", err)
	}
	// Limit to one open connection to prevent SQLite write-lock contention.
	sqlDB.SetMaxOpenConns(1)

	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
	}
	if !isMemory {
		pragmas = append(pragmas, "PRAGMA journal_mode = WAL;")
	}
	for _, p := range pragmas {
		if err := db.Exec(p).Error; err != nil {
			_ = sqlDB.Close()
			return nil, fmt.Errorf("state: apply %s: %w", p, err)
		}
	}

	if err := db.AutoMigrate(&rangeModel{}, &mttdRecordModel{}, &rangeSecretsModel{}, &executionLogModel{}, &agentHeartbeatModel{}); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("state: auto-migrate schema: %w", err)
	}
	if !isMemory {
		if err := hardenSQLiteFileModes(path); err != nil {
			_ = sqlDB.Close()
			return nil, err
		}
	}

	encKey, err := loadOrCreateSecretsKey(db, path, isMemory)
	if err != nil {
		_ = sqlDB.Close()
		return nil, err
	}

	return &SQLiteStore{
		db:     db,
		path:   path,
		encKey: encKey,
	}, nil
}

// Close closes the underlying SQLite database connection.
func (s *SQLiteStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	sqlDB, err := s.db.DB()
	if err != nil {
		return fmt.Errorf("state: unwrap sql.DB for close: %w", err)
	}
	return sqlDB.Close()
}

// SaveRange creates or updates persisted range metadata, topology, and VM handles.
func (s *SQLiteStore) SaveRange(ctx context.Context, state ports.RangeState) error {
	if strings.TrimSpace(state.RangeID) == "" {
		return fmt.Errorf("state: range_id must not be empty")
	}

	topoBytes, err := json.Marshal(state.Topology)
	if err != nil {
		return fmt.Errorf("state: marshal topology: %w", err)
	}

	handles := state.Handles
	if handles == nil {
		handles = []domain.VMHandle{}
	}
	handlesBytes, err := json.Marshal(handles)
	if err != nil {
		return fmt.Errorf("state: marshal handles: %w", err)
	}

	row := rangeModel{
		RangeID:      state.RangeID,
		Name:         state.Name,
		Status:       state.Status,
		TopologyJSON: string(topoBytes),
		HandlesJSON:  string(handlesBytes),
	}

	err = s.db.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "range_id"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"name",
				"status",
				"topology_json",
				"handles_json",
				"updated_at",
			}),
		}).
		Create(&row).Error
	if err != nil {
		return fmt.Errorf("state: save range %q: %w", state.RangeID, err)
	}
	return hardenSQLiteFileModes(s.path)
}

// GetRange retrieves a deployed range record by rangeID.
func (s *SQLiteStore) GetRange(ctx context.Context, rangeID string) (ports.RangeState, error) {
	var row rangeModel
	err := s.db.WithContext(ctx).First(&row, "range_id = ?", rangeID).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ports.RangeState{}, fmt.Errorf("%w: range %q", ports.ErrNotFound, rangeID)
		}
		return ports.RangeState{}, fmt.Errorf("state: get range %q: %w", rangeID, err)
	}
	return decodeRangeModel(row)
}

// ListRanges returns all persisted ranges ordered by creation time and range ID.
func (s *SQLiteStore) ListRanges(ctx context.Context) ([]ports.RangeState, error) {
	var rows []rangeModel
	err := s.db.WithContext(ctx).
		Order("created_at ASC, range_id ASC").
		Find(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("state: list ranges: %w", err)
	}

	out := make([]ports.RangeState, 0, len(rows))
	for _, row := range rows {
		st, err := decodeRangeModel(row)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, nil
}

// DeleteRange removes a range record and its associated secrets, logs, and MTTD records in a transaction.
func (s *SQLiteStore) DeleteRange(ctx context.Context, rangeID string) error {
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("range_id = ?", rangeID).Delete(&agentHeartbeatModel{}).Error; err != nil {
			return fmt.Errorf("state: delete agent heartbeats for range %q: %w", rangeID, err)
		}
		if err := tx.Where("range_id = ?", rangeID).Delete(&executionLogModel{}).Error; err != nil {
			return fmt.Errorf("state: delete execution logs for range %q: %w", rangeID, err)
		}
		if err := tx.Where("range_id = ?", rangeID).Delete(&rangeSecretsModel{}).Error; err != nil {
			return fmt.Errorf("state: delete secrets for range %q: %w", rangeID, err)
		}
		if err := tx.Where("range_id = ?", rangeID).Delete(&mttdRecordModel{}).Error; err != nil {
			return fmt.Errorf("state: delete mttd records for range %q: %w", rangeID, err)
		}
		res := tx.Where("range_id = ?", rangeID).Delete(&rangeModel{})
		if res.Error != nil {
			return fmt.Errorf("state: delete range %q: %w", rangeID, res.Error)
		}
		if res.RowsAffected == 0 {
			return fmt.Errorf("%w: range %q", ports.ErrNotFound, rangeID)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return hardenSQLiteFileModes(s.path)
}

// SaveRangeSecrets persists per-range ephemeral PKI, webhook token, and provisioning credentials.
func (s *SQLiteStore) SaveRangeSecrets(ctx context.Context, secrets domain.RangeSecrets) error {
	if strings.TrimSpace(secrets.RangeID) == "" {
		return fmt.Errorf("state: secrets range_id must not be empty")
	}

	caKeyEnc, err := encryptBytes(s.encKey, secrets.CAKeyPEM)
	if err != nil {
		return fmt.Errorf("state: encrypt ca_key_pem: %w", err)
	}
	srvKeyEnc, err := encryptBytes(s.encKey, secrets.ServerKeyPEM)
	if err != nil {
		return fmt.Errorf("state: encrypt server_key_pem: %w", err)
	}
	sshPrivEnc, err := encryptBytes(s.encKey, secrets.SSHPrivateKeyPEM)
	if err != nil {
		return fmt.Errorf("state: encrypt ssh_private_key_pem: %w", err)
	}
	webhookTokEnc, err := encryptString(s.encKey, secrets.WebhookToken)
	if err != nil {
		return fmt.Errorf("state: encrypt webhook_token: %w", err)
	}
	winPassEnc, err := encryptString(s.encKey, secrets.WindowsAdminPassword)
	if err != nil {
		return fmt.Errorf("state: encrypt windows_admin_password: %w", err)
	}

	row := rangeSecretsModel{
		RangeID:              secrets.RangeID,
		CACertPEM:            append([]byte(nil), secrets.CACertPEM...),
		CAKeyPEM:             caKeyEnc,
		ServerCertPEM:        append([]byte(nil), secrets.ServerCertPEM...),
		ServerKeyPEM:         srvKeyEnc,
		WebhookToken:         webhookTokEnc,
		SSHPrivateKeyPEM:     sshPrivEnc,
		SSHPublicKey:         secrets.SSHPublicKey,
		WindowsAdminPassword: winPassEnc,
	}
	err = s.db.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "range_id"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"ca_cert_pem",
				"ca_key_pem",
				"server_cert_pem",
				"server_key_pem",
				"webhook_token",
				"ssh_private_key_pem",
				"ssh_public_key",
				"windows_admin_password",
				"updated_at",
			}),
		}).
		Create(&row).Error
	if err != nil {
		return fmt.Errorf("state: save secrets for range %q: %w", secrets.RangeID, err)
	}
	return hardenSQLiteFileModes(s.path)
}

// GetRangeSecrets retrieves persisted PKI and credential material for rangeID.
func (s *SQLiteStore) GetRangeSecrets(ctx context.Context, rangeID string) (domain.RangeSecrets, error) {
	var row rangeSecretsModel
	err := s.db.WithContext(ctx).First(&row, "range_id = ?", rangeID).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return domain.RangeSecrets{}, fmt.Errorf("%w: secrets for range %q", ports.ErrNotFound, rangeID)
		}
		return domain.RangeSecrets{}, fmt.Errorf("state: get secrets for range %q: %w", rangeID, err)
	}

	caKey, err := decryptBytes(s.encKey, row.CAKeyPEM)
	if err != nil {
		return domain.RangeSecrets{}, fmt.Errorf("state: decrypt ca_key_pem for %q: %w", rangeID, err)
	}
	srvKey, err := decryptBytes(s.encKey, row.ServerKeyPEM)
	if err != nil {
		return domain.RangeSecrets{}, fmt.Errorf("state: decrypt server_key_pem for %q: %w", rangeID, err)
	}
	sshPriv, err := decryptBytes(s.encKey, row.SSHPrivateKeyPEM)
	if err != nil {
		return domain.RangeSecrets{}, fmt.Errorf("state: decrypt ssh_private_key_pem for %q: %w", rangeID, err)
	}
	webhookTok, err := decryptString(s.encKey, row.WebhookToken)
	if err != nil {
		return domain.RangeSecrets{}, fmt.Errorf("state: decrypt webhook_token for %q: %w", rangeID, err)
	}
	winPass, err := decryptString(s.encKey, row.WindowsAdminPassword)
	if err != nil {
		return domain.RangeSecrets{}, fmt.Errorf("state: decrypt windows_admin_password for %q: %w", rangeID, err)
	}

	return domain.RangeSecrets{
		RangeID:              row.RangeID,
		CACertPEM:            append([]byte(nil), row.CACertPEM...),
		CAKeyPEM:             caKey,
		ServerCertPEM:        append([]byte(nil), row.ServerCertPEM...),
		ServerKeyPEM:         srvKey,
		WebhookToken:         webhookTok,
		SSHPrivateKeyPEM:     sshPriv,
		SSHPublicKey:         row.SSHPublicKey,
		WindowsAdminPassword: winPass,
	}, nil
}

// RecordExecutionLog appends a streamed task output or lifecycle log line for a range.
func (s *SQLiteStore) RecordExecutionLog(ctx context.Context, entry domain.ExecutionLog) error {
	if strings.TrimSpace(entry.RangeID) == "" {
		return fmt.Errorf("state: execution log range_id must not be empty")
	}
	ts := entry.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	row := executionLogModel{
		RangeID:   entry.RangeID,
		TaskID:    entry.TaskID,
		AgentID:   entry.AgentID,
		Stream:    entry.Stream,
		Chunk:     entry.Chunk,
		Timestamp: ts,
	}
	if err := s.db.WithContext(ctx).Create(&row).Error; err != nil {
		return fmt.Errorf("state: record execution log for range %q: %w", entry.RangeID, err)
	}
	return hardenSQLiteFileModes(s.path)
}

// ListExecutionLogs returns recent execution logs for rangeID ordered chronologically.
func (s *SQLiteStore) ListExecutionLogs(ctx context.Context, rangeID string, limit int) ([]domain.ExecutionLog, error) {
	q := s.db.WithContext(ctx).Where("range_id = ?", rangeID)
	var rows []executionLogModel
	if limit > 0 {
		if err := q.Order("timestamp DESC, id DESC").Limit(limit).Find(&rows).Error; err != nil {
			return nil, fmt.Errorf("state: list execution logs for range %q: %w", rangeID, err)
		}
		for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
			rows[i], rows[j] = rows[j], rows[i]
		}
	} else {
		if err := q.Order("timestamp ASC, id ASC").Find(&rows).Error; err != nil {
			return nil, fmt.Errorf("state: list execution logs for range %q: %w", rangeID, err)
		}
	}
	out := make([]domain.ExecutionLog, 0, len(rows))
	for _, r := range rows {
		out = append(out, domain.ExecutionLog{
			RangeID:   r.RangeID,
			TaskID:    r.TaskID,
			AgentID:   r.AgentID,
			Stream:    r.Stream,
			Chunk:     r.Chunk,
			Timestamp: r.Timestamp.UTC(),
		})
	}
	return out, nil
}

// RecordAgentHeartbeat persists a meteor-bot resource and worker telemetry sample for a range.
func (s *SQLiteStore) RecordAgentHeartbeat(ctx context.Context, hb domain.AgentHeartbeat) error {
	if strings.TrimSpace(hb.RangeID) == "" {
		return fmt.Errorf("state: heartbeat range_id must not be empty")
	}
	if strings.TrimSpace(hb.AgentID) == "" {
		return fmt.Errorf("state: heartbeat agent_id must not be empty")
	}
	ts := hb.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	row := agentHeartbeatModel{
		RangeID:       hb.RangeID,
		AgentID:       hb.AgentID,
		CPUPct:        hb.CPUPct,
		MemoryMB:      hb.MemoryMB,
		ActiveWorkers: hb.ActiveWorkers,
		QueueDepth:    hb.QueueDepth,
		Timestamp:     ts,
	}
	if err := s.db.WithContext(ctx).Create(&row).Error; err != nil {
		return fmt.Errorf("state: record agent heartbeat for range %q: %w", hb.RangeID, err)
	}
	return hardenSQLiteFileModes(s.path)
}

// ListAgentHeartbeats returns recent agent heartbeats for rangeID ordered chronologically.
func (s *SQLiteStore) ListAgentHeartbeats(ctx context.Context, rangeID string, limit int) ([]domain.AgentHeartbeat, error) {
	q := s.db.WithContext(ctx).Where("range_id = ?", rangeID)
	var rows []agentHeartbeatModel
	if limit > 0 {
		if err := q.Order("timestamp DESC, id DESC").Limit(limit).Find(&rows).Error; err != nil {
			return nil, fmt.Errorf("state: list agent heartbeats for range %q: %w", rangeID, err)
		}
		for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
			rows[i], rows[j] = rows[j], rows[i]
		}
	} else {
		if err := q.Order("timestamp ASC, id ASC").Find(&rows).Error; err != nil {
			return nil, fmt.Errorf("state: list agent heartbeats for range %q: %w", rangeID, err)
		}
	}
	out := make([]domain.AgentHeartbeat, 0, len(rows))
	for _, r := range rows {
		out = append(out, domain.AgentHeartbeat{
			RangeID:       r.RangeID,
			AgentID:       r.AgentID,
			CPUPct:        r.CPUPct,
			MemoryMB:      r.MemoryMB,
			ActiveWorkers: r.ActiveWorkers,
			QueueDepth:    r.QueueDepth,
			Timestamp:     r.Timestamp.UTC(),
		})
	}
	return out, nil
}

// RecordMTTD upserts a correlated attack-to-detection timing record keyed by (range_id, task_id).
func (s *SQLiteStore) RecordMTTD(ctx context.Context, record domain.MTTDRecord) error {
	if strings.TrimSpace(record.RangeID) == "" {
		return fmt.Errorf("state: mttd range_id must not be empty")
	}
	if strings.TrimSpace(record.TaskID) == "" {
		return fmt.Errorf("state: mttd task_id must not be empty")
	}

	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var existing mttdRecordModel
		err := tx.Where("range_id = ? AND task_id = ?", record.RangeID, record.TaskID).First(&existing).Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return fmt.Errorf("state: lookup mttd for range %q task %q: %w", record.RangeID, record.TaskID, err)
		}

		if errors.Is(err, gorm.ErrRecordNotFound) {
			row := mttdRecordModel{
				RangeID:          record.RangeID,
				TaskID:           record.TaskID,
				TargetHost:       record.TargetHost,
				MitreTechniqueID: record.MitreTechniqueID,
				CommandHash:      record.CommandHash,
				StartedAt:        record.StartedAt.UTC(),
				AlertedAt:        normalizeUTCPtr(record.AlertedAt),
				TriagedAt:        normalizeUTCPtr(record.TriagedAt),
				ContainedAt:      normalizeUTCPtr(record.ContainedAt),
			}
			if err := tx.Create(&row).Error; err != nil {
				return fmt.Errorf("state: record mttd for range %q: %w", record.RangeID, err)
			}
			return nil
		}

		updates := map[string]any{
			"target_host":        record.TargetHost,
			"mitre_technique_id": record.MitreTechniqueID,
			"command_hash":       record.CommandHash,
			"started_at":         record.StartedAt.UTC(),
			"alerted_at":         normalizeUTCPtr(record.AlertedAt),
			"triaged_at":         normalizeUTCPtr(record.TriagedAt),
			"contained_at":       normalizeUTCPtr(record.ContainedAt),
		}
		if err := tx.Model(&existing).Updates(updates).Error; err != nil {
			return fmt.Errorf("state: update mttd for range %q task %q: %w", record.RangeID, record.TaskID, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return hardenSQLiteFileModes(s.path)
}

// ListMTTD returns all MTTD records for a given rangeID ordered by start time.
func (s *SQLiteStore) ListMTTD(ctx context.Context, rangeID string) ([]domain.MTTDRecord, error) {
	var rows []mttdRecordModel
	err := s.db.WithContext(ctx).
		Where("range_id = ?", rangeID).
		Order("started_at ASC, id ASC").
		Find(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("state: list mttd for range %q: %w", rangeID, err)
	}

	out := make([]domain.MTTDRecord, 0, len(rows))
	for _, row := range rows {
		out = append(out, domain.MTTDRecord{
			RangeID:          row.RangeID,
			TaskID:           row.TaskID,
			TargetHost:       row.TargetHost,
			MitreTechniqueID: row.MitreTechniqueID,
			CommandHash:      row.CommandHash,
			StartedAt:        row.StartedAt.UTC(),
			AlertedAt:        normalizeUTCPtr(row.AlertedAt),
			TriagedAt:        normalizeUTCPtr(row.TriagedAt),
			ContainedAt:      normalizeUTCPtr(row.ContainedAt),
		})
	}
	return out, nil
}

func decodeRangeModel(row rangeModel) (ports.RangeState, error) {
	var topo domain.Topology
	if err := json.Unmarshal([]byte(row.TopologyJSON), &topo); err != nil {
		return ports.RangeState{}, fmt.Errorf("state: unmarshal topology for range %q: %w", row.RangeID, err)
	}
	var handles []domain.VMHandle
	if err := json.Unmarshal([]byte(row.HandlesJSON), &handles); err != nil {
		return ports.RangeState{}, fmt.Errorf("state: unmarshal handles for range %q: %w", row.RangeID, err)
	}
	return ports.RangeState{
		RangeID:  row.RangeID,
		Name:     row.Name,
		Status:   row.Status,
		Topology: topo,
		Handles:  handles,
	}, nil
}

func normalizeUTCPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func hardenSQLiteFileModes(path string) error {
	if path == "" || path == ":memory:" || strings.HasPrefix(path, "file::memory:") {
		return nil
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if _, err := os.Stat(p); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("state: stat %q: %w", p, err)
		}
		if err := os.Chmod(p, 0o600); err != nil {
			return fmt.Errorf("state: chmod %q: %w", p, err)
		}
	}
	return nil
}

func encryptBytes(key, plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nonce, nonce, plain, nil)
	out := make([]byte, len(secretEncPrefix)+len(sealed))
	copy(out, secretEncPrefix)
	copy(out[len(secretEncPrefix):], sealed)
	return out, nil
}

func decryptBytes(key, stored []byte) ([]byte, error) {
	if len(stored) == 0 {
		return nil, nil
	}
	prefix := []byte(secretEncPrefix)
	if !bytes.HasPrefix(stored, prefix) {
		return append([]byte(nil), stored...), nil
	}
	payload := stored[len(prefix):]
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(payload) < gcm.NonceSize() {
		return nil, fmt.Errorf("ciphertext too short")
	}
	nonce, ciphertext := payload[:gcm.NonceSize()], payload[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

func encryptString(key []byte, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	enc, err := encryptBytes(key, []byte(plain))
	if err != nil {
		return "", err
	}
	sealed := enc[len(secretEncPrefix):]
	return secretEncPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

func decryptString(key []byte, stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if !strings.HasPrefix(stored, secretEncPrefix) {
		return stored, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, secretEncPrefix))
	if err != nil {
		return "", fmt.Errorf("decode encrypted string: %w", err)
	}
	combined := make([]byte, len(secretEncPrefix)+len(raw))
	copy(combined, secretEncPrefix)
	copy(combined[len(secretEncPrefix):], raw)
	plain, err := decryptBytes(key, combined)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}
