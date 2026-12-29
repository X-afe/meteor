// SPDX-License-Identifier: MPL-2.0

package state

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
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
	*gormStore
	db     *gorm.DB
	path   string
	encKey []byte
}

// gormStore holds dialect-neutral GORM persistence shared by SQLiteStore and PostgresStore.
type gormStore struct {
	db         *gorm.DB
	encKey     []byte
	mode       string
	afterWrite func() error
}

type rangeModel struct {
	RangeID          string `gorm:"primaryKey;column:range_id"`
	Name             string `gorm:"not null"`
	Status           string `gorm:"not null"`
	OwnerID          string `gorm:"index;column:owner_id"`
	OrchestratorAddr string `gorm:"column:orchestrator_addr"`
	OrchestratorBind string `gorm:"column:orchestrator_bind"`
	TopologyJSON     string `gorm:"type:text;not null"`
	HandlesJSON      string `gorm:"type:text;not null"`
	CreatedAt        time.Time
	UpdatedAt        time.Time
	MTTDRecords      []mttdRecordModel     `gorm:"foreignKey:RangeID;references:RangeID;constraint:OnDelete:CASCADE"`
	RangeSecrets     *rangeSecretsModel    `gorm:"foreignKey:RangeID;references:RangeID;constraint:OnDelete:CASCADE"`
	ExecutionLogs    []executionLogModel   `gorm:"foreignKey:RangeID;references:RangeID;constraint:OnDelete:CASCADE"`
	AgentHeartbeats  []agentHeartbeatModel `gorm:"foreignKey:RangeID;references:RangeID;constraint:OnDelete:CASCADE"`
}

func (rangeModel) TableName() string {
	return "ranges"
}

type mttdRecordModel struct {
	ID                 uint   `gorm:"primaryKey;autoIncrement"`
	RangeID            string `gorm:"uniqueIndex:idx_mttd_range_task;not null;column:range_id"`
	TaskID             string `gorm:"uniqueIndex:idx_mttd_range_task;not null;column:task_id"`
	TargetHost         string `gorm:"not null"`
	MitreTechniqueID   string `gorm:"not null"`
	CommandHash        string
	StartedAt          time.Time `gorm:"not null"`
	AlertedAt          *time.Time
	TriagedAt          *time.Time
	MTTTSec            float64 `gorm:"column:mttt_sec"`
	TriageAnalyst      string  `gorm:"column:triage_analyst"`
	TriageNotes        string  `gorm:"type:text;column:triage_notes"`
	ContainedAt        *time.Time
	MTTCSec            float64 `gorm:"column:mttc_sec"`
	ContainmentAnalyst string  `gorm:"column:containment_analyst"`
	ContainmentAction  string  `gorm:"type:text;column:containment_action"`
	SIEMProvider       string  `gorm:"column:siem_provider"`
}

func (mttdRecordModel) TableName() string {
	return "mttd_records"
}

type rangeSecretsModel struct {
	RangeID              string `gorm:"primaryKey;column:range_id"`
	CACertPEM            []byte
	CAKeyPEM             []byte
	ServerCertPEM        []byte
	ServerKeyPEM         []byte
	WebhookToken         string `gorm:"type:text"`
	SSHPrivateKeyPEM     []byte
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

type userModel struct {
	ID        string `gorm:"primaryKey;column:id"`
	Username  string `gorm:"uniqueIndex;not null;column:username"`
	Role      string `gorm:"not null;column:role"`
	Disabled  bool   `gorm:"not null;default:false;column:disabled"`
	CreatedAt time.Time
	UpdatedAt time.Time
	Tokens    []apiTokenModel `gorm:"foreignKey:UserID;references:ID;constraint:OnDelete:CASCADE"`
}

func (userModel) TableName() string {
	return "users"
}

type apiTokenModel struct {
	ID         string `gorm:"primaryKey;column:id"`
	UserID     string `gorm:"index;not null;column:user_id"`
	Label      string `gorm:"column:label"`
	TokenHash  string `gorm:"uniqueIndex;not null;column:token_hash"`
	Role       string `gorm:"not null;column:role"`
	ExpiresAt  *time.Time
	RevokedAt  *time.Time
	LastUsedAt *time.Time
	CreatedAt  time.Time
}

func (apiTokenModel) TableName() string {
	return "api_tokens"
}

func autoMigrateAll(db *gorm.DB) error {
	return db.AutoMigrate(
		&rangeModel{},
		&mttdRecordModel{},
		&rangeSecretsModel{},
		&executionLogModel{},
		&agentHeartbeatModel{},
		&userModel{},
		&apiTokenModel{},
	)
}

// OpenSQLite opens or creates a pure-Go SQLite state database at path and applies schema migrations.
func OpenSQLite(path string) (*SQLiteStore, error) {
	return OpenSQLiteWithKeyPath(path, "")
}

// OpenSQLiteWithKeyPath opens a pure-Go SQLite state database using an optional explicit 32-byte key file path.
func OpenSQLiteWithKeyPath(path, keyPath string) (*SQLiteStore, error) {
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

	if err := autoMigrateAll(db); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("state: auto-migrate schema: %w", err)
	}
	if !isMemory {
		if err := hardenSQLiteFileModes(path); err != nil {
			_ = sqlDB.Close()
			return nil, err
		}
	}

	var encKey []byte
	if strings.TrimSpace(keyPath) != "" {
		encKey, err = loadOrCreateExplicitKeyFile(keyPath)
	} else {
		encKey, err = loadOrCreateSecretsKey(db, path, isMemory)
	}
	if err != nil {
		_ = sqlDB.Close()
		return nil, err
	}

	gs := &gormStore{
		db:     db,
		encKey: encKey,
		mode:   "sqlite",
		afterWrite: func() error {
			return hardenSQLiteFileModes(path)
		},
	}

	return &SQLiteStore{
		gormStore: gs,
		db:        db,
		path:      path,
		encKey:    encKey,
	}, nil
}

// Mode returns the storage backend mode identifier ("sqlite").
func (s *SQLiteStore) Mode() string {
	return "sqlite"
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

func (s *gormStore) postWrite() error {
	if s.afterWrite != nil {
		return s.afterWrite()
	}
	return nil
}

// SaveRange creates or updates persisted range metadata, owner, topology, and VM handles.
func (s *gormStore) SaveRange(ctx context.Context, state ports.RangeState) error {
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
		RangeID:          state.RangeID,
		Name:             state.Name,
		Status:           state.Status,
		OwnerID:          strings.TrimSpace(state.OwnerID),
		OrchestratorAddr: strings.TrimSpace(state.OrchestratorAddr),
		OrchestratorBind: strings.TrimSpace(state.OrchestratorBind),
		TopologyJSON:     string(topoBytes),
		HandlesJSON:      string(handlesBytes),
	}

	err = s.db.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "range_id"}},
			DoUpdates: clause.AssignmentColumns([]string{
				"name",
				"status",
				"owner_id",
				"orchestrator_addr",
				"orchestrator_bind",
				"topology_json",
				"handles_json",
				"updated_at",
			}),
		}).
		Create(&row).Error
	if err != nil {
		return fmt.Errorf("state: save range %q: %w", state.RangeID, err)
	}
	return s.postWrite()
}

// GetRange retrieves a deployed range record by rangeID.
func (s *gormStore) GetRange(ctx context.Context, rangeID string) (ports.RangeState, error) {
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
func (s *gormStore) ListRanges(ctx context.Context) ([]ports.RangeState, error) {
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

// ListRangesByOwner returns all persisted ranges owned by ownerID ordered by creation time and range ID.
func (s *gormStore) ListRangesByOwner(ctx context.Context, ownerID string) ([]domain.RangeRecord, error) {
	var rows []rangeModel
	err := s.db.WithContext(ctx).
		Where("owner_id = ?", strings.TrimSpace(ownerID)).
		Order("created_at ASC, range_id ASC").
		Find(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("state: list ranges for owner %q: %w", ownerID, err)
	}

	out := make([]domain.RangeRecord, 0, len(rows))
	for _, row := range rows {
		st, err := decodeRangeModel(row)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, nil
}

// SetRangeOwner updates owner_id on an existing persisted range without overwriting other fields.
func (s *gormStore) SetRangeOwner(ctx context.Context, rangeID, ownerID string) (ports.RangeState, error) {
	rangeID = strings.TrimSpace(rangeID)
	if rangeID == "" {
		return ports.RangeState{}, fmt.Errorf("state: rangeID must not be empty")
	}
	ownerID = strings.TrimSpace(ownerID)

	var updated ports.RangeState
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var row rangeModel
		if err := tx.First(&row, "range_id = ?", rangeID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return fmt.Errorf("%w: range %q", ports.ErrNotFound, rangeID)
			}
			return fmt.Errorf("state: lookup range %q: %w", rangeID, err)
		}
		now := time.Now().UTC()
		if err := tx.Model(&row).Updates(map[string]any{
			"owner_id":   ownerID,
			"updated_at": now,
		}).Error; err != nil {
			return fmt.Errorf("state: update owner for range %q: %w", rangeID, err)
		}
		row.OwnerID = ownerID
		row.UpdatedAt = now
		st, err := decodeRangeModel(row)
		if err != nil {
			return err
		}
		updated = st
		return nil
	})
	if err != nil {
		return ports.RangeState{}, err
	}
	if err := s.postWrite(); err != nil {
		return ports.RangeState{}, err
	}
	return updated, nil
}

// DeleteRange removes a range record and its associated secrets, logs, heartbeats, and MTTD records in a transaction.
func (s *gormStore) DeleteRange(ctx context.Context, rangeID string) error {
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
	return s.postWrite()
}

// SaveRangeSecrets persists per-range ephemeral PKI, webhook token, and provisioning credentials.
func (s *gormStore) SaveRangeSecrets(ctx context.Context, secrets domain.RangeSecrets) error {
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
	return s.postWrite()
}

// GetRangeSecrets retrieves persisted PKI and credential material for rangeID.
func (s *gormStore) GetRangeSecrets(ctx context.Context, rangeID string) (domain.RangeSecrets, error) {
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
func (s *gormStore) RecordExecutionLog(ctx context.Context, entry domain.ExecutionLog) error {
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
	return s.postWrite()
}

// ListExecutionLogs returns recent execution logs for rangeID ordered chronologically.
func (s *gormStore) ListExecutionLogs(ctx context.Context, rangeID string, limit int) ([]domain.ExecutionLog, error) {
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
func (s *gormStore) RecordAgentHeartbeat(ctx context.Context, hb domain.AgentHeartbeat) error {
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
	return s.postWrite()
}

// ListAgentHeartbeats returns recent agent heartbeats for rangeID ordered chronologically.
func (s *gormStore) ListAgentHeartbeats(ctx context.Context, rangeID string, limit int) ([]domain.AgentHeartbeat, error) {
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
func (s *gormStore) RecordMTTD(ctx context.Context, record domain.MTTDRecord) error {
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
				RangeID:            record.RangeID,
				TaskID:             record.TaskID,
				TargetHost:         record.TargetHost,
				MitreTechniqueID:   record.MitreTechniqueID,
				CommandHash:        record.CommandHash,
				StartedAt:          record.StartedAt.UTC(),
				AlertedAt:          normalizeUTCPtr(record.AlertedAt),
				TriagedAt:          normalizeUTCPtr(record.TriagedAt),
				MTTTSec:            record.MTTTSec,
				TriageAnalyst:      record.TriageAnalyst,
				TriageNotes:        record.TriageNotes,
				ContainedAt:        normalizeUTCPtr(record.ContainedAt),
				MTTCSec:            record.MTTCSec,
				ContainmentAnalyst: record.ContainmentAnalyst,
				ContainmentAction:  record.ContainmentAction,
				SIEMProvider:       record.SIEMProvider,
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
		}
		if record.AlertedAt != nil {
			updates["alerted_at"] = normalizeUTCPtr(record.AlertedAt)
		}
		if record.TriagedAt != nil {
			updates["triaged_at"] = normalizeUTCPtr(record.TriagedAt)
		}
		if record.MTTTSec > 0 {
			updates["mttt_sec"] = record.MTTTSec
		}
		if strings.TrimSpace(record.TriageAnalyst) != "" {
			updates["triage_analyst"] = record.TriageAnalyst
		}
		if strings.TrimSpace(record.TriageNotes) != "" {
			updates["triage_notes"] = record.TriageNotes
		}
		if record.ContainedAt != nil {
			updates["contained_at"] = normalizeUTCPtr(record.ContainedAt)
		}
		if record.MTTCSec > 0 {
			updates["mttc_sec"] = record.MTTCSec
		}
		if strings.TrimSpace(record.ContainmentAnalyst) != "" {
			updates["containment_analyst"] = record.ContainmentAnalyst
		}
		if strings.TrimSpace(record.ContainmentAction) != "" {
			updates["containment_action"] = record.ContainmentAction
		}
		if strings.TrimSpace(record.SIEMProvider) != "" {
			updates["siem_provider"] = record.SIEMProvider
		}
		if err := tx.Model(&existing).Updates(updates).Error; err != nil {
			return fmt.Errorf("state: update mttd for range %q task %q: %w", record.RangeID, record.TaskID, err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return s.postWrite()
}

// ListMTTD returns all MTTD records for a given rangeID ordered by start time.
func (s *gormStore) ListMTTD(ctx context.Context, rangeID string) ([]domain.MTTDRecord, error) {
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
		out = append(out, decodeMTTDModel(row))
	}
	return out, nil
}

// RecordTriage records Purple Team analyst triage timing and notes on an existing MTTD record.
func (s *gormStore) RecordTriage(
	ctx context.Context,
	rangeID, taskID, analyst, notes string,
	triagedAt time.Time,
) (*domain.MTTDRecord, error) {
	rangeID = strings.TrimSpace(rangeID)
	taskID = strings.TrimSpace(taskID)
	analyst = strings.TrimSpace(analyst)
	notes = strings.TrimSpace(notes)
	if rangeID == "" || taskID == "" {
		return nil, fmt.Errorf("state: triage range_id and task_id must not be empty")
	}
	if analyst == "" {
		return nil, fmt.Errorf("state: triage analyst must not be empty")
	}
	ts := triagedAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	var updated domain.MTTDRecord
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var row mttdRecordModel
		err := tx.Where("range_id = ? AND task_id = ?", rangeID, taskID).First(&row).Error
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return fmt.Errorf("%w: mttd record %s/%s", ports.ErrNotFound, rangeID, taskID)
			}
			return fmt.Errorf("state: lookup mttd for triage %s/%s: %w", rangeID, taskID, err)
		}

		baseline := row.StartedAt.UTC()
		if row.AlertedAt != nil {
			baseline = row.AlertedAt.UTC()
		}
		mtttSec := ts.Sub(baseline).Seconds()
		if mtttSec < 0 {
			mtttSec = 0
		}

		updates := map[string]any{
			"triaged_at":     &ts,
			"mttt_sec":       mtttSec,
			"triage_analyst": analyst,
			"triage_notes":   notes,
		}
		if err := tx.Model(&row).Updates(updates).Error; err != nil {
			return fmt.Errorf("state: record triage for %s/%s: %w", rangeID, taskID, err)
		}
		row.TriagedAt = &ts
		row.MTTTSec = mtttSec
		row.TriageAnalyst = analyst
		row.TriageNotes = notes
		updated = decodeMTTDModel(row)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := s.postWrite(); err != nil {
		return nil, err
	}
	return &updated, nil
}

// RecordContainment records Purple Team containment timing and action on an existing MTTD record.
func (s *gormStore) RecordContainment(
	ctx context.Context,
	rangeID, taskID, analyst, action string,
	containedAt time.Time,
) (*domain.MTTDRecord, error) {
	rangeID = strings.TrimSpace(rangeID)
	taskID = strings.TrimSpace(taskID)
	analyst = strings.TrimSpace(analyst)
	action = strings.TrimSpace(action)
	if rangeID == "" || taskID == "" {
		return nil, fmt.Errorf("state: containment range_id and task_id must not be empty")
	}
	if action == "" {
		return nil, fmt.Errorf("state: containment action must not be empty")
	}
	ts := containedAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	var updated domain.MTTDRecord
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var row mttdRecordModel
		err := tx.Where("range_id = ? AND task_id = ?", rangeID, taskID).First(&row).Error
		if err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return fmt.Errorf("%w: mttd record %s/%s", ports.ErrNotFound, rangeID, taskID)
			}
			return fmt.Errorf("state: lookup mttd for containment %s/%s: %w", rangeID, taskID, err)
		}

		baseline := row.StartedAt.UTC()
		if row.AlertedAt != nil {
			baseline = row.AlertedAt.UTC()
		}
		mttcSec := ts.Sub(baseline).Seconds()
		if mttcSec < 0 {
			mttcSec = 0
		}

		updates := map[string]any{
			"contained_at":        &ts,
			"mttc_sec":            mttcSec,
			"containment_analyst": analyst,
			"containment_action":  action,
		}
		if err := tx.Model(&row).Updates(updates).Error; err != nil {
			return fmt.Errorf("state: record containment for %s/%s: %w", rangeID, taskID, err)
		}
		row.ContainedAt = &ts
		row.MTTCSec = mttcSec
		row.ContainmentAnalyst = analyst
		row.ContainmentAction = action
		updated = decodeMTTDModel(row)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := s.postWrite(); err != nil {
		return nil, err
	}
	return &updated, nil
}

// UpsertUser creates or updates a multi-user RBAC account keyed by username.
func (s *gormStore) UpsertUser(ctx context.Context, user *domain.UserRecord) error {
	if user == nil {
		return fmt.Errorf("state: user must not be nil")
	}
	username := strings.TrimSpace(user.Username)
	if username == "" {
		return fmt.Errorf("state: username must not be empty")
	}
	if !user.Role.Valid() {
		return fmt.Errorf("state: invalid user role %q", user.Role)
	}

	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var existing userModel
		err := tx.Where("username = ?", username).First(&existing).Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return fmt.Errorf("state: lookup user %q: %w", username, err)
		}

		now := time.Now().UTC()
		if errors.Is(err, gorm.ErrRecordNotFound) {
			id := strings.TrimSpace(user.ID)
			if id == "" {
				var genErr error
				id, genErr = randomPrefixedID("usr")
				if genErr != nil {
					return genErr
				}
			}
			row := userModel{
				ID:        id,
				Username:  username,
				Role:      string(user.Role),
				Disabled:  user.Disabled,
				CreatedAt: now,
				UpdatedAt: now,
			}
			if err := tx.Create(&row).Error; err != nil {
				return fmt.Errorf("state: create user %q: %w", username, err)
			}
			user.ID = row.ID
			user.Username = row.Username
			user.CreatedAt = row.CreatedAt.UTC()
			user.UpdatedAt = row.UpdatedAt.UTC()
			return nil
		}

		updates := map[string]any{
			"role":       string(user.Role),
			"disabled":   user.Disabled,
			"updated_at": now,
		}
		if err := tx.Model(&existing).Updates(updates).Error; err != nil {
			return fmt.Errorf("state: update user %q: %w", username, err)
		}
		user.ID = existing.ID
		user.Username = existing.Username
		user.CreatedAt = existing.CreatedAt.UTC()
		user.UpdatedAt = now
		return nil
	})
	if err != nil {
		return err
	}
	return s.postWrite()
}

// GetUserByID retrieves a persisted RBAC user by internal user ID.
func (s *gormStore) GetUserByID(ctx context.Context, userID string) (*domain.UserRecord, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, fmt.Errorf("state: userID must not be empty")
	}
	var row userModel
	err := s.db.WithContext(ctx).Where("id = ?", userID).First(&row).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("%w: user %q", ports.ErrNotFound, userID)
		}
		return nil, fmt.Errorf("state: get user %q: %w", userID, err)
	}
	rec := decodeUserModel(row)
	return &rec, nil
}

// GetUserByUsername retrieves a persisted RBAC user by username.
func (s *gormStore) GetUserByUsername(ctx context.Context, username string) (*domain.UserRecord, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, fmt.Errorf("state: username must not be empty")
	}
	var row userModel
	err := s.db.WithContext(ctx).Where("username = ?", username).First(&row).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("%w: user %q", ports.ErrNotFound, username)
		}
		return nil, fmt.Errorf("state: get user %q: %w", username, err)
	}
	rec := decodeUserModel(row)
	return &rec, nil
}

// CreateAPIToken persists a SHA-256 hashed API bearer token record bound to an existing user.
func (s *gormStore) CreateAPIToken(ctx context.Context, rec *domain.APITokenRecord) error {
	if rec == nil {
		return fmt.Errorf("state: api token record must not be nil")
	}
	rec.UserID = strings.TrimSpace(rec.UserID)
	rec.TokenHash = strings.ToLower(strings.TrimSpace(rec.TokenHash))
	if rec.UserID == "" {
		return fmt.Errorf("state: api token user_id must not be empty")
	}
	if !isValidSHA256Hex(rec.TokenHash) {
		return fmt.Errorf("state: api token_hash must be a 64-character lowercase hex SHA-256 digest")
	}
	if !rec.Role.Valid() {
		return fmt.Errorf("state: invalid api token role %q", rec.Role)
	}

	if strings.TrimSpace(rec.ID) == "" {
		id, err := randomPrefixedID("tok")
		if err != nil {
			return err
		}
		rec.ID = id
	}
	now := time.Now().UTC()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	} else {
		rec.CreatedAt = rec.CreatedAt.UTC()
	}

	row := apiTokenModel{
		ID:         rec.ID,
		UserID:     rec.UserID,
		Label:      strings.TrimSpace(rec.Label),
		TokenHash:  rec.TokenHash,
		Role:       string(rec.Role),
		ExpiresAt:  normalizeUTCPtr(rec.ExpiresAt),
		RevokedAt:  normalizeUTCPtr(rec.RevokedAt),
		LastUsedAt: normalizeUTCPtr(rec.LastUsedAt),
		CreatedAt:  rec.CreatedAt,
	}
	if err := s.db.WithContext(ctx).Create(&row).Error; err != nil {
		return fmt.Errorf("state: create api token %q: %w", rec.ID, err)
	}
	return s.postWrite()
}

// ValidateAPIToken validates a SHA-256 token digest, checks expiry/revocation/user status, and records last_used_at.
func (s *gormStore) ValidateAPIToken(
	ctx context.Context,
	tokenHash string,
) (*domain.UserRecord, *domain.APITokenRecord, error) {
	normHash := strings.ToLower(strings.TrimSpace(tokenHash))
	if !isValidSHA256Hex(normHash) {
		return nil, nil, fmt.Errorf("%w: invalid api token digest", ports.ErrNotFound)
	}

	var tokRow apiTokenModel
	err := s.db.WithContext(ctx).Where("token_hash = ?", normHash).First(&tokRow).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, fmt.Errorf("%w: api token", ports.ErrNotFound)
		}
		return nil, nil, fmt.Errorf("state: lookup api token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(strings.ToLower(tokRow.TokenHash)), []byte(normHash)) != 1 {
		return nil, nil, fmt.Errorf("%w: api token", ports.ErrNotFound)
	}

	now := time.Now().UTC()
	if tokRow.RevokedAt != nil {
		return nil, nil, fmt.Errorf("state: api token %q has been revoked", tokRow.ID)
	}
	if tokRow.ExpiresAt != nil && now.After(tokRow.ExpiresAt.UTC()) {
		return nil, nil, fmt.Errorf("state: api token %q has expired", tokRow.ID)
	}

	var uRow userModel
	if err := s.db.WithContext(ctx).Where("id = ?", tokRow.UserID).First(&uRow).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, fmt.Errorf("%w: user %q for api token", ports.ErrNotFound, tokRow.UserID)
		}
		return nil, nil, fmt.Errorf("state: lookup token owner %q: %w", tokRow.UserID, err)
	}
	if uRow.Disabled {
		return nil, nil, fmt.Errorf("state: user %q is disabled", uRow.Username)
	}

	if err := s.db.WithContext(ctx).Model(&tokRow).Update("last_used_at", &now).Error; err != nil {
		return nil, nil, fmt.Errorf("state: update token last_used_at: %w", err)
	}
	tokRow.LastUsedAt = &now
	_ = s.postWrite()

	uRec := decodeUserModel(uRow)
	tRec := decodeAPITokenModel(tokRow)
	return &uRec, &tRec, nil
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
		RangeID:          row.RangeID,
		Name:             row.Name,
		Status:           row.Status,
		OwnerID:          row.OwnerID,
		OrchestratorAddr: row.OrchestratorAddr,
		OrchestratorBind: row.OrchestratorBind,
		Topology:         topo,
		Handles:          handles,
		CreatedAt:        row.CreatedAt.UTC(),
		UpdatedAt:        row.UpdatedAt.UTC(),
	}, nil
}

func decodeMTTDModel(row mttdRecordModel) domain.MTTDRecord {
	return domain.MTTDRecord{
		RangeID:            row.RangeID,
		TaskID:             row.TaskID,
		TargetHost:         row.TargetHost,
		MitreTechniqueID:   row.MitreTechniqueID,
		CommandHash:        row.CommandHash,
		StartedAt:          row.StartedAt.UTC(),
		AlertedAt:          normalizeUTCPtr(row.AlertedAt),
		TriagedAt:          normalizeUTCPtr(row.TriagedAt),
		MTTTSec:            row.MTTTSec,
		TriageAnalyst:      row.TriageAnalyst,
		TriageNotes:        row.TriageNotes,
		ContainedAt:        normalizeUTCPtr(row.ContainedAt),
		MTTCSec:            row.MTTCSec,
		ContainmentAnalyst: row.ContainmentAnalyst,
		ContainmentAction:  row.ContainmentAction,
		SIEMProvider:       row.SIEMProvider,
	}
}

func decodeUserModel(row userModel) domain.UserRecord {
	return domain.UserRecord{
		ID:        row.ID,
		Username:  row.Username,
		Role:      domain.UserRole(row.Role),
		Disabled:  row.Disabled,
		CreatedAt: row.CreatedAt.UTC(),
		UpdatedAt: row.UpdatedAt.UTC(),
	}
}

func decodeAPITokenModel(row apiTokenModel) domain.APITokenRecord {
	return domain.APITokenRecord{
		ID:         row.ID,
		UserID:     row.UserID,
		Label:      row.Label,
		TokenHash:  row.TokenHash,
		Role:       domain.UserRole(row.Role),
		ExpiresAt:  normalizeUTCPtr(row.ExpiresAt),
		RevokedAt:  normalizeUTCPtr(row.RevokedAt),
		LastUsedAt: normalizeUTCPtr(row.LastUsedAt),
		CreatedAt:  row.CreatedAt.UTC(),
	}
}

func randomPrefixedID(prefix string) (string, error) {
	buf := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("state: generate random %s id: %w", prefix, err)
	}
	return prefix + "_" + hex.EncodeToString(buf), nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func normalizeUTCPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func loadOrCreateExplicitKeyFile(keyPath string) ([]byte, error) {
	dir := filepath.Dir(keyPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("state: create encryption key directory %q: %w", dir, err)
		}
	}
	return loadOrCreateFallbackKeyFile(keyPath)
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
