// SPDX-License-Identifier: MPL-2.0

package state

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// SQLiteStore implements ports.StatePort using GORM and a pure-Go SQLite driver.
type SQLiteStore struct {
	db *gorm.DB
}

type rangeModel struct {
	RangeID      string `gorm:"primaryKey;column:range_id"`
	Name         string `gorm:"not null"`
	Status       string `gorm:"not null"`
	TopologyJSON string `gorm:"type:text;not null"`
	HandlesJSON  string `gorm:"type:text;not null"`
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

func (rangeModel) TableName() string {
	return "ranges"
}

type mttdRecordModel struct {
	ID               uint   `gorm:"primaryKey;autoIncrement"`
	RangeID          string `gorm:"index;not null;column:range_id"`
	TaskID           string `gorm:"index;not null;column:task_id"`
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

	if err := db.AutoMigrate(&rangeModel{}, &mttdRecordModel{}); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("state: auto-migrate schema: %w", err)
	}

	return &SQLiteStore{db: db}, nil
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
	return nil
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

// DeleteRange removes a range record and its associated MTTD records in a transaction.
func (s *SQLiteStore) DeleteRange(ctx context.Context, rangeID string) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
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
}

// RecordMTTD upserts a correlated attack-to-detection timing record keyed by (range_id, task_id).
func (s *SQLiteStore) RecordMTTD(ctx context.Context, record domain.MTTDRecord) error {
	if strings.TrimSpace(record.RangeID) == "" {
		return fmt.Errorf("state: mttd range_id must not be empty")
	}
	if strings.TrimSpace(record.TaskID) == "" {
		return fmt.Errorf("state: mttd task_id must not be empty")
	}

	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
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
