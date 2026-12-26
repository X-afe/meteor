// SPDX-License-Identifier: MPL-2.0

package ports

import (
	"context"
	"errors"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
)

// ErrNotFound is returned when a requested record does not exist in StatePort.
var ErrNotFound = errors.New("state: record not found")

// RangeState is an alias for domain.RangeRecord preserving backward compatibility.
type RangeState = domain.RangeRecord

// StatePort persists active topologies, VM inventory, secrets, execution logs, heartbeats,
// Purple Team MTTD/MTTT/MTTC scorecards, and multi-user RBAC accounts and API tokens.
type StatePort interface {
	SaveRange(ctx context.Context, state RangeState) error
	GetRange(ctx context.Context, rangeID string) (RangeState, error)
	ListRanges(ctx context.Context) ([]RangeState, error)
	ListRangesByOwner(ctx context.Context, ownerID string) ([]domain.RangeRecord, error)
	SetRangeOwner(ctx context.Context, rangeID, ownerID string) (RangeState, error)
	DeleteRange(ctx context.Context, rangeID string) error
	SaveRangeSecrets(ctx context.Context, secrets domain.RangeSecrets) error
	GetRangeSecrets(ctx context.Context, rangeID string) (domain.RangeSecrets, error)
	RecordExecutionLog(ctx context.Context, entry domain.ExecutionLog) error
	ListExecutionLogs(ctx context.Context, rangeID string, limit int) ([]domain.ExecutionLog, error)
	RecordAgentHeartbeat(ctx context.Context, hb domain.AgentHeartbeat) error
	ListAgentHeartbeats(ctx context.Context, rangeID string, limit int) ([]domain.AgentHeartbeat, error)
	RecordMTTD(ctx context.Context, record domain.MTTDRecord) error
	ListMTTD(ctx context.Context, rangeID string) ([]domain.MTTDRecord, error)
	RecordTriage(ctx context.Context, rangeID, taskID, analyst, notes string, triagedAt time.Time) (*domain.MTTDRecord, error)
	RecordContainment(ctx context.Context, rangeID, taskID, analyst, action string, containedAt time.Time) (*domain.MTTDRecord, error)
	UpsertUser(ctx context.Context, user *domain.UserRecord) error
	GetUserByID(ctx context.Context, userID string) (*domain.UserRecord, error)
	GetUserByUsername(ctx context.Context, username string) (*domain.UserRecord, error)
	CreateAPIToken(ctx context.Context, rec *domain.APITokenRecord) error
	ValidateAPIToken(ctx context.Context, tokenHash string) (*domain.UserRecord, *domain.APITokenRecord, error)
}
