// SPDX-License-Identifier: MPL-2.0

package ports

import (
	"context"
	"errors"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
)

// ErrNotFound is returned when a requested range record does not exist in StatePort.
var ErrNotFound = errors.New("state: record not found")

// RangeState captures persisted metadata for a deployed simulation range.
type RangeState struct {
	RangeID  string
	Name     string
	Status   string
	Topology domain.Topology
	Handles  []domain.VMHandle
}

// StatePort persists active topologies, VM inventory, secrets, execution logs, heartbeats, and MTTD scorecards.
type StatePort interface {
	SaveRange(ctx context.Context, state RangeState) error
	GetRange(ctx context.Context, rangeID string) (RangeState, error)
	ListRanges(ctx context.Context) ([]RangeState, error)
	DeleteRange(ctx context.Context, rangeID string) error
	SaveRangeSecrets(ctx context.Context, secrets domain.RangeSecrets) error
	GetRangeSecrets(ctx context.Context, rangeID string) (domain.RangeSecrets, error)
	RecordExecutionLog(ctx context.Context, entry domain.ExecutionLog) error
	ListExecutionLogs(ctx context.Context, rangeID string, limit int) ([]domain.ExecutionLog, error)
	RecordAgentHeartbeat(ctx context.Context, hb domain.AgentHeartbeat) error
	ListAgentHeartbeats(ctx context.Context, rangeID string, limit int) ([]domain.AgentHeartbeat, error)
	RecordMTTD(ctx context.Context, record domain.MTTDRecord) error
	ListMTTD(ctx context.Context, rangeID string) ([]domain.MTTDRecord, error)
}
