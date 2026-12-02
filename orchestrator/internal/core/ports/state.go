// SPDX-License-Identifier: MPL-2.0

package ports

import (
	"context"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
)

// RangeState captures persisted metadata for a deployed simulation range.
type RangeState struct {
	RangeID  string
	Name     string
	Status   string
	Topology domain.Topology
	Handles  []domain.VMHandle
}

// StatePort persists active topologies, VM inventory, execution logs, and MTTD scorecards.
type StatePort interface {
	SaveRange(ctx context.Context, state RangeState) error
	GetRange(ctx context.Context, rangeID string) (RangeState, error)
	ListRanges(ctx context.Context) ([]RangeState, error)
	DeleteRange(ctx context.Context, rangeID string) error
	RecordMTTD(ctx context.Context, record domain.MTTDRecord) error
	ListMTTD(ctx context.Context, rangeID string) ([]domain.MTTDRecord, error)
}
