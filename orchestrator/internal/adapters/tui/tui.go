// SPDX-License-Identifier: MPL-2.0

package tui

import (
	"context"

	tea "charm.land/bubbletea/v2"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
	coretui "github.com/X-afe/meteor/orchestrator/internal/tui"
)

// Dashboard wraps the Bubble Tea v2 command center model as an adapter entrypoint.
type Dashboard struct {
	model coretui.Model
}

// NewDashboard constructs a live command center dashboard wired to range state, C2, telemetry, and SQLite.
func NewDashboard(
	ctx context.Context,
	rs ports.RangeState,
	c2 ports.AgentC2Port,
	tel ports.TelemetryPort,
	store ports.StatePort,
	initialMTTD []domain.MTTDRecord,
) *Dashboard {
	m := coretui.NewModel(rs, c2, initialMTTD).
		WithContext(ctx).
		WithState(store).
		WithTelemetry(tel)
	return &Dashboard{model: m}
}

// Model returns the underlying Bubble Tea v2 command center model.
func (d *Dashboard) Model() coretui.Model {
	return d.model
}

// Run launches the Bubble Tea v2 terminal UI loop until quit or context cancellation.
func (d *Dashboard) Run(ctx context.Context) error {
	return d.RunWithOptions(ctx)
}

// RunWithOptions launches the Bubble Tea v2 terminal UI loop with additional program options.
func (d *Dashboard) RunWithOptions(ctx context.Context, opts ...tea.ProgramOption) error {
	progOpts := append([]tea.ProgramOption{tea.WithContext(ctx)}, opts...)
	prog := tea.NewProgram(d.model, progOpts...)
	_, err := prog.Run()
	return err
}
