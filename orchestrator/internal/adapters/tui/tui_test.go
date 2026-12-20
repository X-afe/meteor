// SPDX-License-Identifier: MPL-2.0

package tui_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/telemetry"
	adaptertui "github.com/X-afe/meteor/orchestrator/internal/adapters/tui"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type stubAdapterC2 struct{}

func (s *stubAdapterC2) WaitForAgent(_ context.Context, agentID string) (ports.AgentInfo, error) {
	return ports.AgentInfo{AgentID: agentID, Connected: true}, nil
}

func (s *stubAdapterC2) ListAgents() []ports.AgentInfo {
	return []ports.AgentInfo{{AgentID: "attacker-bot", Connected: true}}
}

func (s *stubAdapterC2) DispatchTask(_ context.Context, _ string, _ ports.TaskDispatch) error {
	return nil
}

func (s *stubAdapterC2) SendControl(_ context.Context, _ string, _ ports.ControlDirective) error {
	return nil
}

func (s *stubAdapterC2) Ping(_ context.Context, _ string) error {
	return nil
}

func (s *stubAdapterC2) SubscribeEvents(ctx context.Context) (<-chan ports.AgentEvent, func()) {
	ch := make(chan ports.AgentEvent, 8)
	var once sync.Once
	cancel := func() {
		once.Do(func() { close(ch) })
	}
	go func() {
		<-ctx.Done()
		cancel()
	}()
	return ch, cancel
}

func TestNewDashboardWiresPortsAndRunsHeadlessProgram(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	t0 := time.Date(2026, 12, 3, 2, 0, 0, 0, time.UTC)
	alerted := t0.Add(3 * time.Second)
	rs := ports.RangeState{
		RangeID: "adapter-tui-lab",
		Name:    "adapter-tui-lab",
		Status:  "running",
		Topology: domain.Topology{
			Nodes: []domain.Node{
				{
					ID:         "attacker-bot",
					Roles:      []string{"meteor-bot"},
					Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "10.250.0.30"}},
				},
			},
		},
	}
	if err := store.SaveRange(ctx, rs); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	initialMTTD := []domain.MTTDRecord{
		{
			RangeID:          "adapter-tui-lab",
			TaskID:           "task-1",
			TargetHost:       "10.250.0.30",
			MitreTechniqueID: "T1033",
			StartedAt:        t0,
			AlertedAt:        &alerted,
		},
	}

	dash := adaptertui.NewDashboard(
		ctx,
		rs,
		&stubAdapterC2{},
		telemetry.NewWebhookListener(),
		store,
		initialMTTD,
	)
	if dash == nil {
		t.Fatalf("expected non-nil Dashboard")
	}

	view := dash.Model().View()
	for _, needle := range []string{"adapter-tui-lab", "Detection: 100% (1/1)", "T1033", "attacker-bot"} {
		if !strings.Contains(view.Content, needle) {
			t.Fatalf("expected %q in Dashboard model view:\n%s", needle, view.Content)
		}
	}

	// Execute a real Bubble Tea v2 program loop headlessly and quit on 'q'.
	in := bytes.NewBufferString("q")
	if err := dash.RunWithOptions(
		ctx,
		tea.WithoutRenderer(),
		tea.WithInput(in),
		tea.WithOutput(io.Discard),
	); err != nil {
		t.Fatalf("Dashboard.RunWithOptions failed: %v", err)
	}
}
