// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type fakeC2 struct {
	mu         sync.Mutex
	dispatched []ports.TaskDispatch
	subs       []chan ports.AgentEvent
}

func (f *fakeC2) WaitForAgent(_ context.Context, agentID string) (ports.AgentInfo, error) {
	return ports.AgentInfo{AgentID: agentID, Connected: true}, nil
}

func (f *fakeC2) ListAgents() []ports.AgentInfo {
	return []ports.AgentInfo{{AgentID: "attacker-bot", Connected: true}}
}

func (f *fakeC2) DispatchTask(_ context.Context, agentID string, task ports.TaskDispatch) error {
	f.mu.Lock()
	f.dispatched = append(f.dispatched, task)
	subs := append([]chan ports.AgentEvent(nil), f.subs...)
	f.mu.Unlock()

	now := time.Now().UTC()
	go func() {
		for _, ch := range subs {
			ch <- ports.AgentEvent{
				AgentID:          agentID,
				Kind:             ports.EventTaskStarted,
				TaskID:           task.TaskID,
				StartedAt:        now,
				TargetHost:       task.TargetHost,
				MitreTechniqueID: task.MitreTechniqueID,
				ProcessCmdHash:   "deadbeef",
			}
			ch <- ports.AgentEvent{
				AgentID:    agentID,
				Kind:       ports.EventTaskCompleted,
				TaskID:     task.TaskID,
				ExitCode:   0,
				FinishedAt: now.Add(10 * time.Millisecond),
			}
		}
	}()
	return nil
}

func (f *fakeC2) SendControl(_ context.Context, _ string, _ ports.ControlDirective) error {
	return nil
}

func (f *fakeC2) SubscribeEvents(_ context.Context) (<-chan ports.AgentEvent, func()) {
	ch := make(chan ports.AgentEvent, 32)
	f.mu.Lock()
	f.subs = append(f.subs, ch)
	f.mu.Unlock()
	return ch, func() {}
}

func TestAttackEngineTopoSortDispatchAndMTTD(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "attack-lab", License: "MIT"},
		Networks: []domain.Network{{Name: "mgmt", CIDR: "10.10.0.0/24", Management: true, Egress: "none"}},
		Nodes: []domain.Node{
			{
				ID:         "attacker-bot",
				Image:      "ubuntu-24.04",
				Roles:      []string{"meteor-bot"},
				Interfaces: []domain.NodeInterface{{Network: "mgmt", IP: "10.10.0.10"}},
			},
			{
				ID:         "target-win01",
				Image:      "windows-2022",
				Roles:      []string{"target"},
				Interfaces: []domain.NodeInterface{{Network: "mgmt", IP: "10.10.0.20"}},
			},
		},
	}

	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:  "attack-lab",
		Name:     "attack-lab",
		Status:   "running",
		Topology: topo,
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	// Put step-2 first in slice to prove topological sort honors depends_on.
	sc := domain.Scenario{
		Metadata: domain.Metadata{Name: "discovery", License: "MIT"},
		Selectors: map[string]domain.NodeSelector{
			"executor_node":  {Role: "meteor-bot"},
			"primary_target": {Role: "target", OS: "windows"},
		},
		Steps: []domain.ScenarioStep{
			{
				ID:          "step-2",
				TechniqueID: "T1087.002",
				TargetRef:   "primary_target",
				Executor:    "powershell",
				Command:     "net user /domain",
				DependsOn:   []string{"step-1"},
			},
			{
				ID:          "step-1",
				TechniqueID: "T1033",
				TargetRef:   "primary_target",
				Executor:    "powershell",
				Command:     "whoami /all",
			},
		},
	}

	c2 := &fakeC2{}
	eng := NewAttackEngine(c2, store)
	outcomes, err := eng.RunScenario(ctx, "attack-lab", topo, sc)
	if err != nil {
		t.Fatalf("RunScenario: %v", err)
	}
	if len(outcomes) != 2 {
		t.Fatalf("expected 2 outcomes, got %d", len(outcomes))
	}
	if outcomes[0].StepID != "step-1" || outcomes[1].StepID != "step-2" {
		t.Fatalf("unexpected step execution order: %+v", outcomes)
	}
	if c2.dispatched[0].TargetHost != "10.10.0.20" {
		t.Fatalf("expected resolved target IP 10.10.0.20, got %q", c2.dispatched[0].TargetHost)
	}

	records, err := store.ListMTTD(ctx, "attack-lab")
	if err != nil {
		t.Fatalf("ListMTTD: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("expected 2 MTTD records persisted, got %d", len(records))
	}
}
