// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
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

func (f *fakeC2) Ping(_ context.Context, _ string) error {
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
		Metadata: domain.ScenarioMetadata{Name: "discovery", License: "MIT"},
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

func TestStartHeartbeatRecorderAndDelayCapture(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "hb-lab", License: "MIT"},
		Networks: []domain.Network{{Name: "mgmt", CIDR: "10.10.0.0/24", Management: true, Egress: "deny"}},
		Nodes: []domain.Node{
			{
				ID:         "attacker-bot",
				Image:      "ubuntu-24.04",
				Roles:      []string{"meteor-bot"},
				Interfaces: []domain.NodeInterface{{Network: "mgmt", IP: "10.10.0.10"}},
			},
		},
	}
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:  "hb-lab",
		Name:     "hb-lab",
		Status:   "running",
		Topology: topo,
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	c2 := &fakeC2{}
	stopHB := StartHeartbeatRecorder(ctx, c2, store, "hb-lab")

	emitHeartbeat := func(cpu float64, mem uint64) {
		c2.mu.Lock()
		subs := append([]chan ports.AgentEvent(nil), c2.subs...)
		c2.mu.Unlock()
		for _, ch := range subs {
			ch <- ports.AgentEvent{
				AgentID:       "attacker-bot",
				Kind:          ports.EventHeartbeat,
				CPUPct:        cpu,
				MemoryMB:      mem,
				ActiveWorkers: 1,
				QueueDepth:    2,
			}
		}
	}

	// Emit an idle heartbeat before any scenario step starts.
	emitHeartbeat(14.5, 256)

	// Run a scenario with delay_sec: 1 and emit another heartbeat during the delay window.
	sc := domain.Scenario{
		Metadata: domain.ScenarioMetadata{Name: "hb-sc", License: "MIT"},
		Selectors: map[string]domain.NodeSelector{
			"executor_node": {Role: "meteor-bot", OS: "linux"},
		},
		Steps: []domain.ScenarioStep{
			{
				ID:          "step-1",
				TechniqueID: "T1033",
				TargetRef:   "executor_node",
				Executor:    "bash",
				Command:     "id",
				DelaySec:    1,
			},
		},
	}

	go func() {
		time.Sleep(150 * time.Millisecond)
		emitHeartbeat(22.0, 384)
	}()

	eng := NewAttackEngine(c2, store)
	eng.SetExternalHeartbeatRecorder(true)
	if _, err := eng.RunScenario(ctx, "hb-lab", topo, sc); err != nil {
		t.Fatalf("RunScenario: %v", err)
	}

	// Poll briefly for async SQLite persistence, then stop recorder cleanly.
	deadline := time.Now().Add(2 * time.Second)
	for {
		hbs, listErr := store.ListAgentHeartbeats(ctx, "hb-lab", 0)
		if listErr != nil {
			t.Fatalf("ListAgentHeartbeats: %v", listErr)
		}
		if len(hbs) >= 2 || time.Now().After(deadline) {
			if len(hbs) != 2 {
				t.Fatalf("expected 2 heartbeats (idle + delay_sec), got %d (%+v)", len(hbs), hbs)
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	stopHB()
}

func TestAttackEngineImageOSResolverOverridesHeuristics(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "resolver-lab", License: "MIT"},
		Networks: []domain.Network{{Name: "mgmt", CIDR: "10.10.0.0/24", Management: true, Egress: "deny"}},
		Nodes: []domain.Node{
			{
				ID:         "lin-bot",
				Image:      "twin-base-v1",
				Roles:      []string{"meteor-bot"},
				Interfaces: []domain.NodeInterface{{Network: "mgmt", IP: "10.10.0.10"}},
			},
			{
				ID:         "win-bot",
				Image:      "corp-gold-v1",
				Roles:      []string{"meteor-bot", "target"},
				Interfaces: []domain.NodeInterface{{Network: "mgmt", IP: "10.10.0.20"}},
			},
		},
	}

	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:  "resolver-lab",
		Name:     "resolver-lab",
		Status:   "running",
		Topology: topo,
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	sc := domain.Scenario{
		Metadata: domain.ScenarioMetadata{Name: "resolver-sc", License: "MIT"},
		Selectors: map[string]domain.NodeSelector{
			"executor_node":  {Role: "meteor-bot", OS: "linux"},
			"primary_target": {Role: "target", OS: "windows"},
		},
		Steps: []domain.ScenarioStep{
			{
				ID:          "step-ps",
				TechniqueID: "T1033",
				TargetRef:   "primary_target",
				Executor:    "powershell",
				Command:     "whoami /all",
			},
			{
				ID:          "step-bash",
				TechniqueID: "T1087.001",
				TargetRef:   "executor_node",
				Executor:    "bash",
				Command:     "id",
				DependsOn:   []string{"step-ps"},
			},
		},
	}

	c2 := &fakeC2{}
	eng := NewAttackEngine(c2, store)
	eng.SetImageOSResolver(func(imageName string) string {
		switch imageName {
		case "twin-base-v1":
			return "linux"
		case "corp-gold-v1":
			return "windows"
		default:
			return ""
		}
	})

	outcomes, err := eng.RunScenario(ctx, "resolver-lab", topo, sc)
	if err != nil {
		t.Fatalf("RunScenario with ImageOSResolver: %v", err)
	}
	if len(outcomes) != 2 {
		t.Fatalf("expected 2 outcomes, got %d", len(outcomes))
	}
	if outcomes[0].AgentID != "win-bot" || outcomes[1].AgentID != "lin-bot" {
		t.Fatalf("unexpected executor routing with ImageOSResolver: %+v", outcomes)
	}
	if c2.dispatched[0].TargetHost != "10.10.0.20" {
		t.Fatalf("expected primary_target resolved to 10.10.0.20, got %q", c2.dispatched[0].TargetHost)
	}
}

func TestAttackEnginePrefersNonMgmtIPAndInterpolatesCommand(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "custom-subnet-ad", License: "MIT"},
		Networks: []domain.Network{
			{Name: "mgmt-net", CIDR: "10.251.0.0/24", Management: true, Egress: "deny"},
			{Name: "corp-vlan99", CIDR: "172.16.99.0/24", VLANID: 99, Egress: "deny"},
		},
		Nodes: []domain.Node{
			{
				ID:    "ad-dc01",
				Image: "win2022-base",
				Roles: []string{"ad-dc"},
				Interfaces: []domain.NodeInterface{
					{Network: "mgmt-net", IP: "10.251.0.10"},
					{Network: "corp-vlan99", IP: "172.16.99.10"},
				},
			},
			{
				ID:    "ad-ws01",
				Image: "win2022-base",
				Roles: []string{"ad-member"},
				Interfaces: []domain.NodeInterface{
					{Network: "mgmt-net", IP: "10.251.0.11"},
					{Network: "corp-vlan99", IP: "172.16.99.11"},
				},
			},
			{
				ID:    "attacker-bot",
				Image: "kali-2025.1-base",
				Roles: []string{"meteor-bot"},
				Interfaces: []domain.NodeInterface{
					{Network: "mgmt-net", IP: "10.251.0.30"},
					{Network: "corp-vlan99", IP: "172.16.99.30"},
				},
			},
		},
	}

	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:  "custom-subnet-ad",
		Name:     "custom-subnet-ad",
		Status:   "running",
		Topology: topo,
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	sc := domain.Scenario{
		Metadata: domain.ScenarioMetadata{Name: "recon", License: "MIT"},
		Selectors: map[string]domain.NodeSelector{
			"executor_node":     {Role: "meteor-bot", OS: "linux"},
			"domain_controller": {Role: "ad-dc", OS: "windows"},
			"primary_target":    {Role: "ad-member", OS: "windows"},
		},
		Steps: []domain.ScenarioStep{
			{
				ID:          "step-dc",
				TechniqueID: "T1046",
				TargetRef:   "domain_controller",
				Executor:    "bash",
				Command:     "probe {{target_ip}} host={{target_id}} member={{selector.primary_target.ip}}",
			},
			{
				ID:          "step-member",
				TechniqueID: "T1018",
				TargetRef:   "primary_target",
				Executor:    "bash",
				Command:     "getent hosts {{target_ip}} dc={{selector.domain_controller.id}}",
				DependsOn:   []string{"step-dc"},
			},
		},
	}

	c2 := &fakeC2{}
	eng := NewAttackEngine(c2, store)
	outcomes, err := eng.RunScenario(ctx, "custom-subnet-ad", topo, sc)
	if err != nil {
		t.Fatalf("RunScenario: %v", err)
	}
	if len(outcomes) != 2 || len(c2.dispatched) != 2 {
		t.Fatalf("expected 2 dispatched steps, got outcomes=%d dispatched=%d", len(outcomes), len(c2.dispatched))
	}
	if c2.dispatched[0].TargetHost != "172.16.99.10" {
		t.Fatalf("expected non-mgmt TargetHost 172.16.99.10, got %q", c2.dispatched[0].TargetHost)
	}
	if c2.dispatched[0].Payload != "probe 172.16.99.10 host=ad-dc01 member=172.16.99.11" {
		t.Fatalf("unexpected rendered payload[0]: %q", c2.dispatched[0].Payload)
	}
	if c2.dispatched[1].TargetHost != "172.16.99.11" {
		t.Fatalf("expected non-mgmt TargetHost 172.16.99.11, got %q", c2.dispatched[1].TargetHost)
	}
	if c2.dispatched[1].Payload != "getent hosts 172.16.99.11 dc=ad-dc01" {
		t.Fatalf("unexpected rendered payload[1]: %q", c2.dispatched[1].Payload)
	}
}

type queuedWaveFakeC2 struct {
	mu           sync.Mutex
	dispatched   []ports.TaskDispatch
	subs         []chan ports.AgentEvent
	holdFirstCh  chan struct{}
	dispatchDone chan string
}

func (f *queuedWaveFakeC2) WaitForAgent(_ context.Context, agentID string) (ports.AgentInfo, error) {
	return ports.AgentInfo{AgentID: agentID, Connected: true}, nil
}

func (f *queuedWaveFakeC2) ListAgents() []ports.AgentInfo {
	return []ports.AgentInfo{{AgentID: "attacker-bot", Connected: true}}
}

func (f *queuedWaveFakeC2) DispatchTask(_ context.Context, _ string, task ports.TaskDispatch) error {
	f.mu.Lock()
	f.dispatched = append(f.dispatched, task)
	f.mu.Unlock()
	if f.dispatchDone != nil {
		f.dispatchDone <- task.TaskID
	}
	return nil
}

func (f *queuedWaveFakeC2) emit(evt ports.AgentEvent) {
	f.mu.Lock()
	subs := append([]chan ports.AgentEvent(nil), f.subs...)
	f.mu.Unlock()
	for _, ch := range subs {
		ch <- evt
	}
}

func (f *queuedWaveFakeC2) SendControl(_ context.Context, _ string, _ ports.ControlDirective) error {
	return nil
}

func (f *queuedWaveFakeC2) Ping(_ context.Context, _ string) error {
	return nil
}

func (f *queuedWaveFakeC2) SubscribeEvents(_ context.Context) (<-chan ports.AgentEvent, func()) {
	ch := make(chan ports.AgentEvent, 64)
	f.mu.Lock()
	f.subs = append(f.subs, ch)
	f.mu.Unlock()
	return ch, func() {}
}

func TestAttackEngineParallelWaveDispatchAndQueuedTracking(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "wave-lab", License: "MIT"},
		Networks: []domain.Network{{Name: "mgmt", CIDR: "10.10.0.0/24", Management: true, Egress: "deny"}},
		Nodes: []domain.Node{
			{
				ID:         "attacker-bot",
				Image:      "ubuntu-24.04",
				Roles:      []string{"meteor-bot"},
				Interfaces: []domain.NodeInterface{{Network: "mgmt", IP: "10.10.0.10"}},
			},
		},
	}
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "wave-lab", Name: "wave-lab", Status: "running", Topology: topo,
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	sc := domain.Scenario{
		Metadata: domain.ScenarioMetadata{Name: "wave-sc", License: "MIT"},
		Selectors: map[string]domain.NodeSelector{
			"executor_node": {Role: "meteor-bot", OS: "linux"},
		},
		Steps: []domain.ScenarioStep{
			{ID: "wave1-a", TechniqueID: "T1033", TargetRef: "executor_node", Executor: "bash", Command: "id", Priority: 1},
			{ID: "wave1-b", TechniqueID: "T1087.001", TargetRef: "executor_node", Executor: "bash", Command: "whoami", Priority: 2},
			{ID: "wave2-final", TechniqueID: "T1082", TargetRef: "executor_node", Executor: "bash", Command: "uname -a", DependsOn: []string{"wave1-a", "wave1-b"}},
		},
	}

	c2 := &queuedWaveFakeC2{
		holdFirstCh:  make(chan struct{}),
		dispatchDone: make(chan string, 8),
	}
	eng := NewAttackEngine(c2, store)

	var queuedEvents []QueuedTaskInfo
	var qMu sync.Mutex
	eng.SetOnTaskQueued(func(q QueuedTaskInfo) {
		qMu.Lock()
		queuedEvents = append(queuedEvents, q)
		qMu.Unlock()
	})

	type res struct {
		outcomes []AttackStepOutcome
		err      error
	}
	doneCh := make(chan res, 1)
	go func() {
		o, e := eng.RunScenario(ctx, "wave-lab", topo, sc)
		doneCh <- res{outcomes: o, err: e}
	}()

	// Both wave1-a and wave1-b must be dispatched immediately before either completes.
	taskA := <-c2.dispatchDone
	taskB := <-c2.dispatchDone

	// wave2-final must NOT be dispatched yet.
	select {
	case extra := <-c2.dispatchDone:
		t.Fatalf("dependent step dispatched prematurely: %s", extra)
	case <-time.After(40 * time.Millisecond):
	}

	// Both wave1 tasks should be tracked as queued before TaskStarted.
	queued := eng.QueuedTasks()
	if len(queued) != 2 {
		t.Fatalf("expected 2 queued tasks in wave 1, got %+v", queued)
	}

	// Start taskA -> only taskB remains queued.
	now := time.Now().UTC()
	c2.emit(ports.AgentEvent{
		AgentID: "attacker-bot", Kind: ports.EventTaskStarted, TaskID: taskA,
		StartedAt: now, TargetHost: "10.10.0.10", MitreTechniqueID: "T1033", ProcessCmdHash: "aaa",
	})
	deadline := time.Now().Add(time.Second)
	for len(eng.QueuedTasks()) != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if q := eng.QueuedTasks(); len(q) != 1 || q[0].TaskID != taskB {
		t.Fatalf("expected only %s queued after %s started, got %+v", taskB, taskA, q)
	}

	// Complete wave 1 out-of-order (taskB completes, then taskA completes) -> wave2-final dispatches.
	c2.emit(ports.AgentEvent{
		AgentID: "attacker-bot", Kind: ports.EventTaskStarted, TaskID: taskB,
		StartedAt: now, TargetHost: "10.10.0.10", MitreTechniqueID: "T1087.001", ProcessCmdHash: "bbb",
	})
	c2.emit(ports.AgentEvent{AgentID: "attacker-bot", Kind: ports.EventTaskCompleted, TaskID: taskB, ExitCode: 0})
	c2.emit(ports.AgentEvent{AgentID: "attacker-bot", Kind: ports.EventTaskCompleted, TaskID: taskA, ExitCode: 0})

	taskFinal := <-c2.dispatchDone
	c2.emit(ports.AgentEvent{
		AgentID: "attacker-bot", Kind: ports.EventTaskStarted, TaskID: taskFinal,
		StartedAt: now, TargetHost: "10.10.0.10", MitreTechniqueID: "T1082", ProcessCmdHash: "ccc",
	})
	c2.emit(ports.AgentEvent{AgentID: "attacker-bot", Kind: ports.EventTaskCompleted, TaskID: taskFinal, ExitCode: 0})

	r := <-doneCh
	if r.err != nil {
		t.Fatalf("RunScenario failed: %v", r.err)
	}
	if len(r.outcomes) != 3 {
		t.Fatalf("expected 3 outcomes, got %d", len(r.outcomes))
	}
	if len(eng.DispatchedTaskIDs()) != 3 {
		t.Fatalf("expected 3 dispatched task IDs, got %d", len(eng.DispatchedTaskIDs()))
	}
	qMu.Lock()
	if len(queuedEvents) != 3 {
		t.Fatalf("expected 3 OnTaskQueued callbacks, got %d", len(queuedEvents))
	}
	qMu.Unlock()
}

func TestAttackEngineLoadsExternalARTYAMLWithPathSafety(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	tmp := t.TempDir()
	scDir := filepath.Join(tmp, "scenarios")
	artDir := filepath.Join(scDir, "art")
	if err := os.MkdirAll(artDir, 0o750); err != nil {
		t.Fatalf("mkdir artDir: %v", err)
	}
	relFile := filepath.Join(artDir, "T1033.yaml")
	artYAML := "attack_technique: T1033\natomic_tests:\n  - name: Check Host\n    executor:\n      name: bash\n      command: \"echo target={{target_ip}}\"\n"
	if err := os.WriteFile(relFile, []byte(artYAML), 0o600); err != nil {
		t.Fatalf("write relFile: %v", err)
	}
	outsideFile := filepath.Join(tmp, "outside.yaml")
	if err := os.WriteFile(outsideFile, []byte(artYAML), 0o600); err != nil {
		t.Fatalf("write outsideFile: %v", err)
	}

	ctx := context.Background()
	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "art-file-lab", License: "MIT"},
		Networks: []domain.Network{{Name: "mgmt", CIDR: "10.10.0.0/24", Management: true, Egress: "deny"}},
		Nodes: []domain.Node{
			{
				ID:         "attacker-bot",
				Image:      "ubuntu-24.04",
				Roles:      []string{"meteor-bot"},
				Interfaces: []domain.NodeInterface{{Network: "mgmt", IP: "10.10.0.10"}},
			},
		},
	}
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "art-file-lab", Name: "art-file-lab", Status: "running", Topology: topo,
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	// Valid relative path + absolute path.
	sc := domain.Scenario{
		Metadata: domain.ScenarioMetadata{Name: "art-file-sc", License: "MIT"},
		Selectors: map[string]domain.NodeSelector{
			"executor_node": {Role: "meteor-bot", OS: "linux"},
		},
		Steps: []domain.ScenarioStep{
			{ID: "rel-step", TechniqueID: "T1033", TargetRef: "executor_node", Executor: "bash", Command: "art/T1033.yaml"},
			{ID: "abs-step", TechniqueID: "T1033", TargetRef: "executor_node", Executor: "bash", Command: relFile, DependsOn: []string{"rel-step"}},
		},
	}

	c2 := &fakeC2{}
	eng := NewAttackEngine(c2, store)
	eng.SetScenarioDir(scDir)
	if _, err := eng.RunScenario(ctx, "art-file-lab", topo, sc); err != nil {
		t.Fatalf("RunScenario with external ART YAML files: %v", err)
	}
	if len(c2.dispatched) != 2 {
		t.Fatalf("expected 2 dispatched tasks, got %d", len(c2.dispatched))
	}
	for i, d := range c2.dispatched {
		if !strings.Contains(d.Payload, "attack_technique: T1033") || !strings.Contains(d.Payload, "target=10.10.0.10") {
			t.Fatalf("expected loaded and interpolated ART YAML in payload[%d], got %q", i, d.Payload)
		}
	}

	// Relative path traversal outside scenarioDir must be rejected.
	badSc := sc
	badSc.Steps = []domain.ScenarioStep{
		{ID: "escape-step", TechniqueID: "T1033", TargetRef: "executor_node", Executor: "bash", Command: "../outside.yaml"},
	}
	if _, err := eng.RunScenario(ctx, "art-file-lab", topo, badSc); err == nil || !strings.Contains(err.Error(), "escaping scenario directory") {
		t.Fatalf("expected relative path traversal rejection, got: %v", err)
	}

	// Absolute path outside scenarioDir must be rejected.
	badAbsSc := sc
	badAbsSc.Steps = []domain.ScenarioStep{
		{ID: "escape-abs-step", TechniqueID: "T1033", TargetRef: "executor_node", Executor: "bash", Command: outsideFile},
	}
	if _, err := eng.RunScenario(ctx, "art-file-lab", topo, badAbsSc); err == nil || !strings.Contains(err.Error(), "escaping scenario directory") {
		t.Fatalf("expected absolute path escape rejection, got: %v", err)
	}

	// Symlink inside scenarioDir pointing outside scenarioDir must be rejected.
	symlinkFile := filepath.Join(artDir, "link-outside.yaml")
	if err := os.Symlink(outsideFile, symlinkFile); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	badLinkSc := sc
	badLinkSc.Steps = []domain.ScenarioStep{
		{ID: "escape-link-step", TechniqueID: "T1033", TargetRef: "executor_node", Executor: "bash", Command: "art/link-outside.yaml"},
	}
	if _, err := eng.RunScenario(ctx, "art-file-lab", topo, badLinkSc); err == nil || !strings.Contains(err.Error(), "escaping scenario directory") {
		t.Fatalf("expected symlink escape rejection, got: %v", err)
	}
}
