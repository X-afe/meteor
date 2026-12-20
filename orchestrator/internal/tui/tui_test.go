// SPDX-License-Identifier: MPL-2.0

package tui

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/telemetry"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type stubTUIController struct {
	agents []ports.AgentInfo
	sent   []ports.ControlDirective
	target []string
	pings  []string
}

func (s *stubTUIController) WaitForAgent(_ context.Context, agentID string) (ports.AgentInfo, error) {
	return ports.AgentInfo{AgentID: agentID, Connected: true}, nil
}

func (s *stubTUIController) ListAgents() []ports.AgentInfo {
	if s.agents != nil {
		return s.agents
	}
	return []ports.AgentInfo{{AgentID: "attacker-bot", Connected: true}}
}

func (s *stubTUIController) DispatchTask(_ context.Context, _ string, _ ports.TaskDispatch) error {
	return nil
}

func (s *stubTUIController) SendControl(_ context.Context, agentID string, d ports.ControlDirective) error {
	s.target = append(s.target, agentID)
	s.sent = append(s.sent, d)
	return nil
}

func (s *stubTUIController) Ping(_ context.Context, agentID string) error {
	s.pings = append(s.pings, agentID)
	return nil
}

func (s *stubTUIController) SubscribeEvents(_ context.Context) (<-chan ports.AgentEvent, func()) {
	ch := make(chan ports.AgentEvent)
	var once sync.Once
	return ch, func() { once.Do(func() { close(ch) }) }
}

func TestTUIModelRenderAndControls(t *testing.T) {
	ctrl := &stubTUIController{}
	t0 := time.Date(2026, 12, 3, 0, 15, 0, 0, time.UTC)
	alerted := t0.Add(4 * time.Second)

	rs := ports.RangeState{
		RangeID: "three-node-wazuh-lab",
		Name:    "three-node-wazuh-lab",
		Status:  "running",
		Topology: domain.Topology{
			Nodes: []domain.Node{
				{
					ID:         "target-win01",
					Roles:      []string{"target", "wazuh-agent"},
					Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "10.250.0.10"}},
				},
				{
					ID:         "attacker-bot",
					Roles:      []string{"meteor-bot"},
					Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "10.250.0.30"}},
				},
			},
		},
	}

	m := NewModel(rs, ctrl, []domain.MTTDRecord{
		{
			RangeID:          "three-node-wazuh-lab",
			TaskID:           "step-1",
			TargetHost:       "10.250.0.10",
			MitreTechniqueID: "T1033",
			StartedAt:        t0,
			AlertedAt:        &alerted,
		},
	}).WithTelemetry(telemetry.NewWebhookListener())

	if cmd := m.Init(); cmd == nil {
		t.Fatalf("expected live C2 Init cmd when c2 controller is attached")
	}

	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m = next.(Model)

	next, _ = m.Update(AgentEventMsg{Event: ports.AgentEvent{
		AgentID:          "attacker-bot",
		Kind:             ports.EventTaskStarted,
		TaskID:           "step-1",
		MitreTechniqueID: "T1033",
		TargetHost:       "10.250.0.10",
		ProcessCmdHash:   "abcdef1234567890",
	}})
	m = next.(Model)

	next, _ = m.Update(AlertEventMsg{Alert: domain.AlertEvent{
		Provider:    "wazuh",
		SourceIP:    "10.250.0.10",
		MitreIDs:    []string{"T1033"},
		RuleID:      "92052",
		Description: "Sysmon whoami",
	}})
	m = next.(Model)

	// Trigger pause and verify control dispatch.
	next, cmd := m.Update(tea.KeyPressMsg{Code: 'p', Text: "p"})
	m = next.(Model)
	if !m.paused || cmd == nil {
		t.Fatalf("expected paused=true and non-nil control cmd")
	}
	resMsg := cmd()
	next, _ = m.Update(resMsg)
	m = next.(Model)
	if len(ctrl.sent) != 1 || ctrl.sent[0].Action != ports.ControlActionPause {
		t.Fatalf("expected Pause directive sent, got %+v", ctrl.sent)
	}

	// Trigger global kill switch '!'.
	next, cmd = m.Update(tea.KeyPressMsg{Code: '!', Text: "!"})
	m = next.(Model)
	if cmd == nil {
		t.Fatalf("expected kill switch cmd")
	}
	_ = cmd()
	if len(ctrl.sent) != 2 || !ctrl.sent[1].GlobalKillSwitch || ctrl.sent[1].Action != ports.ControlActionAbort {
		t.Fatalf("expected GlobalKillSwitch Abort directive, got %+v", ctrl.sent)
	}

	view := m.View()
	if !view.AltScreen {
		t.Fatalf("expected AltScreen=true on Bubble Tea v2 View")
	}
	for _, needle := range []string{
		"METEOR Command Center",
		"three-node-wazuh-lab",
		"Detection: 100%",
		"T1033",
		"[ALERT:wazuh]",
		"attacker-bot",
	} {
		if !strings.Contains(view.Content, needle) {
			t.Fatalf("expected %q in rendered TUI view:\n%s", needle, view.Content)
		}
	}

	// Trigger ping 'i'.
	next, cmd = m.Update(tea.KeyPressMsg{Code: 'i', Text: "i"})
	m = next.(Model)
	if cmd == nil {
		t.Fatalf("expected ping cmd")
	}
	_ = cmd()
	if len(ctrl.pings) != 1 || ctrl.pings[0] != "attacker-bot" {
		t.Fatalf("expected Ping sent to attacker-bot, got %+v", ctrl.pings)
	}

	// Pressing '+' when no task is queued (only step-1 is running) must not send Prioritize.
	next, cmd = m.Update(tea.KeyPressMsg{Code: '+', Text: "+"})
	m = next.(Model)
	if cmd != nil || !strings.Contains(m.statusBanner, "No queued tasks") {
		t.Fatalf("expected no-op prioritize when no task is queued, got cmd=%v banner=%q", cmd != nil, m.statusBanner)
	}

	// Enqueue step-2 and verify '+' targets queued task step-2.
	next, _ = m.Update(AgentEventMsg{Event: ports.AgentEvent{
		AgentID:          "attacker-bot",
		Kind:             eventTaskQueued,
		TaskID:           "step-2",
		MitreTechniqueID: "T1087.002",
		TargetHost:       "10.250.0.10",
	}})
	m = next.(Model)

	next, cmd = m.Update(tea.KeyPressMsg{Code: '+', Text: "+"})
	m = next.(Model)
	if cmd == nil {
		t.Fatalf("expected prioritize cmd for queued task step-2")
	}
	_ = cmd()
	if len(ctrl.sent) != 3 || ctrl.sent[2].Action != ports.ControlActionPrioritize || ctrl.sent[2].TaskID != "step-2" {
		t.Fatalf("expected Prioritize directive for queued step-2, got %+v", ctrl.sent)
	}

	// Per-task pause ('P') and resume ('R') target queued task step-2.
	next, cmd = m.Update(tea.KeyPressMsg{Code: 'P', Text: "P"})
	m = next.(Model)
	if cmd == nil {
		t.Fatalf("expected per-task pause cmd")
	}
	_ = cmd()
	if len(ctrl.sent) != 4 || ctrl.sent[3].Action != ports.ControlActionPause || ctrl.sent[3].TaskID != "step-2" {
		t.Fatalf("expected per-task Pause for step-2, got %+v", ctrl.sent)
	}

	next, cmd = m.Update(tea.KeyPressMsg{Code: 'R', Text: "R"})
	m = next.(Model)
	if cmd == nil {
		t.Fatalf("expected per-task resume cmd")
	}
	_ = cmd()
	if len(ctrl.sent) != 5 || ctrl.sent[4].Action != ports.ControlActionResume || ctrl.sent[4].TaskID != "step-2" {
		t.Fatalf("expected per-task Resume for step-2, got %+v", ctrl.sent)
	}

	// Per-task abort ('x') targets running task step-1 without setting GlobalKillSwitch.
	next, cmd = m.Update(tea.KeyPressMsg{Code: 'x', Text: "x"})
	m = next.(Model)
	if cmd == nil {
		t.Fatalf("expected per-task abort cmd")
	}
	_ = cmd()
	if len(ctrl.sent) != 6 || ctrl.sent[5].Action != ports.ControlActionAbort || ctrl.sent[5].TaskID != "step-1" || ctrl.sent[5].GlobalKillSwitch {
		t.Fatalf("expected per-task Abort for step-1, got %+v", ctrl.sent)
	}

	// Verify quit keybinding.
	next, quitCmd := m.Update(tea.KeyPressMsg{Code: 'q', Text: "q"})
	m = next.(Model)
	if !m.quitting || quitCmd == nil {
		t.Fatalf("expected quitting=true and tea.Quit cmd")
	}
}

func TestTUIZeroConnectedAgentsAndDisconnectState(t *testing.T) {
	emptyCtrl := &stubTUIController{agents: []ports.AgentInfo{}}
	rs := ports.RangeState{
		RangeID: "disc-lab",
		Name:    "disc-lab",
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

	m := NewModel(rs, emptyCtrl, nil)

	// Control and ping with 0 connected agents must report "no connected agents", not "acknowledged",
	// and must not optimistically flip m.paused or m.pausedTasks.
	next, cmd := m.Update(tea.KeyPressMsg{Code: 'p', Text: "p"})
	m = next.(Model)
	if m.paused {
		t.Fatalf("expected paused=false when 0 agents are connected")
	}
	resMsg := cmd()
	next, _ = m.Update(resMsg)
	m = next.(Model)
	if m.paused || !strings.Contains(m.statusBanner, "no connected agents") {
		t.Fatalf("expected paused=false and 'no connected agents' banner on pause, got paused=%v banner=%q", m.paused, m.statusBanner)
	}

	next, cmd = m.Update(tea.KeyPressMsg{Code: '!', Text: "!"})
	m = next.(Model)
	if m.paused {
		t.Fatalf("expected paused=false after '!' when 0 agents are connected")
	}
	resMsg = cmd()
	next, _ = m.Update(resMsg)
	m = next.(Model)
	if m.paused || !strings.Contains(m.statusBanner, "no connected agents") {
		t.Fatalf("expected paused=false and 'no connected agents' banner on kill switch, got paused=%v banner=%q", m.paused, m.statusBanner)
	}

	next, cmd = m.Update(tea.KeyPressMsg{Code: 'i', Text: "i"})
	m = next.(Model)
	resMsg = cmd()
	next, _ = m.Update(resMsg)
	m = next.(Model)
	if !strings.Contains(m.statusBanner, "no connected agents") {
		t.Fatalf("expected 'no connected agents' banner on ping, got %q", m.statusBanner)
	}

	// Connect attacker-bot via heartbeat, then disconnect via agent_disconnected event.
	next, _ = m.Update(AgentEventMsg{Event: ports.AgentEvent{
		AgentID: "attacker-bot",
		Kind:    ports.EventHeartbeat,
		CPUPct:  10.0,
	}})
	m = next.(Model)
	if !m.agents["attacker-bot"].Connected {
		t.Fatalf("expected attacker-bot Connected=true after heartbeat")
	}
	if !strings.Contains(m.View().Content, "[C2:ONLINE]") {
		t.Fatalf("expected [C2:ONLINE] in view:\n%s", m.View().Content)
	}

	next, _ = m.Update(AgentEventMsg{Event: ports.AgentEvent{
		AgentID: "attacker-bot",
		Kind:    eventTaskQueued,
		TaskID:  "step-offline-q",
	}})
	m = next.(Model)

	next, _ = m.Update(AgentEventMsg{Event: ports.AgentEvent{
		AgentID: "attacker-bot",
		Kind:    eventAgentDisconnected,
	}})
	m = next.(Model)
	if m.agents["attacker-bot"].Connected {
		t.Fatalf("expected attacker-bot Connected=false after agent_disconnected event")
	}
	if !strings.Contains(m.View().Content, "[C2:OFFLINE]") {
		t.Fatalf("expected [C2:OFFLINE] in view after disconnect:\n%s", m.View().Content)
	}

	// Per-task pause ('P') with 0 connected agents must not mark task paused.
	next, cmd = m.Update(tea.KeyPressMsg{Code: 'P', Text: "P"})
	m = next.(Model)
	if m.pausedTasks["step-offline-q"] {
		t.Fatalf("expected per-task pause not to mutate pausedTasks when owning agent is offline")
	}
	resMsg = cmd()
	next, _ = m.Update(resMsg)
	m = next.(Model)
	if !strings.Contains(m.statusBanner, "no connected agents") {
		t.Fatalf("expected 'no connected agents' banner on per-task pause, got %q", m.statusBanner)
	}

	// Reconnect then simulate C2 stream closure -> marks all agents disconnected.
	next, _ = m.Update(AgentEventMsg{Event: ports.AgentEvent{
		AgentID: "attacker-bot",
		Kind:    ports.EventHeartbeat,
	}})
	m = next.(Model)
	next, _ = m.Update(c2SubClosedMsg{})
	m = next.(Model)
	if m.agents["attacker-bot"].Connected {
		t.Fatalf("expected attacker-bot Connected=false after c2SubClosedMsg")
	}
}

func TestTUIReadOnlyStatePolling(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	rs := ports.RangeState{
		RangeID: "poll-lab",
		Name:    "poll-lab",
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
	if err := store.RecordAgentHeartbeat(ctx, domain.AgentHeartbeat{
		RangeID:       "poll-lab",
		AgentID:       "attacker-bot",
		CPUPct:        12.5,
		MemoryMB:      256,
		ActiveWorkers: 1,
		QueueDepth:    0,
		Timestamp:     time.Now().UTC(),
	}); err != nil {
		t.Fatalf("RecordAgentHeartbeat: %v", err)
	}
	if err := store.RecordExecutionLog(ctx, domain.ExecutionLog{
		RangeID:   "poll-lab",
		TaskID:    "t1",
		AgentID:   "bot",
		Stream:    "stdout",
		Chunk:     "sqlite-stream-line",
		Timestamp: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("RecordExecutionLog: %v", err)
	}

	m := NewModel(rs, nil, nil).WithState(store)
	if cmd := m.Init(); cmd == nil {
		t.Fatalf("expected live polling Init cmd when StatePort is attached")
	}

	// Read-only mode must not mutate paused state on 'p'.
	next, cmd := m.Update(tea.KeyPressMsg{Code: 'p', Text: "p"})
	m = next.(Model)
	if m.paused || cmd != nil || !strings.Contains(m.statusBanner, "Read-only") {
		t.Fatalf("expected read-only pause no-op, got paused=%v banner=%q", m.paused, m.statusBanner)
	}

	snap := fetchStateSnapshotCmd(store, "poll-lab")()
	next, _ = m.Update(snap)
	m = next.(Model)
	view := m.View()
	if !strings.Contains(view.Content, "sqlite-stream-line") {
		t.Fatalf("expected execution log from SQLite in TUI view:\n%s", view.Content)
	}
	if !strings.Contains(view.Content, "cpu=12.5% mem=256MB") {
		t.Fatalf("expected heartbeat telemetry from ListAgentHeartbeats in TUI view:\n%s", view.Content)
	}

	// Live C2 mode should load initial historical SQLite logs once when logs are empty,
	// without overwriting subsequent live C2 events.
	liveM := NewModel(rs, &stubTUIController{}, nil).WithState(store)
	next, _ = liveM.Update(fetchStateSnapshotCmd(store, "poll-lab")())
	liveM = next.(Model)
	if !liveM.initialLogsLoaded || len(liveM.logs) == 0 || !strings.Contains(liveM.logs[0], "sqlite-stream-line") {
		t.Fatalf("expected initial historical logs loaded in live C2 TUI, got %+v", liveM.logs)
	}
	next, _ = liveM.Update(AgentEventMsg{Event: ports.AgentEvent{
		AgentID: "attacker-bot",
		Kind:    ports.EventTaskLog,
		TaskID:  "t2",
		Stream:  "stdout",
		Chunk:   "live-event-line",
	}})
	liveM = next.(Model)
	next, _ = liveM.Update(fetchStateSnapshotCmd(store, "poll-lab")())
	liveM = next.(Model)
	if !strings.Contains(strings.Join(liveM.logs, "\n"), "live-event-line") {
		t.Fatalf("expected live C2 log preserved after subsequent stateSnapshotMsg, got %+v", liveM.logs)
	}
}
