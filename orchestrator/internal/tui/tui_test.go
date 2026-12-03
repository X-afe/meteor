// SPDX-License-Identifier: MPL-2.0

package tui

import (
	"context"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type stubTUIController struct {
	sent []ports.ControlDirective
}

func (s *stubTUIController) WaitForAgent(_ context.Context, agentID string) (ports.AgentInfo, error) {
	return ports.AgentInfo{AgentID: agentID, Connected: true}, nil
}

func (s *stubTUIController) ListAgents() []ports.AgentInfo {
	return []ports.AgentInfo{{AgentID: "attacker-bot", Connected: true}}
}

func (s *stubTUIController) DispatchTask(_ context.Context, _ string, _ ports.TaskDispatch) error {
	return nil
}

func (s *stubTUIController) SendControl(_ context.Context, _ string, d ports.ControlDirective) error {
	s.sent = append(s.sent, d)
	return nil
}

func (s *stubTUIController) SubscribeEvents(_ context.Context) (<-chan ports.AgentEvent, func()) {
	ch := make(chan ports.AgentEvent)
	return ch, func() { close(ch) }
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
	})

	if cmd := m.Init(); cmd != nil {
		t.Fatalf("expected nil Init cmd")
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

	// Verify quit keybinding.
	next, quitCmd := m.Update(tea.KeyPressMsg{Code: 'q', Text: "q"})
	m = next.(Model)
	if !m.quitting || quitCmd == nil {
		t.Fatalf("expected quitting=true and tea.Quit cmd")
	}
}
