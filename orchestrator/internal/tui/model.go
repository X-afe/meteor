// SPDX-License-Identifier: MPL-2.0

package tui

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/engine"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

const (
	maxStreamLines = 8

	eventTaskQueued        ports.AgentEventKind = "task_queued"
	eventAgentDisconnected ports.AgentEventKind = "agent_disconnected"
)

// AgentEventMsg delivers a live C2 AgentEvent into the TUI loop.
type AgentEventMsg struct {
	Event ports.AgentEvent
}

// AlertEventMsg delivers a normalized SIEM AlertEvent into the TUI loop.
type AlertEventMsg struct {
	Alert domain.AlertEvent
}

// MTTDUpdatedMsg refreshes the TUI's MTTD scorecard records.
type MTTDUpdatedMsg struct {
	Records []domain.MTTDRecord
}

// ControlResultMsg reports the result of an operator control action (Pause/Resume/Kill).
type ControlResultMsg struct {
	Action ports.ControlActionType
	Err    error
}

type stateSnapshotMsg struct {
	RangeState ports.RangeState
	Records    []domain.MTTDRecord
	Logs       []domain.ExecutionLog
	Heartbeats []domain.AgentHeartbeat
	Err        error
}

type refreshTickMsg time.Time

type c2SubClosedMsg struct{}

type alertSubClosedMsg struct{}

type streamSubs struct {
	c2Events    <-chan ports.AgentEvent
	c2Cancel    func()
	c2Once      bool
	alertEvents <-chan domain.AlertEvent
	alertCancel func()
	alertOnce   bool
}

// Model is the Bubble Tea v2 command center TUI model.
type Model struct {
	ctx               context.Context
	rangeState        ports.RangeState
	c2                ports.AgentC2Port
	state             ports.StatePort
	telemetry         ports.TelemetryPort
	subs              *streamSubs
	agents            map[string]ports.AgentInfo
	heartbeats        map[string]domain.AgentHeartbeat
	mttd              []domain.MTTDRecord
	alerts            []domain.AlertEvent
	logs              []string
	queuedTasks       []string
	runningTasks      []string
	taskAgent         map[string]string
	pausedTasks       map[string]bool
	latestTaskID      string
	paused            bool
	activePane        int
	statusBanner      string
	initialLogsLoaded bool
	width             int
	height            int
	quitting          bool
}

// NewModel constructs a Bubble Tea v2 command center model for a range.
func NewModel(rangeState ports.RangeState, c2 ports.AgentC2Port, initialMTTD []domain.MTTDRecord) Model {
	agents := make(map[string]ports.AgentInfo)
	if c2 != nil {
		for _, a := range c2.ListAgents() {
			agents[a.AgentID] = a
		}
	}
	banner := "Read-only SQLite mode (launch via 'meteor load --tui' for live C2 controls) | [tab] switch pane [q]uit"
	if c2 != nil {
		banner = "Live C2 - [p]ause [r]esume [P/R]task pause/resume [+]prioritize [x]abort task [i]ping [!]kill [tab]pane [q]uit"
	}
	return Model{
		ctx:          context.Background(),
		rangeState:   rangeState,
		c2:           c2,
		subs:         &streamSubs{},
		agents:       agents,
		heartbeats:   make(map[string]domain.AgentHeartbeat),
		taskAgent:    make(map[string]string),
		pausedTasks:  make(map[string]bool),
		mttd:         append([]domain.MTTDRecord(nil), initialMTTD...),
		statusBanner: banner,
		width:        100,
		height:       30,
	}
}

// WithState attaches a StatePort for periodic SQLite refresh (range state, MTTD, and execution logs).
func (m Model) WithState(store ports.StatePort) Model {
	m.state = store
	return m
}

// WithTelemetry attaches a TelemetryPort for live normalized SIEM alert streaming.
func (m Model) WithTelemetry(tel ports.TelemetryPort) Model {
	m.telemetry = tel
	return m
}

// WithContext attaches a lifecycle context for C2/telemetry subscriptions.
func (m Model) WithContext(ctx context.Context) Model {
	if ctx != nil {
		m.ctx = ctx
	}
	return m
}

// Init implements tea.Model, starting live C2, SIEM telemetry, and SQLite polling commands.
func (m Model) Init() tea.Cmd {
	var cmds []tea.Cmd
	if m.c2 != nil {
		if !m.subs.c2Once {
			ctx := m.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			ch, cancel := m.c2.SubscribeEvents(ctx)
			m.subs.c2Events = ch
			m.subs.c2Cancel = cancel
			m.subs.c2Once = true
		}
		if m.subs.c2Events != nil {
			cmds = append(cmds, waitC2EventCmd(m.subs.c2Events))
		}
	}
	if m.telemetry != nil {
		if !m.subs.alertOnce {
			ctx := m.ctx
			if ctx == nil {
				ctx = context.Background()
			}
			ch, cancel := m.telemetry.SubscribeAlerts(ctx)
			m.subs.alertEvents = ch
			m.subs.alertCancel = cancel
			m.subs.alertOnce = true
		}
		if m.subs.alertEvents != nil {
			cmds = append(cmds, waitAlertEventCmd(m.subs.alertEvents))
		}
	}
	if m.state != nil {
		cmds = append(cmds, fetchStateSnapshotCmd(m.state, m.rangeState.RangeID), scheduleRefreshTickCmd())
	}
	if len(cmds) == 0 {
		return nil
	}
	return tea.Batch(cmds...)
}

// Close releases any active C2 and telemetry event subscriptions idempotently.
func (m Model) Close() {
	if m.subs == nil {
		return
	}
	if m.subs.c2Cancel != nil {
		cancel := m.subs.c2Cancel
		m.subs.c2Cancel = nil
		cancel()
	}
	if m.subs.alertCancel != nil {
		cancel := m.subs.alertCancel
		m.subs.alertCancel = nil
		cancel()
	}
}

// Update implements tea.Model.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case tea.KeyPressMsg:
		switch msg.String() {
		case "q", "ctrl+c":
			m.quitting = true
			m.Close()
			return m, tea.Quit
		case "tab":
			m.activePane = (m.activePane + 1) % 3
			return m, nil
		case "p":
			if m.c2 == nil {
				m.statusBanner = "Read-only SQLite mode (launch via 'meteor load --tui' for live C2 controls)"
				return m, nil
			}
			if _, err := m.connectedAgentIDs(""); err == nil {
				m.paused = true
				m.statusBanner = "Dispatching PAUSE to connected meteor-bot agents"
			} else {
				m.statusBanner = "Control pause error: " + err.Error()
			}
			return m, m.dispatchControlCmd(ports.ControlDirective{Action: ports.ControlActionPause})
		case "r":
			if m.c2 == nil {
				m.statusBanner = "Read-only SQLite mode (launch via 'meteor load --tui' for live C2 controls)"
				return m, nil
			}
			if _, err := m.connectedAgentIDs(""); err == nil {
				m.paused = false
				m.statusBanner = "Dispatching RESUME to connected meteor-bot agents"
			} else {
				m.statusBanner = "Control resume error: " + err.Error()
			}
			return m, m.dispatchControlCmd(ports.ControlDirective{Action: ports.ControlActionResume})
		case "P":
			if m.c2 == nil {
				m.statusBanner = "Read-only SQLite mode (launch via 'meteor load --tui' for live C2 controls)"
				return m, nil
			}
			taskID := m.selectTaskForPause()
			if taskID == "" {
				m.statusBanner = "No active or queued task available to pause"
				return m, nil
			}
			if _, err := m.connectedAgentIDs(m.taskAgent[taskID]); err == nil {
				if m.pausedTasks == nil {
					m.pausedTasks = make(map[string]bool)
				}
				m.pausedTasks[taskID] = true
				m.statusBanner = fmt.Sprintf("Dispatching per-task PAUSE for task %s", taskID)
			} else {
				m.statusBanner = "Control pause error: " + err.Error()
			}
			return m, m.dispatchControlToAgent(ports.ControlDirective{
				Action: ports.ControlActionPause,
				TaskID: taskID,
			}, m.taskAgent[taskID])
		case "R":
			if m.c2 == nil {
				m.statusBanner = "Read-only SQLite mode (launch via 'meteor load --tui' for live C2 controls)"
				return m, nil
			}
			taskID := m.selectTaskForResume()
			if taskID == "" {
				m.statusBanner = "No paused or queued task available to resume"
				return m, nil
			}
			if _, err := m.connectedAgentIDs(m.taskAgent[taskID]); err == nil {
				delete(m.pausedTasks, taskID)
				m.statusBanner = fmt.Sprintf("Dispatching per-task RESUME for task %s", taskID)
			} else {
				m.statusBanner = "Control resume error: " + err.Error()
			}
			return m, m.dispatchControlToAgent(ports.ControlDirective{
				Action: ports.ControlActionResume,
				TaskID: taskID,
			}, m.taskAgent[taskID])
		case "+":
			if m.c2 == nil {
				m.statusBanner = "Read-only SQLite mode (launch via 'meteor load --tui' for live C2 controls)"
				return m, nil
			}
			if len(m.queuedTasks) == 0 {
				m.statusBanner = "No queued tasks available to prioritize"
				return m, nil
			}
			taskID := m.queuedTasks[len(m.queuedTasks)-1]
			m.statusBanner = fmt.Sprintf("Dispatching PRIORITIZE for queued task %s", taskID)
			return m, m.dispatchControlToAgent(ports.ControlDirective{
				Action: ports.ControlActionPrioritize,
				TaskID: taskID,
			}, m.taskAgent[taskID])
		case "x":
			if m.c2 == nil {
				m.statusBanner = "Read-only SQLite mode (launch via 'meteor load --tui' for live C2 controls)"
				return m, nil
			}
			taskID := m.selectTaskForAbort()
			if taskID == "" {
				m.statusBanner = "No active or queued task available to abort"
				return m, nil
			}
			m.statusBanner = fmt.Sprintf("Dispatching per-task ABORT for task %s", taskID)
			return m, m.dispatchControlToAgent(ports.ControlDirective{
				Action: ports.ControlActionAbort,
				TaskID: taskID,
			}, m.taskAgent[taskID])
		case "i":
			if m.c2 == nil {
				m.statusBanner = "Read-only SQLite mode (launch via 'meteor load --tui' for live C2 controls)"
				return m, nil
			}
			m.statusBanner = "Pinging connected meteor-bot agents"
			return m, m.dispatchPingCmd()
		case "!":
			if m.c2 == nil {
				m.statusBanner = "Read-only SQLite mode (launch via 'meteor load --tui' for live C2 controls)"
				return m, nil
			}
			if _, err := m.connectedAgentIDs(""); err == nil {
				m.paused = true
				m.statusBanner = "GLOBAL KILL SWITCH TRIGGERED - aborting all active tasks"
			} else {
				m.statusBanner = "Control abort error: " + err.Error()
			}
			return m, m.dispatchControlCmd(ports.ControlDirective{
				Action:           ports.ControlActionAbort,
				GlobalKillSwitch: true,
			})
		}

	case refreshTickMsg:
		if m.state == nil {
			return m, nil
		}
		return m, tea.Batch(
			fetchStateSnapshotCmd(m.state, m.rangeState.RangeID),
			scheduleRefreshTickCmd(),
		)

	case stateSnapshotMsg:
		if msg.Err == nil {
			m.rangeState = msg.RangeState
			m.mttd = append([]domain.MTTDRecord(nil), msg.Records...)
			if m.heartbeats == nil {
				m.heartbeats = make(map[string]domain.AgentHeartbeat)
			}
			for _, hb := range msg.Heartbeats {
				if strings.TrimSpace(hb.AgentID) == "" {
					continue
				}
				if prev, ok := m.heartbeats[hb.AgentID]; !ok || !hb.Timestamp.Before(prev.Timestamp) {
					m.heartbeats[hb.AgentID] = hb
				}
			}
			if len(msg.Logs) > 0 && (m.c2 == nil || (!m.initialLogsLoaded && len(m.logs) == 0)) {
				m.logs = m.logs[:0]
				for _, l := range msg.Logs {
					m.appendLog(fmt.Sprintf("[%s:%s] %s", l.TaskID, l.Stream, l.Chunk))
				}
				m.initialLogsLoaded = true
			}
		}
		return m, nil

	case AgentEventMsg:
		m.handleAgentEvent(msg.Event)
		if m.subs != nil && m.subs.c2Events != nil {
			return m, waitC2EventCmd(m.subs.c2Events)
		}
		return m, nil

	case AlertEventMsg:
		m.alerts = append(m.alerts, msg.Alert)
		if len(m.alerts) > maxStreamLines {
			m.alerts = m.alerts[len(m.alerts)-maxStreamLines:]
		}
		if m.subs != nil && m.subs.alertEvents != nil {
			return m, waitAlertEventCmd(m.subs.alertEvents)
		}
		return m, nil

	case c2SubClosedMsg:
		for id, info := range m.agents {
			info.Connected = false
			m.agents[id] = info
		}
		m.statusBanner = "C2 event stream closed - agents disconnected"
		return m, nil

	case alertSubClosedMsg:
		return m, nil

	case MTTDUpdatedMsg:
		m.mttd = append([]domain.MTTDRecord(nil), msg.Records...)
		return m, nil

	case ControlResultMsg:
		if msg.Err != nil {
			m.statusBanner = fmt.Sprintf("Control %s error: %v", msg.Action, msg.Err)
		} else {
			m.statusBanner = fmt.Sprintf("Control %s acknowledged", msg.Action)
		}
		return m, nil
	}

	return m, nil
}

func (m *Model) handleAgentEvent(evt ports.AgentEvent) {
	if m.agents == nil {
		m.agents = make(map[string]ports.AgentInfo)
	}
	if m.taskAgent == nil {
		m.taskAgent = make(map[string]string)
	}

	if evt.Kind == eventAgentDisconnected {
		if evt.AgentID != "" {
			info := m.agents[evt.AgentID]
			info.AgentID = evt.AgentID
			info.Connected = false
			m.agents[evt.AgentID] = info
			m.appendLog(fmt.Sprintf("[disc:%s] agent disconnected", evt.AgentID))
		}
		return
	}

	if evt.AgentID != "" {
		info := m.agents[evt.AgentID]
		info.AgentID = evt.AgentID
		info.Connected = true
		m.agents[evt.AgentID] = info
	}

	switch evt.Kind {
	case ports.EventHeartbeat:
		if m.heartbeats == nil {
			m.heartbeats = make(map[string]domain.AgentHeartbeat)
		}
		m.heartbeats[evt.AgentID] = domain.AgentHeartbeat{
			RangeID:       m.rangeState.RangeID,
			AgentID:       evt.AgentID,
			CPUPct:        evt.CPUPct,
			MemoryMB:      evt.MemoryMB,
			ActiveWorkers: evt.ActiveWorkers,
			QueueDepth:    evt.QueueDepth,
			Timestamp:     time.Now().UTC(),
		}
		m.appendLog(fmt.Sprintf("[hb:%s] cpu=%.1f%% mem=%dMB workers=%d queue=%d",
			evt.AgentID, evt.CPUPct, evt.MemoryMB, evt.ActiveWorkers, evt.QueueDepth))
	case eventTaskQueued:
		if evt.TaskID != "" {
			if evt.AgentID != "" {
				m.taskAgent[evt.TaskID] = evt.AgentID
			}
			if !containsString(m.runningTasks, evt.TaskID) && !containsString(m.queuedTasks, evt.TaskID) {
				m.queuedTasks = append(m.queuedTasks, evt.TaskID)
			}
		}
		m.appendLog(fmt.Sprintf("[queue:%s] task=%s mitre=%s target=%s",
			evt.AgentID, evt.TaskID, evt.MitreTechniqueID, evt.TargetHost))
	case ports.EventTaskStarted:
		if evt.TaskID != "" {
			if evt.AgentID != "" {
				m.taskAgent[evt.TaskID] = evt.AgentID
			}
			m.queuedTasks = removeString(m.queuedTasks, evt.TaskID)
			if !containsString(m.runningTasks, evt.TaskID) {
				m.runningTasks = append(m.runningTasks, evt.TaskID)
			}
			m.latestTaskID = evt.TaskID
		}
		m.appendLog(fmt.Sprintf("[start:%s] task=%s mitre=%s target=%s hash=%.12s",
			evt.AgentID, evt.TaskID, evt.MitreTechniqueID, evt.TargetHost, evt.ProcessCmdHash))
	case ports.EventTaskLog:
		m.appendLog(fmt.Sprintf("[%s:%s] %s", evt.TaskID, evt.Stream, evt.Chunk))
	case ports.EventTaskCompleted:
		if evt.TaskID != "" {
			m.queuedTasks = removeString(m.queuedTasks, evt.TaskID)
			m.runningTasks = removeString(m.runningTasks, evt.TaskID)
			delete(m.pausedTasks, evt.TaskID)
			if m.latestTaskID == evt.TaskID {
				if len(m.runningTasks) > 0 {
					m.latestTaskID = m.runningTasks[len(m.runningTasks)-1]
				} else {
					m.latestTaskID = ""
				}
			}
		}
		m.appendLog(fmt.Sprintf("[done:%s] task=%s exit=%d %s",
			evt.AgentID, evt.TaskID, evt.ExitCode, evt.ErrorMessage))
	}
}

func (m Model) selectTaskForAbort() string {
	if len(m.runningTasks) > 0 {
		return m.runningTasks[len(m.runningTasks)-1]
	}
	if len(m.queuedTasks) > 0 {
		return m.queuedTasks[len(m.queuedTasks)-1]
	}
	return ""
}

func (m Model) selectTaskForPause() string {
	for i := len(m.queuedTasks) - 1; i >= 0; i-- {
		if !m.pausedTasks[m.queuedTasks[i]] {
			return m.queuedTasks[i]
		}
	}
	if len(m.queuedTasks) > 0 {
		return m.queuedTasks[len(m.queuedTasks)-1]
	}
	if len(m.runningTasks) > 0 {
		return m.runningTasks[len(m.runningTasks)-1]
	}
	return ""
}

func (m Model) selectTaskForResume() string {
	for _, id := range m.queuedTasks {
		if m.pausedTasks[id] {
			return id
		}
	}
	for id := range m.pausedTasks {
		return id
	}
	if len(m.queuedTasks) > 0 {
		return m.queuedTasks[0]
	}
	if len(m.runningTasks) > 0 {
		return m.runningTasks[len(m.runningTasks)-1]
	}
	return ""
}

func containsString(list []string, needle string) bool {
	for _, item := range list {
		if item == needle {
			return true
		}
	}
	return false
}

func removeString(list []string, needle string) []string {
	for i, item := range list {
		if item == needle {
			return append(list[:i], list[i+1:]...)
		}
	}
	return list
}

func (m *Model) appendLog(line string) {
	m.logs = append(m.logs, line)
	if len(m.logs) > maxStreamLines {
		m.logs = m.logs[len(m.logs)-maxStreamLines:]
	}
}

func (m Model) connectedAgentIDs(preferredAgentID string) ([]string, error) {
	seen := make(map[string]bool)
	var connected []string
	for id, info := range m.agents {
		if info.Connected {
			seen[id] = true
			connected = append(connected, id)
		}
	}
	if m.c2 != nil {
		for _, a := range m.c2.ListAgents() {
			if _, known := m.agents[a.AgentID]; known {
				continue
			}
			if a.Connected && !seen[a.AgentID] {
				seen[a.AgentID] = true
				connected = append(connected, a.AgentID)
			}
		}
	}
	sort.Strings(connected)

	if len(connected) == 0 {
		return nil, errors.New("no connected agents")
	}
	if preferredAgentID != "" {
		if seen[preferredAgentID] {
			return []string{preferredAgentID}, nil
		}
		return nil, fmt.Errorf("no connected agents matching %q", preferredAgentID)
	}
	return connected, nil
}

func (m Model) dispatchControlCmd(directive ports.ControlDirective) tea.Cmd {
	return m.dispatchControlToAgent(directive, "")
}

func (m Model) dispatchControlToAgent(directive ports.ControlDirective, preferredAgentID string) tea.Cmd {
	if m.c2 == nil {
		return nil
	}
	c2 := m.c2
	agents, resolveErr := m.connectedAgentIDs(preferredAgentID)
	return func() tea.Msg {
		if resolveErr != nil {
			return ControlResultMsg{Action: directive.Action, Err: resolveErr}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		for _, id := range agents {
			if err := c2.SendControl(ctx, id, directive); err != nil {
				return ControlResultMsg{Action: directive.Action, Err: err}
			}
		}
		return ControlResultMsg{Action: directive.Action}
	}
}

func (m Model) dispatchPingCmd() tea.Cmd {
	if m.c2 == nil {
		return nil
	}
	c2 := m.c2
	agents, resolveErr := m.connectedAgentIDs("")
	return func() tea.Msg {
		if resolveErr != nil {
			return ControlResultMsg{Action: ports.ControlActionType("ping"), Err: resolveErr}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		for _, id := range agents {
			if err := c2.Ping(ctx, id); err != nil {
				return ControlResultMsg{Action: ports.ControlActionType("ping"), Err: err}
			}
		}
		return ControlResultMsg{Action: ports.ControlActionType("ping")}
	}
}

func waitC2EventCmd(ch <-chan ports.AgentEvent) tea.Cmd {
	return func() tea.Msg {
		evt, ok := <-ch
		if !ok {
			return c2SubClosedMsg{}
		}
		return AgentEventMsg{Event: evt}
	}
}

func waitAlertEventCmd(ch <-chan domain.AlertEvent) tea.Cmd {
	return func() tea.Msg {
		alert, ok := <-ch
		if !ok {
			return alertSubClosedMsg{}
		}
		return AlertEventMsg{Alert: alert}
	}
}

func scheduleRefreshTickCmd() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg {
		return refreshTickMsg(t)
	})
}

func fetchStateSnapshotCmd(store ports.StatePort, rangeID string) tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		rs, err := store.GetRange(ctx, rangeID)
		if err != nil {
			return stateSnapshotMsg{Err: err}
		}
		records, err := store.ListMTTD(ctx, rangeID)
		if err != nil {
			return stateSnapshotMsg{Err: err}
		}
		logs, err := store.ListExecutionLogs(ctx, rangeID, maxStreamLines)
		if err != nil {
			return stateSnapshotMsg{Err: err}
		}
		heartbeats, err := store.ListAgentHeartbeats(ctx, rangeID, 32)
		if err != nil {
			return stateSnapshotMsg{Err: err}
		}
		return stateSnapshotMsg{
			RangeState: rs,
			Records:    records,
			Logs:       logs,
			Heartbeats: heartbeats,
		}
	}
}

// View implements tea.Model returning a Bubble Tea v2 tea.View.
func (m Model) View() tea.View {
	score := engine.ComputeScorecard(m.mttd)

	headerStyle := lipgloss.NewStyle().
		Bold(true).
		Foreground(lipgloss.Color("230")).
		Background(lipgloss.Color("62")).
		Padding(0, 1)

	stateBadge := "ACTIVE"
	if m.paused {
		stateBadge = "PAUSED"
	}
	header := headerStyle.Render(fmt.Sprintf(
		"METEOR Command Center | Range: %s (%s) | Mode: %s | Detection: %.0f%% (%d/%d) | Mean MTTD: %s",
		m.rangeState.RangeID,
		m.rangeState.Status,
		stateBadge,
		score.DetectionRatePct,
		score.DetectedSteps,
		score.TotalSteps,
		score.MeanMTTD.Round(time.Millisecond),
	))

	paneWidth := max(30, (m.width-4)/2)
	nodesBox := m.renderPanel("Topology & Agents", m.renderNodesContent(), m.activePane == 0, paneWidth)
	mttdBox := m.renderPanel("Attack & Multi-Key MTTD", m.renderMTTDContent(score), m.activePane == 1, paneWidth)
	topRow := lipgloss.JoinHorizontal(lipgloss.Top, nodesBox, " ", mttdBox)

	fullWidth := max(62, m.width-2)
	streamBox := m.renderPanel("SIEM Alerts & Execution Logs", m.renderStreamsContent(), m.activePane == 2, fullWidth)

	footerStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("245")).Padding(0, 1)
	footer := footerStyle.Render(m.statusBanner)

	body := lipgloss.JoinVertical(lipgloss.Left, header, "", topRow, "", streamBox, "", footer)
	v := tea.NewView(body)
	v.AltScreen = true
	v.WindowTitle = "METEOR Command Center"
	return v
}

func (m Model) renderPanel(title, content string, focused bool, width int) string {
	borderColor := lipgloss.Color("240")
	titleColor := lipgloss.Color("252")
	if focused {
		borderColor = lipgloss.Color("86")
		titleColor = lipgloss.Color("86")
	}

	titleStr := lipgloss.NewStyle().Bold(true).Foreground(titleColor).Render(title)
	boxStyle := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(borderColor).
		Padding(0, 1).
		Width(width)

	return boxStyle.Render(titleStr + "\n" + content)
}

func (m Model) renderNodesContent() string {
	if len(m.rangeState.Topology.Nodes) == 0 && len(m.agents) == 0 {
		return "(no topology nodes loaded)"
	}

	var lines []string
	for _, n := range m.rangeState.Topology.Nodes {
		ip := "-"
		if len(n.Interfaces) > 0 {
			ip = n.Interfaces[0].IP
		}
		agentTag := ""
		if a, ok := m.agents[n.ID]; ok {
			if a.Connected {
				agentTag = " [C2:ONLINE]"
			} else {
				agentTag = " [C2:OFFLINE]"
			}
		}
		hbTag := ""
		if hb, ok := m.heartbeats[n.ID]; ok {
			hbTag = fmt.Sprintf(" cpu=%.1f%% mem=%dMB", hb.CPUPct, hb.MemoryMB)
		}
		lines = append(lines, fmt.Sprintf("- %s (%s) roles=%s%s%s", n.ID, ip, strings.Join(n.Roles, ","), agentTag, hbTag))
	}

	// Include any connected C2 agent not present in topology nodes.
	extra := make([]string, 0)
	for id, a := range m.agents {
		if !m.hasNode(id) {
			state := "offline"
			if a.Connected {
				state = "online"
			}
			extra = append(extra, fmt.Sprintf("- agent %s (%s)", id, state))
		}
	}
	sort.Strings(extra)
	lines = append(lines, extra...)
	return strings.Join(lines, "\n")
}

func (m Model) hasNode(nodeID string) bool {
	for _, n := range m.rangeState.Topology.Nodes {
		if n.ID == nodeID {
			return true
		}
	}
	return false
}

func (m Model) renderMTTDContent(score engine.MTTDScorecard) string {
	var lines []string
	if len(m.runningTasks) > 0 || len(m.queuedTasks) > 0 {
		lines = append(lines, fmt.Sprintf("Tasks: active=%d queued=%d", len(m.runningTasks), len(m.queuedTasks)))
	}
	if len(m.mttd) == 0 {
		lines = append(lines, "No attack steps recorded yet.\nWaiting for meteor load...")
		return strings.Join(lines, "\n")
	}

	for _, r := range m.mttd {
		status := "PENDING"
		if d, ok := r.TimeToAlert(); ok {
			status = fmt.Sprintf("DETECTED (%s)", d.Round(time.Millisecond))
		}
		lines = append(lines, fmt.Sprintf("- %s | %s | %s", r.MitreTechniqueID, r.TargetHost, status))
	}
	lines = append(lines, fmt.Sprintf("Summary: min=%s mean=%s max=%s",
		score.MinMTTD.Round(time.Millisecond),
		score.MeanMTTD.Round(time.Millisecond),
		score.MaxMTTD.Round(time.Millisecond),
	))
	return strings.Join(lines, "\n")
}

func (m Model) renderStreamsContent() string {
	var lines []string
	for _, a := range m.alerts {
		lines = append(lines, fmt.Sprintf("[ALERT:%s] host=%s mitre=%v rule=%s (%s)",
			a.Provider, a.SourceIP, a.MitreIDs, a.RuleID, a.Description))
	}
	lines = append(lines, m.logs...)
	if len(lines) == 0 {
		return "Awaiting SIEM webhooks and meteor-bot telemetry..."
	}
	return strings.Join(lines, "\n")
}
