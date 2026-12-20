// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

const maxARTYAMLFileBytes = 1 << 20 // 1 MiB

// AttackStepOutcome captures the completion status of a scenario step.
type AttackStepOutcome struct {
	StepID       string
	TaskID       string
	AgentID      string
	ExitCode     int32
	ErrorMessage string
	CommandHash  string
}

// QueuedTaskInfo describes a dispatched scenario task awaiting execution on an agent.
type QueuedTaskInfo struct {
	TaskID           string
	StepID           string
	AgentID          string
	TargetHost       string
	MitreTechniqueID string
	Priority         int
}

// ImageOSResolver resolves a node's image identifier to its guest OS ("linux" or "windows").
// Returning an empty string falls back to image-name heuristics.
type ImageOSResolver func(imageName string) string

// AttackEngine schedules scenario steps in dependency waves over AgentC2Port and records MTTD entries.
type AttackEngine struct {
	c2                 ports.AgentC2Port
	state              ports.StatePort
	externalHeartbeats bool
	osResolver         ImageOSResolver
	scenarioDir        string

	mu              sync.RWMutex
	queued          []QueuedTaskInfo
	dispatchedIDs   []string
	dispatchedSet   map[string]bool
	onTaskQueuedFns func(QueuedTaskInfo)
}

// NewAttackEngine constructs an AttackEngine backed by AgentC2Port and StatePort.
func NewAttackEngine(c2 ports.AgentC2Port, state ports.StatePort) *AttackEngine {
	return &AttackEngine{
		c2:    c2,
		state: state,
	}
}

// SetImageOSResolver attaches an optional image-to-OS resolver (for example backed by images.Store).
func (e *AttackEngine) SetImageOSResolver(fn ImageOSResolver) {
	e.osResolver = fn
}

// SetScenarioDir sets the base directory used to safely resolve relative external ART YAML paths.
func (e *AttackEngine) SetScenarioDir(dir string) {
	e.scenarioDir = strings.TrimSpace(dir)
}

// SetOnTaskQueued registers an optional callback invoked whenever a step is dispatched to an agent queue.
func (e *AttackEngine) SetOnTaskQueued(fn func(QueuedTaskInfo)) {
	e.mu.Lock()
	e.onTaskQueuedFns = fn
	e.mu.Unlock()
}

// QueuedTasks returns a snapshot of tasks currently dispatched to agent queues and not yet started.
func (e *AttackEngine) QueuedTasks() []QueuedTaskInfo {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]QueuedTaskInfo, len(e.queued))
	copy(out, e.queued)
	return out
}

// DispatchedTaskIDs returns the task IDs dispatched during the latest RunScenario invocation.
func (e *AttackEngine) DispatchedTaskIDs() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]string, len(e.dispatchedIDs))
	copy(out, e.dispatchedIDs)
	return out
}

// HasDispatchedTaskID reports whether taskID was dispatched during the current RunScenario run.
func (e *AttackEngine) HasDispatchedTaskID(taskID string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.dispatchedSet[taskID]
}

func (e *AttackEngine) resetRunTracking() {
	e.mu.Lock()
	e.queued = nil
	e.dispatchedIDs = nil
	e.dispatchedSet = make(map[string]bool)
	e.mu.Unlock()
}

func (e *AttackEngine) registerDispatchedTask(taskID string) {
	e.mu.Lock()
	if e.dispatchedSet == nil {
		e.dispatchedSet = make(map[string]bool)
	}
	if !e.dispatchedSet[taskID] {
		e.dispatchedSet[taskID] = true
		e.dispatchedIDs = append(e.dispatchedIDs, taskID)
	}
	e.mu.Unlock()
}

func (e *AttackEngine) unregisterDispatchedTask(taskID string) {
	e.mu.Lock()
	delete(e.dispatchedSet, taskID)
	for i, id := range e.dispatchedIDs {
		if id == taskID {
			e.dispatchedIDs = append(e.dispatchedIDs[:i], e.dispatchedIDs[i+1:]...)
			break
		}
	}
	e.mu.Unlock()
}

func (e *AttackEngine) addQueuedTask(info QueuedTaskInfo) {
	e.mu.Lock()
	e.queued = append(e.queued, info)
	cb := e.onTaskQueuedFns
	e.mu.Unlock()
	if cb != nil {
		cb(info)
	}
}

func (e *AttackEngine) removeQueuedTask(taskID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, q := range e.queued {
		if q.TaskID == taskID {
			e.queued = append(e.queued[:i], e.queued[i+1:]...)
			return
		}
	}
}

func (e *AttackEngine) clearQueuedTasks() {
	e.mu.Lock()
	e.queued = nil
	e.mu.Unlock()
}

// SetExternalHeartbeatRecorder configures whether an outer session (such as `meteor load`)
// already runs StartHeartbeatRecorder so RunScenario avoids duplicate heartbeat writes.
func (e *AttackEngine) SetExternalHeartbeatRecorder(enabled bool) {
	e.externalHeartbeats = enabled
}

// StartHeartbeatRecorder subscribes to AgentC2Port events and persists every agent heartbeat
// for rangeID until ctx is canceled or the returned stop function is called.
func StartHeartbeatRecorder(ctx context.Context, c2 ports.AgentC2Port, state ports.StatePort, rangeID string) func() {
	if c2 == nil || state == nil || strings.TrimSpace(rangeID) == "" {
		return func() {}
	}
	subCtx, cancelCtx := context.WithCancel(ctx)
	events, cancelSub := c2.SubscribeEvents(subCtx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cancelSub()
		for {
			select {
			case <-subCtx.Done():
				return
			case evt, ok := <-events:
				if !ok {
					return
				}
				if evt.Kind != ports.EventHeartbeat || strings.TrimSpace(evt.AgentID) == "" {
					continue
				}
				_ = state.RecordAgentHeartbeat(subCtx, domain.AgentHeartbeat{
					RangeID:       rangeID,
					AgentID:       evt.AgentID,
					CPUPct:        evt.CPUPct,
					MemoryMB:      evt.MemoryMB,
					ActiveWorkers: evt.ActiveWorkers,
					QueueDepth:    evt.QueueDepth,
					Timestamp:     time.Now().UTC(),
				})
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			cancelCtx()
			cancelSub()
			<-done
		})
	}
}

// RunScenario resolves scenario selectors against topo, executes independent DAG waves concurrently
// while honoring depends_on and delay_sec, and records initial MTTD records when tasks start.
func (e *AttackEngine) RunScenario(
	ctx context.Context,
	rangeID string,
	topo domain.Topology,
	scenario domain.Scenario,
) ([]AttackStepOutcome, error) {
	if e.c2 == nil || e.state == nil {
		return nil, fmt.Errorf("engine: AttackEngine requires non-nil c2 and state ports")
	}

	defaultExecAgentID, err := resolveExecutorAgent(scenario, topo, e.osResolver)
	if err != nil {
		return nil, err
	}

	if _, err := topoSortSteps(scenario.Steps); err != nil {
		return nil, err
	}

	e.resetRunTracking()
	defer e.clearQueuedTasks()

	if !e.externalHeartbeats {
		stopHB := StartHeartbeatRecorder(ctx, e.c2, e.state, rangeID)
		defer stopHB()
	}

	events, cancelSub := e.c2.SubscribeEvents(ctx)
	defer cancelSub()

	byID := make(map[string]domain.ScenarioStep, len(scenario.Steps))
	inDegree := make(map[string]int, len(scenario.Steps))
	dependents := make(map[string][]string, len(scenario.Steps))
	for _, step := range scenario.Steps {
		byID[step.ID] = step
		inDegree[step.ID] = len(step.DependsOn)
		for _, dep := range step.DependsOn {
			dependents[dep] = append(dependents[dep], step.ID)
		}
	}

	type inFlightStep struct {
		step       domain.ScenarioStep
		agentID    string
		targetHost string
		outcome    AttackStepOutcome
	}
	type delayedStep struct {
		step    domain.ScenarioStep
		readyAt time.Time
	}

	waitedAgents := make(map[string]bool)
	inFlight := make(map[string]*inFlightStep, len(scenario.Steps))
	var pendingDelayed []delayedStep
	outcomes := make([]AttackStepOutcome, 0, len(scenario.Steps))

	dispatchStep := func(step domain.ScenarioStep) error {
		execAgentID := resolveStepExecutorAgent(step, scenario.Selectors, topo, defaultExecAgentID, e.osResolver)
		if !waitedAgents[execAgentID] {
			if _, err := e.c2.WaitForAgent(ctx, execAgentID); err != nil {
				return fmt.Errorf("engine: wait for executor agent %q: %w", execAgentID, err)
			}
			waitedAgents[execAgentID] = true
		}

		rawPayload, err := loadStepPayload(step.Command, e.scenarioDir)
		if err != nil {
			return fmt.Errorf("engine: step %q: %w", step.ID, err)
		}

		targetHost := resolveTargetHost(step.TargetRef, scenario.Selectors, topo, e.osResolver)
		renderedCmd := renderStepCommand(rawPayload, step.TargetRef, targetHost, scenario.Selectors, topo, e.osResolver)
		taskID := fmt.Sprintf("%s-%s-%d", rangeID, step.ID, time.Now().UnixNano())

		inFlight[taskID] = &inFlightStep{
			step:       step,
			agentID:    execAgentID,
			targetHost: targetHost,
			outcome: AttackStepOutcome{
				StepID:  step.ID,
				TaskID:  taskID,
				AgentID: execAgentID,
			},
		}

		e.registerDispatchedTask(taskID)
		if err := e.c2.DispatchTask(ctx, execAgentID, ports.TaskDispatch{
			TaskID:           taskID,
			MitreTechniqueID: step.TechniqueID,
			ArtTest:          step.ArtTest,
			TargetHost:       targetHost,
			Executor:         step.Executor,
			Payload:          renderedCmd,
			TimeoutSec:       step.TimeoutSec,
			Priority:         step.Priority,
		}); err != nil {
			delete(inFlight, taskID)
			e.unregisterDispatchedTask(taskID)
			return fmt.Errorf("engine: dispatch step %q: %w", step.ID, err)
		}

		e.addQueuedTask(QueuedTaskInfo{
			TaskID:           taskID,
			StepID:           step.ID,
			AgentID:          execAgentID,
			TargetHost:       targetHost,
			MitreTechniqueID: step.TechniqueID,
			Priority:         step.Priority,
		})
		return nil
	}

	scheduleReady := func(steps []domain.ScenarioStep) error {
		now := time.Now()
		for _, step := range steps {
			if step.DelaySec > 0 {
				pendingDelayed = append(pendingDelayed, delayedStep{
					step:    step,
					readyAt: now.Add(time.Duration(step.DelaySec) * time.Second),
				})
				continue
			}
			if err := dispatchStep(step); err != nil {
				return err
			}
		}
		return nil
	}

	var initialWave []domain.ScenarioStep
	for _, step := range scenario.Steps {
		if inDegree[step.ID] == 0 {
			initialWave = append(initialWave, step)
		}
	}
	if err := scheduleReady(initialWave); err != nil {
		return outcomes, err
	}

	for len(inFlight) > 0 || len(pendingDelayed) > 0 {
		var delayTimer *time.Timer
		var delayCh <-chan time.Time
		if len(pendingDelayed) > 0 {
			earliest := pendingDelayed[0].readyAt
			for _, d := range pendingDelayed[1:] {
				if d.readyAt.Before(earliest) {
					earliest = d.readyAt
				}
			}
			waitDur := time.Until(earliest)
			if waitDur < 0 {
				waitDur = 0
			}
			delayTimer = time.NewTimer(waitDur)
			delayCh = delayTimer.C
		}

		stopTimer := func() {
			if delayTimer != nil {
				delayTimer.Stop()
			}
		}

		select {
		case <-ctx.Done():
			stopTimer()
			return outcomes, ctx.Err()

		case <-delayCh:
			stopTimer()
			now := time.Now()
			var due []domain.ScenarioStep
			remaining := pendingDelayed[:0]
			for _, d := range pendingDelayed {
				if !d.readyAt.After(now) {
					due = append(due, d.step)
				} else {
					remaining = append(remaining, d)
				}
			}
			pendingDelayed = remaining
			for _, step := range due {
				if err := dispatchStep(step); err != nil {
					return outcomes, err
				}
			}

		case evt, ok := <-events:
			stopTimer()
			if !ok {
				return outcomes, fmt.Errorf("engine: C2 event stream closed with %d in-flight step(s)", len(inFlight))
			}
			entry, exists := inFlight[evt.TaskID]
			if !exists {
				continue
			}

			switch evt.Kind {
			case ports.EventTaskStarted:
				e.removeQueuedTask(evt.TaskID)
				entry.outcome.CommandHash = evt.ProcessCmdHash
				started := evt.StartedAt
				if started.IsZero() {
					started = time.Now().UTC()
				}
				host := evt.TargetHost
				if host == "" {
					host = entry.targetHost
				}
				rec := domain.MTTDRecord{
					RangeID:          rangeID,
					TaskID:           evt.TaskID,
					TargetHost:       host,
					MitreTechniqueID: entry.step.TechniqueID,
					CommandHash:      evt.ProcessCmdHash,
					StartedAt:        started,
				}
				if err := e.state.RecordMTTD(ctx, rec); err != nil {
					return outcomes, fmt.Errorf("engine: record MTTD start for step %q: %w", entry.step.ID, err)
				}

			case ports.EventTaskLog:
				_ = e.state.RecordExecutionLog(ctx, domain.ExecutionLog{
					RangeID:   rangeID,
					TaskID:    evt.TaskID,
					AgentID:   entry.agentID,
					Stream:    evt.Stream,
					Chunk:     evt.Chunk,
					Timestamp: time.Now().UTC(),
				})

			case ports.EventTaskCompleted:
				e.removeQueuedTask(evt.TaskID)
				delete(inFlight, evt.TaskID)
				entry.outcome.ExitCode = evt.ExitCode
				entry.outcome.ErrorMessage = evt.ErrorMessage
				outcomes = append(outcomes, entry.outcome)
				if entry.outcome.ExitCode != 0 {
					return outcomes, fmt.Errorf("engine: step %q failed (exit=%d): %s", entry.step.ID, entry.outcome.ExitCode, entry.outcome.ErrorMessage)
				}

				var nextReady []domain.ScenarioStep
				for _, depID := range dependents[entry.step.ID] {
					inDegree[depID]--
					if inDegree[depID] == 0 {
						nextReady = append(nextReady, byID[depID])
					}
				}
				if err := scheduleReady(nextReady); err != nil {
					return outcomes, err
				}
			}
		}
	}

	return outcomes, nil
}

func isARTYAMLFilePath(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n \t;|&$><`") {
		return false
	}
	lower := strings.ToLower(trimmed)
	return strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml")
}

func loadStepPayload(command, scenarioDir string) (string, error) {
	trimmed := strings.TrimSpace(command)
	if !isARTYAMLFilePath(trimmed) {
		return command, nil
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", fmt.Errorf("invalid ART YAML path containing null byte")
	}

	baseDir := strings.TrimSpace(scenarioDir)
	if baseDir == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("resolve working directory for ART YAML path %q: %w", trimmed, err)
		}
		baseDir = cwd
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", fmt.Errorf("resolve scenario directory %q: %w", baseDir, err)
	}
	absBase = filepath.Clean(absBase)

	var absCand string
	if filepath.IsAbs(trimmed) {
		absCand = filepath.Clean(trimmed)
	} else {
		absCand = filepath.Clean(filepath.Join(absBase, trimmed))
	}

	rel, err := filepath.Rel(absBase, absCand)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("refusing ART YAML path %q escaping scenario directory", trimmed)
	}

	realBase, err := filepath.EvalSymlinks(absBase)
	if err != nil {
		return "", fmt.Errorf("resolve real scenario directory %q: %w", absBase, err)
	}
	realCand, err := filepath.EvalSymlinks(absCand)
	if err != nil {
		return "", fmt.Errorf("load ART YAML file %q: %w", trimmed, err)
	}
	realRel, err := filepath.Rel(realBase, realCand)
	if err != nil || realRel == ".." || strings.HasPrefix(realRel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("refusing ART YAML symlink %q escaping scenario directory", trimmed)
	}

	info, err := os.Stat(realCand)
	if err != nil {
		return "", fmt.Errorf("load ART YAML file %q: %w", trimmed, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("ART YAML path %q is a directory", trimmed)
	}
	if info.Size() > maxARTYAMLFileBytes {
		return "", fmt.Errorf("ART YAML file %q exceeds %d byte limit", trimmed, maxARTYAMLFileBytes)
	}

	f, err := os.Open(realCand)
	if err != nil {
		return "", fmt.Errorf("open ART YAML file %q: %w", trimmed, err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxARTYAMLFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("read ART YAML file %q: %w", trimmed, err)
	}
	if len(data) > maxARTYAMLFileBytes {
		return "", fmt.Errorf("ART YAML file %q exceeds %d byte limit", trimmed, maxARTYAMLFileBytes)
	}
	return string(data), nil
}

func resolveStepExecutorAgent(
	step domain.ScenarioStep,
	selectors map[string]domain.NodeSelector,
	topo domain.Topology,
	fallbackAgentID string,
	osResolver ImageOSResolver,
) string {
	sel, ok := selectors[step.TargetRef]
	if ok {
		for _, node := range topo.Nodes {
			if !nodeMatchesSelector(node, sel, osResolver) || !nodeHasRole(node, "meteor-bot") {
				continue
			}
			if executorMatchesNodeOS(step.Executor, node.Image, osResolver) {
				return node.ID
			}
		}
	}
	return fallbackAgentID
}

func nodeHasRole(node domain.Node, want string) bool {
	for _, r := range node.Roles {
		if strings.EqualFold(r, want) {
			return true
		}
	}
	return false
}

func executorMatchesNodeOS(executor, image string, osResolver ImageOSResolver) bool {
	switch strings.ToLower(strings.TrimSpace(executor)) {
	case "powershell", "pwsh", "command_prompt", "cmd":
		return imageMatchesOS(image, "windows", osResolver)
	case "bash", "sh":
		return imageMatchesOS(image, "linux", osResolver)
	default:
		return true
	}
}

func resolveExecutorAgent(scenario domain.Scenario, topo domain.Topology, osResolver ImageOSResolver) (string, error) {
	if sel, ok := scenario.Selectors["executor_node"]; ok {
		if nodeID := matchSelector(sel, topo.Nodes, osResolver); nodeID != "" {
			return nodeID, nil
		}
	}
	for _, node := range topo.Nodes {
		for _, r := range node.Roles {
			if strings.EqualFold(r, "meteor-bot") {
				return node.ID, nil
			}
		}
	}
	if len(topo.Nodes) > 0 {
		return topo.Nodes[0].ID, nil
	}
	return "", fmt.Errorf("engine: topology has no nodes to execute scenario")
}

func managementNetworkSet(topo domain.Topology) map[string]bool {
	mgmt := make(map[string]bool)
	for _, n := range topo.Networks {
		if n.Management {
			mgmt[n.Name] = true
		}
	}
	return mgmt
}

func resolveSelectorNode(targetRef string, selectors map[string]domain.NodeSelector, topo domain.Topology, osResolver ImageOSResolver) (domain.Node, bool) {
	sel, ok := selectors[targetRef]
	if !ok {
		return domain.Node{}, false
	}
	for _, node := range topo.Nodes {
		if nodeMatchesSelector(node, sel, osResolver) {
			return node, true
		}
	}
	return domain.Node{}, false
}

func resolveNodeTargetIP(node domain.Node, mgmtNets map[string]bool) string {
	for _, iface := range node.Interfaces {
		if !mgmtNets[iface.Network] && strings.TrimSpace(iface.IP) != "" {
			return strings.TrimSpace(iface.IP)
		}
	}
	for _, iface := range node.Interfaces {
		if strings.TrimSpace(iface.IP) != "" {
			return strings.TrimSpace(iface.IP)
		}
	}
	return node.ID
}

func resolveTargetHost(targetRef string, selectors map[string]domain.NodeSelector, topo domain.Topology, osResolver ImageOSResolver) string {
	if node, ok := resolveSelectorNode(targetRef, selectors, topo, osResolver); ok {
		return resolveNodeTargetIP(node, managementNetworkSet(topo))
	}
	return targetRef
}

func renderStepCommand(
	command string,
	targetRef string,
	targetHost string,
	selectors map[string]domain.NodeSelector,
	topo domain.Topology,
	osResolver ImageOSResolver,
) string {
	if !strings.Contains(command, "{{") {
		return command
	}
	mgmtNets := managementNetworkSet(topo)
	targetID := targetRef
	if node, ok := resolveSelectorNode(targetRef, selectors, topo, osResolver); ok {
		targetID = node.ID
	}

	replacements := []string{
		"{{target_ip}}", targetHost,
		"{{target_id}}", targetID,
	}
	names := make([]string, 0, len(selectors))
	for name := range selectors {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if node, ok := resolveSelectorNode(name, selectors, topo, osResolver); ok {
			replacements = append(
				replacements,
				"{{selector."+name+".ip}}", resolveNodeTargetIP(node, mgmtNets),
				"{{selector."+name+".id}}", node.ID,
			)
		}
	}
	return strings.NewReplacer(replacements...).Replace(command)
}

func matchSelector(sel domain.NodeSelector, nodes []domain.Node, osResolver ImageOSResolver) string {
	for _, node := range nodes {
		if nodeMatchesSelector(node, sel, osResolver) {
			return node.ID
		}
	}
	return ""
}

func nodeMatchesSelector(node domain.Node, sel domain.NodeSelector, osResolver ImageOSResolver) bool {
	roleMatch := sel.Role == ""
	for _, r := range node.Roles {
		if strings.EqualFold(r, sel.Role) {
			roleMatch = true
			break
		}
	}
	if !roleMatch {
		return false
	}
	if sel.OS != "" && !imageMatchesOS(node.Image, sel.OS, osResolver) {
		return false
	}
	return true
}

func imageMatchesOS(image, osName string, osResolver ImageOSResolver) bool {
	want := strings.ToLower(strings.TrimSpace(osName))
	if want == "" {
		return true
	}
	if osResolver != nil {
		if resolved := strings.ToLower(strings.TrimSpace(osResolver(image))); resolved != "" {
			switch want {
			case "windows", "win":
				return resolved == "windows" || resolved == "win"
			default:
				return resolved == want
			}
		}
	}
	img := strings.ToLower(strings.TrimSpace(image))
	if strings.Contains(img, want) {
		return true
	}
	switch want {
	case "windows", "win":
		return strings.Contains(img, "win")
	case "linux":
		for _, distro := range []string{"ubuntu", "debian", "kali", "rhel", "centos", "rocky", "alma", "fedora", "alpine"} {
			if strings.Contains(img, distro) {
				return true
			}
		}
	}
	return false
}

func topoSortSteps(steps []domain.ScenarioStep) ([]domain.ScenarioStep, error) {
	byID := make(map[string]domain.ScenarioStep, len(steps))
	inDegree := make(map[string]int, len(steps))
	dependents := make(map[string][]string, len(steps))
	orderIndex := make(map[string]int, len(steps))

	for i, step := range steps {
		byID[step.ID] = step
		inDegree[step.ID] = len(step.DependsOn)
		orderIndex[step.ID] = i
	}
	for _, step := range steps {
		for _, dep := range step.DependsOn {
			if _, ok := byID[dep]; !ok {
				return nil, fmt.Errorf("engine: step %q depends on unknown step %q", step.ID, dep)
			}
			dependents[dep] = append(dependents[dep], step.ID)
		}
	}

	var queue []string
	for _, step := range steps {
		if inDegree[step.ID] == 0 {
			queue = append(queue, step.ID)
		}
	}

	out := make([]domain.ScenarioStep, 0, len(steps))
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		out = append(out, byID[cur])

		for _, next := range dependents[cur] {
			inDegree[next]--
			if inDegree[next] == 0 {
				queue = append(queue, next)
			}
		}
	}

	if len(out) != len(steps) {
		return nil, fmt.Errorf("engine: scenario steps contain a dependency cycle")
	}
	_ = orderIndex
	return out, nil
}
