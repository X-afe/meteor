// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

// AttackStepOutcome captures the completion status of a scenario step.
type AttackStepOutcome struct {
	StepID       string
	TaskID       string
	AgentID      string
	ExitCode     int32
	ErrorMessage string
	CommandHash  string
}

// ImageOSResolver resolves a node's image identifier to its guest OS ("linux" or "windows").
// Returning an empty string falls back to image-name heuristics.
type ImageOSResolver func(imageName string) string

// AttackEngine schedules scenario steps in dependency order over AgentC2Port and records MTTD entries.
type AttackEngine struct {
	c2                 ports.AgentC2Port
	state              ports.StatePort
	externalHeartbeats bool
	osResolver         ImageOSResolver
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

// RunScenario resolves scenario selectors against topo, executes steps respecting depends_on
// and delay_sec, and records initial MTTD records when tasks start.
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

	ordered, err := topoSortSteps(scenario.Steps)
	if err != nil {
		return nil, err
	}

	if !e.externalHeartbeats {
		stopHB := StartHeartbeatRecorder(ctx, e.c2, e.state, rangeID)
		defer stopHB()
	}

	events, cancelSub := e.c2.SubscribeEvents(ctx)
	defer cancelSub()

	waitedAgents := make(map[string]bool)
	outcomes := make([]AttackStepOutcome, 0, len(ordered))
	for _, step := range ordered {
		if step.DelaySec > 0 {
			timer := time.NewTimer(time.Duration(step.DelaySec) * time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				return outcomes, ctx.Err()
			case <-timer.C:
			}
		}

		execAgentID := resolveStepExecutorAgent(step, scenario.Selectors, topo, defaultExecAgentID, e.osResolver)
		if !waitedAgents[execAgentID] {
			if _, err := e.c2.WaitForAgent(ctx, execAgentID); err != nil {
				return outcomes, fmt.Errorf("engine: wait for executor agent %q: %w", execAgentID, err)
			}
			waitedAgents[execAgentID] = true
		}

		targetHost := resolveTargetHost(step.TargetRef, scenario.Selectors, topo, e.osResolver)
		renderedCmd := renderStepCommand(step.Command, step.TargetRef, targetHost, scenario.Selectors, topo, e.osResolver)
		taskID := fmt.Sprintf("%s-%s-%d", rangeID, step.ID, time.Now().UnixNano())

		err := e.c2.DispatchTask(ctx, execAgentID, ports.TaskDispatch{
			TaskID:           taskID,
			MitreTechniqueID: step.TechniqueID,
			ArtTest:          step.ArtTest,
			TargetHost:       targetHost,
			Executor:         step.Executor,
			Payload:          renderedCmd,
			TimeoutSec:       step.TimeoutSec,
			Priority:         step.Priority,
		})
		if err != nil {
			return outcomes, fmt.Errorf("engine: dispatch step %q: %w", step.ID, err)
		}

		outcome, err := e.awaitTaskCompletion(ctx, events, rangeID, step, taskID, execAgentID, targetHost)
		if err != nil {
			return outcomes, err
		}
		outcomes = append(outcomes, outcome)
		if outcome.ExitCode != 0 {
			return outcomes, fmt.Errorf("engine: step %q failed (exit=%d): %s", step.ID, outcome.ExitCode, outcome.ErrorMessage)
		}
	}

	return outcomes, nil
}

func (e *AttackEngine) awaitTaskCompletion(
	ctx context.Context,
	events <-chan ports.AgentEvent,
	rangeID string,
	step domain.ScenarioStep,
	taskID string,
	agentID string,
	targetHost string,
) (AttackStepOutcome, error) {
	outcome := AttackStepOutcome{
		StepID:  step.ID,
		TaskID:  taskID,
		AgentID: agentID,
	}

	for {
		select {
		case <-ctx.Done():
			return outcome, ctx.Err()
		case evt, ok := <-events:
			if !ok {
				return outcome, fmt.Errorf("engine: C2 event stream closed while running step %q", step.ID)
			}
			if evt.TaskID != taskID {
				continue
			}

			switch evt.Kind {
			case ports.EventTaskStarted:
				outcome.CommandHash = evt.ProcessCmdHash
				started := evt.StartedAt
				if started.IsZero() {
					started = time.Now().UTC()
				}
				host := evt.TargetHost
				if host == "" {
					host = targetHost
				}
				rec := domain.MTTDRecord{
					RangeID:          rangeID,
					TaskID:           taskID,
					TargetHost:       host,
					MitreTechniqueID: step.TechniqueID,
					CommandHash:      evt.ProcessCmdHash,
					StartedAt:        started,
				}
				if err := e.state.RecordMTTD(ctx, rec); err != nil {
					return outcome, fmt.Errorf("engine: record MTTD start for step %q: %w", step.ID, err)
				}
			case ports.EventTaskLog:
				_ = e.state.RecordExecutionLog(ctx, domain.ExecutionLog{
					RangeID:   rangeID,
					TaskID:    taskID,
					AgentID:   agentID,
					Stream:    evt.Stream,
					Chunk:     evt.Chunk,
					Timestamp: time.Now().UTC(),
				})
			case ports.EventTaskCompleted:
				outcome.ExitCode = evt.ExitCode
				outcome.ErrorMessage = evt.ErrorMessage
				return outcome, nil
			}
		}
	}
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
		for _, dep := range step.DependsOn {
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
