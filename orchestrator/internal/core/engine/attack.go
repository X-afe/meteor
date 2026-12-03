// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"fmt"
	"strings"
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

// AttackEngine schedules scenario steps in dependency order over AgentC2Port and records MTTD entries.
type AttackEngine struct {
	c2    ports.AgentC2Port
	state ports.StatePort
}

// NewAttackEngine constructs an AttackEngine backed by AgentC2Port and StatePort.
func NewAttackEngine(c2 ports.AgentC2Port, state ports.StatePort) *AttackEngine {
	return &AttackEngine{
		c2:    c2,
		state: state,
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

	execAgentID, err := resolveExecutorAgent(scenario, topo)
	if err != nil {
		return nil, err
	}

	ordered, err := topoSortSteps(scenario.Steps)
	if err != nil {
		return nil, err
	}

	if _, err := e.c2.WaitForAgent(ctx, execAgentID); err != nil {
		return nil, fmt.Errorf("engine: wait for executor agent %q: %w", execAgentID, err)
	}

	events, cancelSub := e.c2.SubscribeEvents(ctx)
	defer cancelSub()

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

		targetHost := resolveTargetHost(step.TargetRef, scenario.Selectors, topo)
		taskID := fmt.Sprintf("%s-%s-%d", rangeID, step.ID, time.Now().UnixNano())

		err := e.c2.DispatchTask(ctx, execAgentID, ports.TaskDispatch{
			TaskID:           taskID,
			MitreTechniqueID: step.TechniqueID,
			TargetHost:       targetHost,
			Executor:         step.Executor,
			Payload:          step.Command,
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
			case ports.EventTaskCompleted:
				outcome.ExitCode = evt.ExitCode
				outcome.ErrorMessage = evt.ErrorMessage
				return outcome, nil
			}
		}
	}
}

func resolveExecutorAgent(scenario domain.Scenario, topo domain.Topology) (string, error) {
	if sel, ok := scenario.Selectors["executor_node"]; ok {
		if nodeID := matchSelector(sel, topo.Nodes); nodeID != "" {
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

func resolveTargetHost(targetRef string, selectors map[string]domain.NodeSelector, topo domain.Topology) string {
	sel, ok := selectors[targetRef]
	if ok {
		for _, node := range topo.Nodes {
			if nodeMatchesSelector(node, sel) {
				if len(node.Interfaces) > 0 && node.Interfaces[0].IP != "" {
					return node.Interfaces[0].IP
				}
				return node.ID
			}
		}
	}
	return targetRef
}

func matchSelector(sel domain.NodeSelector, nodes []domain.Node) string {
	for _, node := range nodes {
		if nodeMatchesSelector(node, sel) {
			return node.ID
		}
	}
	return ""
}

func nodeMatchesSelector(node domain.Node, sel domain.NodeSelector) bool {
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
	if sel.OS != "" && !imageMatchesOS(node.Image, sel.OS) {
		return false
	}
	return true
}

func imageMatchesOS(image, osName string) bool {
	img := strings.ToLower(strings.TrimSpace(image))
	want := strings.ToLower(strings.TrimSpace(osName))
	if want == "" {
		return true
	}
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
