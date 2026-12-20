// SPDX-License-Identifier: MPL-2.0

package ports

import (
	"context"
	"time"
)

// ControlActionType identifies a live C2 execution control directive.
type ControlActionType string

const (
	ControlActionPause      ControlActionType = "pause"
	ControlActionResume     ControlActionType = "resume"
	ControlActionPrioritize ControlActionType = "prioritize"
	ControlActionAbort      ControlActionType = "abort"
)

// AgentInfo describes a registered meteor-bot agent connected to the orchestrator.
type AgentInfo struct {
	AgentID        string
	Hostname       string
	OS             string
	Arch           string
	IPAddresses    []string
	PrivilegeLevel string
	ProtoVersion   string
	Connected      bool
}

// TaskDispatch represents an offensive step payload dispatched to a meteor-bot agent.
type TaskDispatch struct {
	TaskID           string
	MitreTechniqueID string
	ArtTest          string
	TargetHost       string
	Executor         string
	Payload          string
	TimeoutSec       int
	Priority         int
}

// ControlDirective represents a live Pause, Resume, Prioritize, or Abort command.
type ControlDirective struct {
	Action           ControlActionType
	TaskID           string
	GlobalKillSwitch bool
}

// AgentEventKind classifies telemetry emitted by meteor-bot over ControlStream.
type AgentEventKind string

const (
	EventHeartbeat     AgentEventKind = "heartbeat"
	EventTaskStarted   AgentEventKind = "task_started"
	EventTaskLog       AgentEventKind = "task_log"
	EventTaskCompleted AgentEventKind = "task_completed"
)

// AgentEvent is the adapter-independent representation of a meteor-bot ControlStream event.
type AgentEvent struct {
	AgentID          string
	Kind             AgentEventKind
	CPUPct           float64
	MemoryMB         uint64
	ActiveWorkers    uint32
	QueueDepth       uint32
	TaskID           string
	StartedAt        time.Time
	TargetHost       string
	MitreTechniqueID string
	ProcessCmdHash   string
	Stream           string
	Chunk            string
	ExitCode         int32
	FinishedAt       time.Time
	ErrorMessage     string
}

// AgentC2Port abstracts bidirectional gRPC + mTLS command and telemetry streaming with meteor-bot.
type AgentC2Port interface {
	WaitForAgent(ctx context.Context, agentID string) (AgentInfo, error)
	ListAgents() []AgentInfo
	DispatchTask(ctx context.Context, agentID string, task TaskDispatch) error
	SendControl(ctx context.Context, agentID string, directive ControlDirective) error
	Ping(ctx context.Context, agentID string) error
	SubscribeEvents(ctx context.Context) (<-chan AgentEvent, func())
}
