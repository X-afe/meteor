// SPDX-License-Identifier: MPL-2.0

package c2

import (
	"context"
	"fmt"
	"sync"

	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

const (
	// Memory budgets for the events that a subscriber has not read yet.
	maxPendingStreamBytes    = 64 << 20
	maxPendingLifecycleBytes = 16 << 20

	// maxDroppedLogEntries caps per-task entries retained when tasks crash or never complete.
	maxDroppedLogEntries = 1024

	// maxDroppedKeyBytes caps (AgentID, TaskID) key length stored in droppedLogs so
	// oversized IDs from a misbehaving agent fold into droppedOverflow instead.
	maxDroppedKeyBytes = 512

	// eventOverheadBytes approximates the size of an AgentEvent without its variable-length text.
	eventOverheadBytes = 256
)

type taskKey struct {
	agentID string
	taskID  string
}

type queuedEvent struct {
	evt    ports.AgentEvent
	stream bool
}

// eventQueue decouples one subscriber from the agent streams: push never blocks, and a slow
// subscriber delays only itself. Logs and heartbeats have their own budget, so they cannot crowd out
// the events that drive a scenario (queued, started, completed, disconnected). If the lifecycle
// budget itself overflows, the queue closes immediately so callers fail fast instead of hanging.
type eventQueue struct {
	out      chan ports.AgentEvent
	wake     chan struct{}
	overflow chan struct{}

	mu              sync.Mutex
	pending         []queuedEvent
	streamBytes     int
	lifecycleBytes  int
	streamLimit     int
	lifecycleLimit  int
	droppedLogLimit int
	droppedLogs     map[taskKey]int
	droppedOverflow int
	overflowed      bool
}

func newEventQueue() *eventQueue {
	return &eventQueue{
		out:             make(chan ports.AgentEvent),
		wake:            make(chan struct{}, 1),
		overflow:        make(chan struct{}),
		streamLimit:     maxPendingStreamBytes,
		lifecycleLimit:  maxPendingLifecycleBytes,
		droppedLogLimit: maxDroppedLogEntries,
		droppedLogs:     make(map[taskKey]int),
	}
}

func isStreamEvent(evt ports.AgentEvent) bool {
	return evt.Kind == ports.EventTaskLog || evt.Kind == ports.EventHeartbeat
}

func eventSize(evt ports.AgentEvent) int {
	return eventOverheadBytes +
		len(evt.AgentID) +
		len(evt.Kind) +
		len(evt.TaskID) +
		len(evt.TargetHost) +
		len(evt.MitreTechniqueID) +
		len(evt.ProcessCmdHash) +
		len(evt.Stream) +
		len(evt.Chunk) +
		len(evt.ErrorMessage)
}

func formatDroppedLogNotice(n int, overflow bool) string {
	unit := "lines"
	if n == 1 {
		unit = "line"
	}
	if overflow {
		return fmt.Sprintf("[meteor] %d log %s dropped (overflow from untracked or disconnected tasks): output was faster than its processing", n, unit)
	}
	return fmt.Sprintf("[meteor] %d log %s dropped: output was faster than its processing", n, unit)
}

// push queues evt in arrival order. When log lines of a task were dropped, a synthetic log event
// reporting how many is queued just before its completion and charged to the lifecycle budget so it
// never consumes streamBytes. Lifecycle overflow shuts the queue down immediately.
func (q *eventQueue) push(evt ports.AgentEvent) {
	size := eventSize(evt)

	q.mu.Lock()
	defer q.mu.Unlock()

	if q.overflowed {
		return
	}

	if isStreamEvent(evt) {
		if size > q.streamLimit-q.streamBytes {
			if evt.Kind == ports.EventTaskLog {
				q.recordDroppedLogLocked(evt.AgentID, evt.TaskID)
			}
			return
		}
		q.appendLocked(evt, true)
	} else {
		if evt.Kind == EventAgentDisconnected {
			for k, n := range q.droppedLogs {
				if k.agentID == evt.AgentID {
					q.droppedOverflow += n
					delete(q.droppedLogs, k)
				}
			}
		}

		var notices []ports.AgentEvent
		var key taskKey
		totalSize := size
		if evt.Kind == ports.EventTaskCompleted {
			key = taskKey{agentID: evt.AgentID, taskID: evt.TaskID}
			if n := q.droppedLogs[key]; n > 0 {
				notice := ports.AgentEvent{
					AgentID: evt.AgentID,
					Kind:    ports.EventTaskLog,
					TaskID:  evt.TaskID,
					Stream:  "stderr",
					Chunk:   formatDroppedLogNotice(n, false),
				}
				notices = append(notices, notice)
				totalSize += eventSize(notice)
			}
			if q.droppedOverflow > 0 {
				notice := ports.AgentEvent{
					AgentID: evt.AgentID,
					Kind:    ports.EventTaskLog,
					TaskID:  evt.TaskID,
					Stream:  "stderr",
					Chunk:   formatDroppedLogNotice(q.droppedOverflow, true),
				}
				notices = append(notices, notice)
				totalSize += eventSize(notice)
			}
		}

		if totalSize > q.lifecycleLimit-q.lifecycleBytes {
			q.failOverflowLocked()
			return
		}
		if evt.Kind == ports.EventTaskCompleted {
			delete(q.droppedLogs, key)
			q.droppedOverflow = 0
		}
		for _, notice := range notices {
			q.appendLocked(notice, false)
		}
		q.appendLocked(evt, false)
	}

	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// recordDroppedLogLocked requires q.mu.
func (q *eventQueue) recordDroppedLogLocked(agentID, taskID string) {
	key := taskKey{agentID: agentID, taskID: taskID}
	if _, exists := q.droppedLogs[key]; exists {
		q.droppedLogs[key]++
		return
	}
	if len(agentID)+len(taskID) <= maxDroppedKeyBytes && len(q.droppedLogs) < q.droppedLogLimit {
		q.droppedLogs[key] = 1
		return
	}
	q.droppedOverflow++
}

// failOverflowLocked requires q.mu.
func (q *eventQueue) failOverflowLocked() {
	q.overflowed = true
	q.pending = nil
	clear(q.droppedLogs)
	q.droppedOverflow = 0
	q.streamBytes = 0
	q.lifecycleBytes = 0
	close(q.overflow)
}

// appendLocked requires q.mu.
func (q *eventQueue) appendLocked(evt ports.AgentEvent, stream bool) {
	item := queuedEvent{evt: evt, stream: stream}
	q.pending = append(q.pending, item)
	q.accountLocked(item, 1)
}

// accountLocked requires q.mu.
func (q *eventQueue) accountLocked(item queuedEvent, sign int) {
	delta := sign * eventSize(item.evt)
	if item.stream {
		q.streamBytes += delta
	} else {
		q.lifecycleBytes += delta
	}
}

// run delivers queued events until ctx is done or lifecycle overflow triggers, then closes out.
func (q *eventQueue) run(ctx context.Context) {
	defer close(q.out)
	for {
		q.mu.Lock()
		if q.overflowed {
			q.mu.Unlock()
			return
		}
		batch := q.pending
		q.pending = nil
		q.mu.Unlock()

		for i, item := range batch {
			select {
			case <-ctx.Done():
				return
			case <-q.overflow:
				return
			case q.out <- item.evt:
			}
			batch[i] = queuedEvent{}
			q.mu.Lock()
			if q.overflowed {
				q.mu.Unlock()
				return
			}
			q.accountLocked(item, -1)
			q.mu.Unlock()
		}
		if len(batch) > 0 {
			continue
		}

		select {
		case <-ctx.Done():
			return
		case <-q.overflow:
			return
		case <-q.wake:
		}
	}
}
