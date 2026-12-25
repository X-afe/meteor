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

	// eventOverheadBytes approximates the size of an AgentEvent without its variable-length text.
	eventOverheadBytes = 256
)

// eventQueue decouples one subscriber from the agent streams: push never blocks, and a slow
// subscriber delays only itself. Logs and heartbeats have their own budget, so they cannot crowd out
// the events that drive a scenario (queued, started, completed, disconnected).
type eventQueue struct {
	out  chan ports.AgentEvent
	wake chan struct{}

	mu             sync.Mutex
	pending        []ports.AgentEvent
	streamBytes    int
	lifecycleBytes int
	streamLimit    int
	lifecycleLimit int
	droppedLogs    map[string]int
}

func newEventQueue() *eventQueue {
	return &eventQueue{
		out:            make(chan ports.AgentEvent, 256),
		wake:           make(chan struct{}, 1),
		streamLimit:    maxPendingStreamBytes,
		lifecycleLimit: maxPendingLifecycleBytes,
		droppedLogs:    make(map[string]int),
	}
}

func isStreamEvent(evt ports.AgentEvent) bool {
	return evt.Kind == ports.EventTaskLog || evt.Kind == ports.EventHeartbeat
}

func eventSize(evt ports.AgentEvent) int {
	return eventOverheadBytes + len(evt.Chunk) + len(evt.ErrorMessage)
}

// push queues evt in arrival order. When log lines of a task were dropped, a log event that says how
// many is queued just before its completion.
func (q *eventQueue) push(evt ports.AgentEvent) {
	size := eventSize(evt)

	q.mu.Lock()
	defer q.mu.Unlock()

	if isStreamEvent(evt) {
		if q.streamBytes+size > q.streamLimit {
			if evt.Kind == ports.EventTaskLog {
				q.droppedLogs[evt.TaskID]++
			}
			return
		}
	} else if q.lifecycleBytes+size > q.lifecycleLimit {
		return
	}

	if evt.Kind == ports.EventTaskCompleted {
		if n := q.droppedLogs[evt.TaskID]; n > 0 {
			delete(q.droppedLogs, evt.TaskID)
			q.append(ports.AgentEvent{
				AgentID: evt.AgentID,
				Kind:    ports.EventTaskLog,
				TaskID:  evt.TaskID,
				Stream:  "stderr",
				Chunk:   fmt.Sprintf("[meteor] %d log lines dropped: output was faster than its processing", n),
			})
		}
	}
	q.append(evt)

	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// append requires q.mu.
func (q *eventQueue) append(evt ports.AgentEvent) {
	q.pending = append(q.pending, evt)
	q.account(evt, 1)
}

// account requires q.mu.
func (q *eventQueue) account(evt ports.AgentEvent, sign int) {
	if isStreamEvent(evt) {
		q.streamBytes += sign * eventSize(evt)
	} else {
		q.lifecycleBytes += sign * eventSize(evt)
	}
}

// run delivers queued events until ctx is done, then closes the subscriber channel.
func (q *eventQueue) run(ctx context.Context) {
	defer close(q.out)
	for {
		q.mu.Lock()
		batch := q.pending
		q.pending = nil
		q.mu.Unlock()

		for i, evt := range batch {
			select {
			case <-ctx.Done():
				return
			case q.out <- evt:
			}
			batch[i] = ports.AgentEvent{}
			q.mu.Lock()
			q.account(evt, -1)
			q.mu.Unlock()
		}
		if len(batch) > 0 {
			continue
		}

		select {
		case <-ctx.Done():
			return
		case <-q.wake:
		}
	}
}
