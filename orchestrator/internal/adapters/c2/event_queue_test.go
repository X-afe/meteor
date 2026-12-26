// SPDX-License-Identifier: MPL-2.0

package c2

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

func nextEvent(t *testing.T, ch <-chan ports.AgentEvent) ports.AgentEvent {
	t.Helper()
	select {
	case evt, ok := <-ch:
		if !ok {
			t.Fatal("event channel closed early")
		}
		return evt
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for an event")
	}
	return ports.AgentEvent{}
}

func TestSlowSubscriberReceivesEveryEventInOrder(t *testing.T) {
	const lines = 5000
	srv := NewServer()
	events, unsub := srv.SubscribeEvents(context.Background())
	defer unsub()

	// Nothing reads yet: a verbose command is faster than its log writes.
	srv.publishEvent(ports.AgentEvent{Kind: ports.EventTaskStarted, TaskID: "t1"})
	for i := range lines {
		srv.publishEvent(ports.AgentEvent{Kind: ports.EventTaskLog, TaskID: "t1", Chunk: fmt.Sprint(i)})
	}
	srv.publishEvent(ports.AgentEvent{Kind: ports.EventTaskCompleted, TaskID: "t1"})

	if evt := nextEvent(t, events); evt.Kind != ports.EventTaskStarted {
		t.Fatalf("expected task start first, got %+v", evt)
	}
	for i := range lines {
		if evt := nextEvent(t, events); evt.Kind != ports.EventTaskLog || evt.Chunk != fmt.Sprint(i) {
			t.Fatalf("log line %d: got %+v", i, evt)
		}
	}
	if evt := nextEvent(t, events); evt.Kind != ports.EventTaskCompleted {
		t.Fatalf("expected task completion last, got %+v", evt)
	}
}

func TestFullLogBudgetKeepsLifecycleEventsAndReportsLoss(t *testing.T) {
	q := newEventQueue()
	logEvt := ports.AgentEvent{Kind: ports.EventTaskLog, TaskID: "t1", Chunk: "x"}
	q.streamLimit = 3 * eventSize(logEvt)
	for range 10 {
		q.push(logEvt)
	}
	q.push(ports.AgentEvent{Kind: ports.EventHeartbeat})
	q.push(ports.AgentEvent{Kind: ports.EventTaskCompleted, TaskID: "t1"})

	q.mu.Lock()
	gotStreamBytes := q.streamBytes
	q.mu.Unlock()
	if gotStreamBytes != q.streamLimit {
		t.Fatalf("synthetic drop notice must not charge streamBytes: got %d, want %d", gotStreamBytes, q.streamLimit)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go q.run(ctx)

	for range 3 {
		if evt := nextEvent(t, q.out); evt.Chunk != "x" {
			t.Fatalf("expected a kept log line, got %+v", evt)
		}
	}
	if evt := nextEvent(t, q.out); evt.Kind != ports.EventTaskLog || !strings.Contains(evt.Chunk, "7 log lines dropped") {
		t.Fatalf("expected the loss to be reported, got %+v", evt)
	}
	if evt := nextEvent(t, q.out); evt.Kind != ports.EventTaskCompleted {
		t.Fatalf("expected task completion, got %+v", evt)
	}

	// Delivered events free the budget.
	q.push(ports.AgentEvent{Kind: ports.EventTaskLog, TaskID: "t2", Chunk: "y"})
	if evt := nextEvent(t, q.out); evt.Chunk != "y" {
		t.Fatalf("expected the budget to be free again, got %+v", evt)
	}
}

func TestDroppedLogsCappedAndOverflowReported(t *testing.T) {
	q := newEventQueue()
	if q.droppedLogLimit != maxDroppedLogEntries {
		t.Fatalf("expected default droppedLogLimit %d, got %d", maxDroppedLogEntries, q.droppedLogLimit)
	}
	q.droppedLogLimit = 3
	filler := ports.AgentEvent{AgentID: "a1", Kind: ports.EventTaskLog, TaskID: "keep", Chunk: "k"}
	q.streamLimit = eventSize(filler)
	q.push(filler)

	for _, tid := range []string{"t1", "t2", "t3", "t4", "t5", "t1"} {
		q.push(ports.AgentEvent{AgentID: "a1", Kind: ports.EventTaskLog, TaskID: tid, Chunk: "d"})
	}
	// Oversized key must fold into droppedOverflow without adding a map entry.
	q.push(ports.AgentEvent{AgentID: "a1", Kind: ports.EventTaskLog, TaskID: strings.Repeat("x", maxDroppedKeyBytes+1), Chunk: "d"})

	q.mu.Lock()
	gotLen := len(q.droppedLogs)
	gotOverflow := q.droppedOverflow
	q.mu.Unlock()
	if gotLen != 3 {
		t.Fatalf("expected droppedLogs len capped at 3, got %d", gotLen)
	}
	if gotOverflow != 3 {
		t.Fatalf("expected droppedOverflow 3, got %d", gotOverflow)
	}

	q.push(ports.AgentEvent{AgentID: "a1", Kind: ports.EventTaskCompleted, TaskID: "t1"})
	q.push(ports.AgentEvent{AgentID: "a1", Kind: ports.EventTaskCompleted, TaskID: "t2"})
	q.push(ports.AgentEvent{AgentID: "a1", Kind: ports.EventTaskCompleted, TaskID: "t3"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go q.run(ctx)

	if evt := nextEvent(t, q.out); evt.Chunk != "k" {
		t.Fatalf("expected kept filler log, got %+v", evt)
	}
	if evt := nextEvent(t, q.out); evt.Kind != ports.EventTaskLog || evt.Chunk != "[meteor] 2 log lines dropped: output was faster than its processing" {
		t.Fatalf("expected t1 plural drop notice, got %+v", evt)
	}
	if evt := nextEvent(t, q.out); evt.Kind != ports.EventTaskLog || evt.Chunk != "[meteor] 3 log lines dropped (overflow from untracked or disconnected tasks): output was faster than its processing" {
		t.Fatalf("expected overflow drop notice, got %+v", evt)
	}
	if evt := nextEvent(t, q.out); evt.Kind != ports.EventTaskCompleted || evt.TaskID != "t1" {
		t.Fatalf("expected t1 completion, got %+v", evt)
	}
	if evt := nextEvent(t, q.out); evt.Kind != ports.EventTaskLog || evt.Chunk != "[meteor] 1 log line dropped: output was faster than its processing" {
		t.Fatalf("expected t2 singular drop notice, got %+v", evt)
	}
	if evt := nextEvent(t, q.out); evt.Kind != ports.EventTaskCompleted || evt.TaskID != "t2" {
		t.Fatalf("expected t2 completion, got %+v", evt)
	}
	if evt := nextEvent(t, q.out); evt.Kind != ports.EventTaskLog || evt.Chunk != "[meteor] 1 log line dropped: output was faster than its processing" {
		t.Fatalf("expected t3 singular drop notice, got %+v", evt)
	}
	if evt := nextEvent(t, q.out); evt.Kind != ports.EventTaskCompleted || evt.TaskID != "t3" {
		t.Fatalf("expected t3 completion, got %+v", evt)
	}

	q.mu.Lock()
	remEntries := len(q.droppedLogs)
	remOverflow := q.droppedOverflow
	q.mu.Unlock()
	if remEntries != 0 || remOverflow != 0 {
		t.Fatalf("expected dropped tracking cleared, got entries=%d overflow=%d", remEntries, remOverflow)
	}
}

func TestDroppedLogsDefaultCapEnforced(t *testing.T) {
	q := newEventQueue()
	filler := ports.AgentEvent{AgentID: "a1", Kind: ports.EventTaskLog, TaskID: "keep", Chunk: "k"}
	q.streamLimit = eventSize(filler)
	q.push(filler)

	const extra = 50
	for i := range maxDroppedLogEntries + extra {
		q.push(ports.AgentEvent{
			AgentID: "a1",
			Kind:    ports.EventTaskLog,
			TaskID:  fmt.Sprintf("task-%d", i),
			Chunk:   "d",
		})
	}

	q.mu.Lock()
	gotLen := len(q.droppedLogs)
	gotOverflow := q.droppedOverflow
	q.mu.Unlock()
	if gotLen != maxDroppedLogEntries {
		t.Fatalf("expected droppedLogs len %d, got %d", maxDroppedLogEntries, gotLen)
	}
	if gotOverflow != extra {
		t.Fatalf("expected droppedOverflow %d, got %d", extra, gotOverflow)
	}
}

func TestDroppedLogsScopedByAgentAndTask(t *testing.T) {
	q := newEventQueue()
	filler := ports.AgentEvent{AgentID: "a", Kind: ports.EventTaskLog, TaskID: "keep", Chunk: "k"}
	q.streamLimit = eventSize(filler)
	q.push(filler)

	q.push(ports.AgentEvent{AgentID: "agent-a", Kind: ports.EventTaskLog, TaskID: "shared-task", Chunk: "1"})
	for range 3 {
		q.push(ports.AgentEvent{AgentID: "agent-b", Kind: ports.EventTaskLog, TaskID: "shared-task", Chunk: "2"})
	}
	q.push(ports.AgentEvent{AgentID: "agent-a", Kind: ports.EventTaskCompleted, TaskID: "shared-task"})
	q.push(ports.AgentEvent{AgentID: "agent-b", Kind: ports.EventTaskCompleted, TaskID: "shared-task"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go q.run(ctx)

	if evt := nextEvent(t, q.out); evt.Chunk != "k" {
		t.Fatalf("expected filler log, got %+v", evt)
	}
	if evt := nextEvent(t, q.out); evt.AgentID != "agent-a" || evt.Chunk != "[meteor] 1 log line dropped: output was faster than its processing" {
		t.Fatalf("expected agent-a singular notice, got %+v", evt)
	}
	if evt := nextEvent(t, q.out); evt.Kind != ports.EventTaskCompleted || evt.AgentID != "agent-a" {
		t.Fatalf("expected agent-a completion, got %+v", evt)
	}
	if evt := nextEvent(t, q.out); evt.AgentID != "agent-b" || evt.Chunk != "[meteor] 3 log lines dropped: output was faster than its processing" {
		t.Fatalf("expected agent-b plural notice, got %+v", evt)
	}
	if evt := nextEvent(t, q.out); evt.Kind != ports.EventTaskCompleted || evt.AgentID != "agent-b" {
		t.Fatalf("expected agent-b completion, got %+v", evt)
	}
}

func TestDroppedLogsFoldedOnAgentDisconnect(t *testing.T) {
	q := newEventQueue()
	filler := ports.AgentEvent{AgentID: "a", Kind: ports.EventTaskLog, TaskID: "keep", Chunk: "k"}
	q.streamLimit = eventSize(filler)
	q.push(filler)

	q.push(ports.AgentEvent{AgentID: "agent-a", Kind: ports.EventTaskLog, TaskID: "lost-1", Chunk: "1"})
	q.push(ports.AgentEvent{AgentID: "agent-a", Kind: ports.EventTaskLog, TaskID: "lost-2", Chunk: "2"})
	q.push(ports.AgentEvent{AgentID: "agent-b", Kind: ports.EventTaskLog, TaskID: "alive", Chunk: "3"})
	q.push(ports.AgentEvent{AgentID: "agent-a", Kind: EventAgentDisconnected})

	q.mu.Lock()
	gotLen := len(q.droppedLogs)
	gotOverflow := q.droppedOverflow
	q.mu.Unlock()
	if gotLen != 1 || gotOverflow != 2 {
		t.Fatalf("expected agent-a entries folded on disconnect: len=%d overflow=%d", gotLen, gotOverflow)
	}

	q.push(ports.AgentEvent{AgentID: "agent-b", Kind: ports.EventTaskCompleted, TaskID: "alive"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go q.run(ctx)

	if evt := nextEvent(t, q.out); evt.Chunk != "k" {
		t.Fatalf("expected filler log, got %+v", evt)
	}
	if evt := nextEvent(t, q.out); evt.Kind != EventAgentDisconnected || evt.AgentID != "agent-a" {
		t.Fatalf("expected agent-a disconnect event, got %+v", evt)
	}
	if evt := nextEvent(t, q.out); evt.Kind != ports.EventTaskLog || !strings.Contains(evt.Chunk, "1 log line dropped:") {
		t.Fatalf("expected agent-b singular notice, got %+v", evt)
	}
	if evt := nextEvent(t, q.out); evt.Kind != ports.EventTaskLog || !strings.Contains(evt.Chunk, "2 log lines dropped (overflow from untracked or disconnected tasks)") {
		t.Fatalf("expected folded disconnect overflow notice, got %+v", evt)
	}
	if evt := nextEvent(t, q.out); evt.Kind != ports.EventTaskCompleted || evt.AgentID != "agent-b" {
		t.Fatalf("expected agent-b completion, got %+v", evt)
	}
}

func TestLifecycleOverflowFailsFastWhileBlockedOnSend(t *testing.T) {
	q := newEventQueue()
	evt := ports.AgentEvent{AgentID: "a1", Kind: ports.EventTaskCompleted, TaskID: "t1"}
	q.lifecycleLimit = 2 * eventSize(evt)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		q.run(ctx)
	}()

	// Push first event and wait until run has dequeued it and is blocked on unbuffered q.out.
	q.push(evt)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		q.mu.Lock()
		n := len(q.pending)
		q.mu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}

	// Second event fills the budget; third overflows and must close q.overflow and q.out.
	q.push(evt)
	q.push(evt)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("eventQueue.run did not exit promptly after lifecycle overflow")
	}
	if _, ok := <-q.out; ok {
		t.Fatal("expected q.out to be closed after lifecycle overflow")
	}
	q.mu.Lock()
	overflowed := q.overflowed
	pending := len(q.pending)
	streamBytes := q.streamBytes
	lifecycleBytes := q.lifecycleBytes
	q.mu.Unlock()
	if !overflowed || pending != 0 || streamBytes != 0 || lifecycleBytes != 0 {
		t.Fatalf("unexpected state after overflow: overflowed=%v pending=%d stream=%d lifecycle=%d", overflowed, pending, streamBytes, lifecycleBytes)
	}
}

func TestEventSizeCountsAllStringFieldsAndOutIsUnbuffered(t *testing.T) {
	q := newEventQueue()
	if cap(q.out) != 0 {
		t.Fatalf("expected unbuffered out channel, got cap=%d", cap(q.out))
	}

	evt := ports.AgentEvent{
		AgentID:          strings.Repeat("a", 11),
		Kind:             ports.EventTaskLog,
		TaskID:           strings.Repeat("t", 13),
		TargetHost:       strings.Repeat("h", 17),
		MitreTechniqueID: strings.Repeat("m", 19),
		ProcessCmdHash:   strings.Repeat("p", 23),
		Stream:           strings.Repeat("s", 29),
		Chunk:            strings.Repeat("c", 31),
		ErrorMessage:     strings.Repeat("e", 37),
	}
	want := eventOverheadBytes + 11 + len(ports.EventTaskLog) + 13 + 17 + 19 + 23 + 29 + 31 + 37
	if got := eventSize(evt); got != want {
		t.Fatalf("eventSize = %d, want %d", got, want)
	}

	// Enforce stream budget solely through non-Chunk/ErrorMessage metadata fields.
	metaEvt := ports.AgentEvent{
		AgentID:          strings.Repeat("a", 100),
		Kind:             ports.EventTaskLog,
		TaskID:           strings.Repeat("t", 100),
		TargetHost:       strings.Repeat("h", 100),
		MitreTechniqueID: strings.Repeat("m", 100),
		ProcessCmdHash:   strings.Repeat("p", 100),
		Stream:           strings.Repeat("s", 100),
	}
	q.streamLimit = eventSize(metaEvt)
	q.push(metaEvt)
	q.push(metaEvt)
	q.mu.Lock()
	gotPending := len(q.pending)
	gotStreamBytes := q.streamBytes
	gotDropped := q.droppedLogs[taskKey{agentID: metaEvt.AgentID, taskID: metaEvt.TaskID}]
	q.mu.Unlock()
	// Key fits within maxDroppedKeyBytes (200 <= 512), so it is tracked in droppedLogs.
	if gotPending != 1 || gotStreamBytes != q.streamLimit || gotDropped != 1 {
		t.Fatalf("metadata-only budget check failed: pending=%d streamBytes=%d dropped=%d", gotPending, gotStreamBytes, gotDropped)
	}
}

func TestMultiSubscriberIsolationAndLifecycleOverflowUnsubscribe(t *testing.T) {
	srv := NewServer()
	fast, unsubFast := srv.SubscribeEvents(context.Background())
	defer unsubFast()
	overflowSub, unsubOverflow := srv.SubscribeEvents(context.Background())
	defer unsubOverflow()

	// Two waves of 3 x 3 MiB (9 MiB each): fast drains wave 1 before wave 2, so it stays
	// under maxPendingLifecycleBytes (16 MiB), while overflowSub accumulates 18 MiB and closes.
	const bigErrBytes = 3 << 20
	bigErr := strings.Repeat("E", bigErrBytes)
	const waveEvents = 3

	wave1Done := make(chan struct{})
	received := make(chan []ports.AgentEvent, 1)
	go func() {
		var got []ports.AgentEvent
		for i := range 2*waveEvents + 1 {
			evt, ok := <-fast
			if !ok {
				break
			}
			got = append(got, evt)
			if i == waveEvents-1 {
				close(wave1Done)
			}
		}
		received <- got
	}()

	for i := range waveEvents {
		srv.publishEvent(ports.AgentEvent{
			AgentID:      "agent-1",
			Kind:         ports.EventTaskCompleted,
			TaskID:       fmt.Sprintf("wave1-%d", i),
			ErrorMessage: bigErr,
		})
	}
	<-wave1Done

	for i := range waveEvents {
		srv.publishEvent(ports.AgentEvent{
			AgentID:      "agent-1",
			Kind:         ports.EventTaskCompleted,
			TaskID:       fmt.Sprintf("wave2-%d", i),
			ErrorMessage: bigErr,
		})
	}
	srv.publishEvent(ports.AgentEvent{
		AgentID: "agent-1",
		Kind:    ports.EventTaskLog,
		TaskID:  "after-overflow",
		Chunk:   "still-flowing",
	})

	// overflowSub channel must close promptly and be removed from srv.subscribers.
	deadline := time.After(3 * time.Second)
	closed := false
	for !closed {
		select {
		case _, ok := <-overflowSub:
			if !ok {
				closed = true
			}
		case <-deadline:
			t.Fatal("overflowed subscriber channel did not close promptly")
		}
	}

	waitSubRemoved := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitSubRemoved) {
		srv.mu.RLock()
		n := len(srv.subscribers)
		srv.mu.RUnlock()
		if n == 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	srv.mu.RLock()
	remaining := len(srv.subscribers)
	srv.mu.RUnlock()
	if remaining != 1 {
		t.Fatalf("expected only fast subscriber to remain registered, got %d", remaining)
	}

	select {
	case got := <-received:
		if len(got) != 2*waveEvents+1 {
			t.Fatalf("fast subscriber lost events: got %d, want %d", len(got), 2*waveEvents+1)
		}
		if got[2*waveEvents].Chunk != "still-flowing" {
			t.Fatalf("expected trailing log event on fast subscriber, got %+v", got[2*waveEvents])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for fast subscriber events")
	}
}

func TestSubscribeEventsClosesWithUnreadEvents(t *testing.T) {
	srv := NewServer()
	events, unsub := srv.SubscribeEvents(context.Background())
	for range 1000 {
		srv.publishEvent(ports.AgentEvent{Kind: ports.EventTaskLog})
	}
	unsub()
	unsub()

	deadline := time.After(5 * time.Second)
	for {
		select {
		case _, ok := <-events:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("event channel not closed after unsubscribe")
		}
	}
}
