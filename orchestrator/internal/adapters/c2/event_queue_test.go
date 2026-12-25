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
	q.streamLimit = 3 * (eventOverheadBytes + 1)
	for range 10 {
		q.push(ports.AgentEvent{Kind: ports.EventTaskLog, TaskID: "t1", Chunk: "x"})
	}
	q.push(ports.AgentEvent{Kind: ports.EventHeartbeat})
	q.push(ports.AgentEvent{Kind: ports.EventTaskCompleted, TaskID: "t1"})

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
