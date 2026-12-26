// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

// EventType identifies a real-time WebSocket event pushed by EventHub.
type EventType string

const (
	EventHeartbeat          EventType = "heartbeat"
	EventTaskStarted        EventType = "task_started"
	EventTaskQueued         EventType = "task_queued"
	EventTaskLog            EventType = "task_log"
	EventTaskCompleted      EventType = "task_completed"
	EventAgentDisconnected  EventType = "agent_disconnected"
	EventAlert              EventType = "alert"
	EventMTTDUpdated        EventType = "mttd_updated"
	EventTriageUpdated      EventType = "triage_updated"
	EventContainmentUpdated EventType = "containment_updated"
	EventRangeUpdated       EventType = "range_updated"
)

const (
	wsSubscriberBuffer = 128
	wsWriteTimeout     = 10 * time.Second
	wsPingInterval     = 25 * time.Second
)

// EventFrame is the wire JSON envelope delivered over GET /ws/events.
type EventFrame struct {
	Type      EventType      `json:"type"`
	RangeID   string         `json:"range_id"`
	Timestamp time.Time      `json:"timestamp"`
	Payload   map[string]any `json:"payload"`
}

type wsSubscriber struct {
	rangeFilter string
	user        *domain.UserRecord
	ch          chan EventFrame
}

// EventHub provides thread-safe non-blocking fan-out of real-time range events to WebSocket subscribers.
type EventHub struct {
	mu          sync.RWMutex
	closed      bool
	subs        map[*wsSubscriber]struct{}
	rangeAccess func(ctx context.Context, user *domain.UserRecord, rangeID string) bool
}

// NewEventHub creates a new EventHub.
func NewEventHub() *EventHub {
	return &EventHub{
		subs: make(map[*wsSubscriber]struct{}),
	}
}

func (h *EventHub) setRangeAccessChecker(fn func(ctx context.Context, user *domain.UserRecord, rangeID string) bool) {
	h.mu.Lock()
	h.rangeAccess = fn
	h.mu.Unlock()
}

// Subscribe registers a listener optionally scoped to rangeFilter and user RBAC ownership.
func (h *EventHub) Subscribe(rangeFilter string, user *domain.UserRecord) (<-chan EventFrame, func()) {
	sub := &wsSubscriber{
		rangeFilter: strings.TrimSpace(rangeFilter),
		user:        user,
		ch:          make(chan EventFrame, wsSubscriberBuffer),
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		close(sub.ch)
		return sub.ch, func() {}
	}
	h.subs[sub] = struct{}{}
	h.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			h.mu.Lock()
			if _, ok := h.subs[sub]; ok {
				delete(h.subs, sub)
				close(sub.ch)
			}
			h.mu.Unlock()
		})
	}
	return sub.ch, cancel
}

// Close terminates all active subscribers and rejects future subscriptions and publications.
func (h *EventHub) Close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	for sub := range h.subs {
		delete(h.subs, sub)
		close(sub.ch)
	}
	h.mu.Unlock()
}

// Publish fans out frame to all matching subscribers without blocking on slow consumers.
func (h *EventHub) Publish(frame EventFrame) {
	if h == nil {
		return
	}
	if frame.Timestamp.IsZero() {
		frame.Timestamp = time.Now().UTC()
	} else {
		frame.Timestamp = frame.Timestamp.UTC()
	}
	if frame.Payload == nil {
		frame.Payload = map[string]any{}
	}

	h.mu.RLock()
	if h.closed {
		h.mu.RUnlock()
		return
	}
	rangeAccess := h.rangeAccess
	subs := make([]*wsSubscriber, 0, len(h.subs))
	for sub := range h.subs {
		subs = append(subs, sub)
	}
	h.mu.RUnlock()

	for _, sub := range subs {
		if sub.rangeFilter != "" && sub.rangeFilter != frame.RangeID {
			continue
		}
		if sub.user != nil && sub.user.Role != domain.RoleAdmin {
			if frame.RangeID == "" {
				continue
			}
			if sub.rangeFilter == "" {
				if rangeAccess == nil {
					continue
				}
				checkCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				allowed := rangeAccess(checkCtx, sub.user, frame.RangeID)
				cancel()
				if !allowed {
					continue
				}
			}
		}
		h.mu.RLock()
		if !h.closed {
			if _, active := h.subs[sub]; active {
				select {
				case sub.ch <- frame:
				default:
					// Drop frame for slow subscriber so the hub never stalls.
				}
			}
		}
		h.mu.RUnlock()
	}
}

// SubscriberCount returns the number of active WebSocket subscribers.
func (h *EventHub) SubscriberCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.subs)
}

func (s *Server) wsOriginPatterns() []string {
	if len(s.cfg.CORSAllowedOrigins) == 0 {
		return nil
	}
	patterns := make([]string, 0, len(s.cfg.CORSAllowedOrigins))
	for _, raw := range s.cfg.CORSAllowedOrigins {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.Contains(trimmed, "*") {
			continue
		}
		if u, err := url.Parse(trimmed); err == nil && u.Host != "" && !strings.Contains(u.Host, "*") {
			patterns = append(patterns, u.Host)
		} else if !strings.Contains(trimmed, "*") {
			patterns = append(patterns, trimmed)
		}
	}
	return patterns
}

func (s *Server) handleWSEvents(w http.ResponseWriter, r *http.Request) {
	user, status, err := s.authenticateRequest(r, true)
	if err != nil {
		writeJSONError(w, status, err.Error())
		return
	}

	rangeFilter := strings.TrimSpace(r.URL.Query().Get("range_id"))
	if rangeFilter != "" && s.cfg.AuthRequired {
		if _, status, err := s.authorizeRangeAccess(r.Context(), user, rangeFilter); err != nil {
			writeJSONError(w, status, err.Error())
			return
		}
	}

	var acceptOpts *websocket.AcceptOptions
	if patterns := s.wsOriginPatterns(); len(patterns) > 0 {
		acceptOpts = &websocket.AcceptOptions{
			OriginPatterns: patterns,
		}
	}

	conn, err := websocket.Accept(w, r, acceptOpts)
	if err != nil {
		return
	}
	defer func() { _ = conn.CloseNow() }()

	readCtx := conn.CloseRead(r.Context())

	var subUser *domain.UserRecord
	if s.cfg.AuthRequired {
		subUser = user
	}
	ch, unsub := s.hub.Subscribe(rangeFilter, subUser)
	defer unsub()

	pingTicker := time.NewTicker(wsPingInterval)
	defer pingTicker.Stop()

	for {
		select {
		case <-readCtx.Done():
			_ = conn.Close(websocket.StatusNormalClosure, "client closed")
			return
		case <-pingTicker.C:
			pingCtx, cancel := context.WithTimeout(readCtx, wsWriteTimeout)
			err := conn.Ping(pingCtx)
			cancel()
			if err != nil {
				return
			}
		case frame, ok := <-ch:
			if !ok {
				_ = conn.Close(websocket.StatusGoingAway, "hub closed")
				return
			}
			writeCtx, cancel := context.WithTimeout(readCtx, wsWriteTimeout)
			err := wsjson.Write(writeCtx, conn, frame)
			cancel()
			if err != nil {
				if !errors.Is(err, context.Canceled) {
					_ = conn.Close(websocket.StatusAbnormalClosure, "write error")
				}
				return
			}
		}
	}
}

// BridgeC2Events subscribes to an AgentC2Port event stream and forwards normalized frames to EventHub.
func (s *Server) BridgeC2Events(ctx context.Context, rangeID string, c2Port ports.AgentC2Port) func() {
	stop, _ := s.BridgeC2EventsWithDone(ctx, rangeID, c2Port)
	return stop
}

// BridgeC2EventsWithDone subscribes to an AgentC2Port event stream, forwards normalized frames to EventHub,
// and returns a stop function plus a channel closed when the bridge goroutine exits.
func (s *Server) BridgeC2EventsWithDone(ctx context.Context, rangeID string, c2Port ports.AgentC2Port) (func(), <-chan struct{}) {
	done := make(chan struct{})
	if c2Port == nil || s.hub == nil {
		close(done)
		return func() {}, done
	}
	bridgeCtx, cancel := context.WithCancel(ctx)
	events, unsub := c2Port.SubscribeEvents(bridgeCtx)

	go func() {
		defer close(done)
		defer unsub()
		for {
			select {
			case <-bridgeCtx.Done():
				return
			case ev, ok := <-events:
				if !ok {
					s.hub.Publish(EventFrame{
						Type:    EventAgentDisconnected,
						RangeID: rangeID,
						Payload: map[string]any{"reason": "c2 event stream closed"},
					})
					return
				}
				s.hub.Publish(c2EventToFrame(rangeID, ev))
			}
		}
	}()

	stop := func() {
		cancel()
		<-done
	}
	return stop, done
}

// BridgeTelemetryAlerts subscribes to a TelemetryPort alert stream and forwards normalized alert frames to EventHub.
func (s *Server) BridgeTelemetryAlerts(ctx context.Context, rangeID string, telPort ports.TelemetryPort) func() {
	stop, _ := s.BridgeTelemetryAlertsWithDone(ctx, rangeID, telPort)
	return stop
}

// BridgeTelemetryAlertsWithDone subscribes to a TelemetryPort alert stream, forwards normalized alert frames
// to EventHub, and returns a stop function plus a channel closed when the bridge goroutine exits.
func (s *Server) BridgeTelemetryAlertsWithDone(ctx context.Context, rangeID string, telPort ports.TelemetryPort) (func(), <-chan struct{}) {
	done := make(chan struct{})
	if telPort == nil || s.hub == nil {
		close(done)
		return func() {}, done
	}
	bridgeCtx, cancel := context.WithCancel(ctx)
	alerts, unsub := telPort.SubscribeAlerts(bridgeCtx)

	go func() {
		defer close(done)
		defer unsub()
		for {
			select {
			case <-bridgeCtx.Done():
				return
			case alert, ok := <-alerts:
				if !ok {
					return
				}
				s.hub.Publish(EventFrame{
					Type:      EventAlert,
					RangeID:   rangeID,
					Timestamp: alert.Timestamp.UTC(),
					Payload: map[string]any{
						"alert_id":     alert.AlertID,
						"provider":     alert.Provider,
						"source_ip":    alert.SourceIP,
						"agent_name":   alert.AgentName,
						"rule_id":      alert.RuleID,
						"description":  alert.Description,
						"mitre_ids":    alert.MitreIDs,
						"command_line": alert.CommandLine,
						"command_hash": alert.CommandHash,
					},
				})
			}
		}
	}()

	stop := func() {
		cancel()
		<-done
	}
	return stop, done
}

func c2EventToFrame(rangeID string, ev ports.AgentEvent) EventFrame {
	switch ev.Kind {
	case ports.EventHeartbeat:
		return EventFrame{
			Type:    EventHeartbeat,
			RangeID: rangeID,
			Payload: map[string]any{
				"agent_id":       ev.AgentID,
				"cpu_pct":        ev.CPUPct,
				"memory_mb":      ev.MemoryMB,
				"active_workers": ev.ActiveWorkers,
				"queue_depth":    ev.QueueDepth,
			},
		}
	case ports.EventTaskStarted:
		return EventFrame{
			Type:      EventTaskStarted,
			RangeID:   rangeID,
			Timestamp: ev.StartedAt.UTC(),
			Payload: map[string]any{
				"agent_id":           ev.AgentID,
				"task_id":            ev.TaskID,
				"target_host":        ev.TargetHost,
				"mitre_technique_id": ev.MitreTechniqueID,
				"command_hash":       ev.ProcessCmdHash,
			},
		}
	case ports.EventTaskLog:
		return EventFrame{
			Type:    EventTaskLog,
			RangeID: rangeID,
			Payload: map[string]any{
				"agent_id": ev.AgentID,
				"task_id":  ev.TaskID,
				"stream":   ev.Stream,
				"chunk":    ev.Chunk,
			},
		}
	case ports.EventTaskCompleted:
		return EventFrame{
			Type:      EventTaskCompleted,
			RangeID:   rangeID,
			Timestamp: ev.FinishedAt.UTC(),
			Payload: map[string]any{
				"agent_id":      ev.AgentID,
				"task_id":       ev.TaskID,
				"exit_code":     ev.ExitCode,
				"error_message": ev.ErrorMessage,
			},
		}
	default:
		payload := map[string]any{
			"agent_id": ev.AgentID,
			"task_id":  ev.TaskID,
		}
		if ev.TargetHost != "" {
			payload["target_host"] = ev.TargetHost
		}
		if ev.MitreTechniqueID != "" {
			payload["mitre_technique_id"] = ev.MitreTechniqueID
		}
		return EventFrame{
			Type:    EventType(ev.Kind),
			RangeID: rangeID,
			Payload: payload,
		}
	}
}
