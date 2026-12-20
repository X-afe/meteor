// SPDX-License-Identifier: MPL-2.0

package telemetry

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

var _ ports.TelemetryPort = (*WebhookListener)(nil)

const maxWebhookBodyBytes = 1 << 20 // 1 MiB

// PurpleWebhookEvent represents a normalized SOAR/SIEM/EDR triage or containment
// lifecycle webhook event emitted by WebhookListener.
type PurpleWebhookEvent struct {
	Kind           string    `json:"kind"`
	RangeID        string    `json:"range_id"`
	TaskID         string    `json:"task_id"`
	TargetIP       string    `json:"target_ip"`
	MitreID        string    `json:"mitre_id"`
	Analyst        string    `json:"analyst"`
	Notes          string    `json:"notes"`
	Action         string    `json:"action"`
	Provider       string    `json:"provider"`
	Timestamp      time.Time `json:"timestamp"`
	RawPayloadJSON []byte    `json:"-"`
}

// WebhookListener implements ports.TelemetryPort over HTTP/HTTPS for SIEM and
// Purple Team lifecycle webhook ingestion.
type WebhookListener struct {
	mu                sync.RWMutex
	adapters          map[string]ports.SIEMNormalizer
	bearerToken       string
	requireAuth       bool
	tlsConfig         *tls.Config
	alerts            chan domain.AlertEvent
	subscribers       map[uint64]chan domain.AlertEvent
	purpleSubscribers map[uint64]chan PurpleWebhookEvent
	nextSubID         uint64
	boundAddr         string
	startErr          error
	readyCh           chan struct{}
}

// NewWebhookListener constructs a WebhookListener with default wazuh, elk, elastic,
// and custom SIEM adapters registered and buffered alert/purple event streams.
func NewWebhookListener() *WebhookListener {
	return &WebhookListener{
		adapters: map[string]ports.SIEMNormalizer{
			"wazuh":   WazuhNormalizer{},
			"elk":     ELKNormalizer{Provider: "elk"},
			"elastic": ELKNormalizer{Provider: "elastic"},
			"custom":  CustomNormalizer{},
		},
		alerts:            make(chan domain.AlertEvent, 256),
		subscribers:       make(map[uint64]chan domain.AlertEvent),
		purpleSubscribers: make(map[uint64]chan PurpleWebhookEvent),
		readyCh:           make(chan struct{}),
	}
}

// SetBearerToken configures a shared bearer token required on webhook endpoints.
func (w *WebhookListener) SetBearerToken(token string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.bearerToken = strings.TrimSpace(token)
}

// SetRequireAuth rejects unauthenticated requests even if no bearer token is configured.
func (w *WebhookListener) SetRequireAuth(required bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.requireAuth = required
}

// SetTLSConfig configures optional TLS 1.3 transport for webhook ingestion (e.g. port 8443).
func (w *WebhookListener) SetTLSConfig(cfg *tls.Config) error {
	if cfg != nil && cfg.MinVersion < tls.VersionTLS13 {
		return fmt.Errorf("telemetry: webhook TLS MinVersion must be TLS 1.3")
	}
	var cloned *tls.Config
	if cfg != nil {
		cloned = cfg.Clone()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.tlsConfig = cloned
	return nil
}

// RegisterAdapter binds a SIEMNormalizer to a provider path segment (e.g. "wazuh").
func (w *WebhookListener) RegisterAdapter(provider string, adapter ports.SIEMNormalizer) error {
	key := strings.ToLower(strings.TrimSpace(provider))
	if key == "" {
		return fmt.Errorf("telemetry: provider must not be empty")
	}
	if adapter == nil {
		return fmt.Errorf("telemetry: adapter for provider %q must not be nil", key)
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	w.adapters[key] = adapter
	return nil
}

// RegisterCustomMapping builds and registers a declarative CustomMappingNormalizer
// under provider so operators can plug in custom SIEM schemas via config or CLI.
func (w *WebhookListener) RegisterCustomMapping(provider string, mapping FieldMapping) error {
	norm, err := NewCustomMappingNormalizer(provider, mapping)
	if err != nil {
		return err
	}
	return w.RegisterAdapter(norm.provider, norm)
}

// Alerts returns the legacy single-consumer stream of normalized AlertEvents.
// Prefer SubscribeAlerts for multi-consumer fan-out.
func (w *WebhookListener) Alerts() <-chan domain.AlertEvent {
	return w.alerts
}

// SubscribeAlerts registers a buffered subscriber receiving every normalized AlertEvent.
func (w *WebhookListener) SubscribeAlerts(ctx context.Context) (<-chan domain.AlertEvent, func()) {
	ch := make(chan domain.AlertEvent, 256)

	w.mu.Lock()
	if w.subscribers == nil {
		w.subscribers = make(map[uint64]chan domain.AlertEvent)
	}
	id := w.nextSubID
	w.nextSubID++
	w.subscribers[id] = ch
	w.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			w.mu.Lock()
			delete(w.subscribers, id)
			close(ch)
			w.mu.Unlock()
		})
	}

	if ctx != nil {
		go func() {
			<-ctx.Done()
			cancel()
		}()
	}

	return ch, cancel
}

// SubscribePurpleEvents registers a buffered subscriber receiving every ingested
// Purple Team triage and containment webhook event.
func (w *WebhookListener) SubscribePurpleEvents(ctx context.Context) (<-chan PurpleWebhookEvent, func()) {
	ch := make(chan PurpleWebhookEvent, 256)

	w.mu.Lock()
	if w.purpleSubscribers == nil {
		w.purpleSubscribers = make(map[uint64]chan PurpleWebhookEvent)
	}
	id := w.nextSubID
	w.nextSubID++
	w.purpleSubscribers[id] = ch
	w.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			w.mu.Lock()
			delete(w.purpleSubscribers, id)
			close(ch)
			w.mu.Unlock()
		})
	}

	if ctx != nil {
		go func() {
			<-ctx.Done()
			cancel()
		}()
	}

	return ch, cancel
}

// Addr blocks until the listener binds (or fails to bind) and returns the actual listen address.
func (w *WebhookListener) Addr(ctx context.Context) (string, error) {
	select {
	case <-w.readyCh:
		w.mu.RLock()
		addr := w.boundAddr
		err := w.startErr
		w.mu.RUnlock()
		if err != nil {
			return "", err
		}
		return addr, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// StartListener starts the HTTP webhook server on listenAddr and blocks until ctx is cancelled.
func (w *WebhookListener) StartListener(ctx context.Context, listenAddr string) error {
	if strings.TrimSpace(listenAddr) == "" {
		err := fmt.Errorf("telemetry: listenAddr must not be empty")
		w.signalReady("", err)
		return err
	}

	lis, err := net.Listen("tcp", listenAddr)
	if err != nil {
		wrapped := fmt.Errorf("telemetry: listen %q: %w", listenAddr, err)
		w.signalReady("", wrapped)
		return wrapped
	}

	w.signalReady(lis.Addr().String(), nil)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("POST /api/v1/webhooks/{provider}", w.handleWebhook)
	mux.HandleFunc("POST /webhook/{provider}", w.handleWebhook)
	mux.HandleFunc("POST /api/v1/webhooks/{provider}/triage", w.handlePurpleWebhook("triage"))
	mux.HandleFunc("POST /api/v1/webhooks/{provider}/contain", w.handlePurpleWebhook("containment"))
	mux.HandleFunc("POST /webhook/{provider}/triage", w.handlePurpleWebhook("triage"))
	mux.HandleFunc("POST /webhook/{provider}/contain", w.handlePurpleWebhook("containment"))

	w.mu.RLock()
	tlsCfg := w.tlsConfig
	w.mu.RUnlock()

	srv := &http.Server{
		Handler:           mux,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		var serveErr error
		if tlsCfg != nil {
			serveErr = srv.ServeTLS(lis, "", "")
		} else {
			serveErr = srv.Serve(lis)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return <-errCh
	case err := <-errCh:
		return err
	}
}

func (w *WebhookListener) handleWebhook(rw http.ResponseWriter, r *http.Request) {
	provider := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))

	w.mu.RLock()
	adapter, ok := w.adapters[provider]
	expectedToken := w.bearerToken
	requireAuth := w.requireAuth
	w.mu.RUnlock()

	if !authenticateWebhook(rw, r, expectedToken, requireAuth) {
		return
	}

	if !ok {
		http.Error(rw, fmt.Sprintf("unknown telemetry provider %q", provider), http.StatusNotFound)
		return
	}

	body, ok := readBoundedWebhookBody(rw, r)
	if !ok {
		return
	}

	events, err := adapter.Normalize(body)
	if err != nil {
		http.Error(rw, fmt.Sprintf("normalize %s payload: %v", provider, err), http.StatusBadRequest)
		return
	}

	w.publishAlerts(r.Context(), events)

	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(http.StatusAccepted)
	_, _ = fmt.Fprintf(rw, `{"accepted":%d}`, len(events))
}

func (w *WebhookListener) handlePurpleWebhook(kind string) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		provider := strings.ToLower(strings.TrimSpace(r.PathValue("provider")))
		if provider == "" {
			http.Error(rw, "missing telemetry provider", http.StatusBadRequest)
			return
		}

		w.mu.RLock()
		expectedToken := w.bearerToken
		requireAuth := w.requireAuth
		w.mu.RUnlock()

		if !authenticateWebhook(rw, r, expectedToken, requireAuth) {
			return
		}

		body, ok := readBoundedWebhookBody(rw, r)
		if !ok {
			return
		}

		events, err := parsePurpleWebhookPayload(kind, provider, body)
		if err != nil {
			http.Error(rw, fmt.Sprintf("parse %s %s payload: %v", provider, kind, err), http.StatusBadRequest)
			return
		}

		w.publishPurpleEvents(events)

		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(http.StatusAccepted)
		_, _ = fmt.Fprintf(rw, `{"accepted":%d,"kind":%q}`, len(events), kind)
	}
}

func authenticateWebhook(rw http.ResponseWriter, r *http.Request, expectedToken string, requireAuth bool) bool {
	if requireAuth && expectedToken == "" {
		http.Error(rw, "webhook authentication token not configured", http.StatusUnauthorized)
		return false
	}

	if expectedToken != "" {
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		const prefix = "Bearer "
		if !strings.HasPrefix(authz, prefix) {
			http.Error(rw, "missing bearer token", http.StatusUnauthorized)
			return false
		}
		got := strings.TrimSpace(strings.TrimPrefix(authz, prefix))
		if subtle.ConstantTimeCompare([]byte(got), []byte(expectedToken)) != 1 {
			http.Error(rw, "invalid bearer token", http.StatusUnauthorized)
			return false
		}
	}
	return true
}

func readBoundedWebhookBody(rw http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxWebhookBodyBytes+1))
	if err != nil {
		http.Error(rw, "failed to read webhook body", http.StatusBadRequest)
		return nil, false
	}
	if len(body) > maxWebhookBodyBytes {
		http.Error(rw, "webhook payload exceeds 1 MiB limit", http.StatusRequestEntityTooLarge)
		return nil, false
	}
	return body, true
}

type purpleWebhookDTO struct {
	RangeID          string `json:"range_id"`
	TaskID           string `json:"task_id"`
	TargetIP         string `json:"target_ip"`
	TargetHost       string `json:"target_host"`
	SourceIP         string `json:"source_ip"`
	MitreID          string `json:"mitre_id"`
	MitreTechniqueID string `json:"mitre_technique_id"`
	TechniqueID      string `json:"technique_id"`
	Analyst          string `json:"analyst"`
	User             string `json:"user"`
	Assignee         string `json:"assignee"`
	Notes            string `json:"notes"`
	Comment          string `json:"comment"`
	Action           string `json:"action"`
	Remediation      string `json:"remediation"`
	Timestamp        string `json:"timestamp"`
	AtTimestamp      string `json:"@timestamp"`
	TriagedAt        string `json:"triaged_at"`
	ContainedAt      string `json:"contained_at"`
}

func parsePurpleWebhookPayload(kind, provider string, body []byte) ([]PurpleWebhookEvent, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty payload")
	}

	raws, err := decodeJSONBatchOrNDJSON(trimmed, provider)
	if err != nil {
		return nil, err
	}
	if len(raws) == 1 && len(raws[0]) > 0 && raws[0][0] == '{' {
		var env struct {
			Events []json.RawMessage `json:"events"`
		}
		if err := json.Unmarshal(raws[0], &env); err == nil && len(env.Events) > 0 {
			raws = env.Events
		}
	}

	out := make([]PurpleWebhookEvent, 0, len(raws))
	for i, raw := range raws {
		var dto purpleWebhookDTO
		if err := json.Unmarshal(raw, &dto); err != nil {
			return nil, fmt.Errorf("decode purple event[%d]: %w", i, err)
		}

		taskID := strings.TrimSpace(dto.TaskID)
		targetIP := firstNonEmpty(dto.TargetIP, dto.TargetHost, dto.SourceIP)
		mitreID := strings.ToUpper(firstNonEmpty(dto.MitreID, dto.MitreTechniqueID, dto.TechniqueID))

		if taskID == "" && (targetIP == "" || mitreID == "") {
			return nil, fmt.Errorf("purple event[%d] requires task_id or both target_ip and mitre_id", i)
		}

		tsRaw := firstNonEmpty(dto.Timestamp, dto.AtTimestamp)
		if kind == "triage" {
			tsRaw = firstNonEmpty(tsRaw, dto.TriagedAt)
		} else {
			tsRaw = firstNonEmpty(tsRaw, dto.ContainedAt)
		}
		ts, err := parseFlexibleTimestamp(tsRaw)
		if err != nil {
			ts = time.Now().UTC()
		}

		out = append(out, PurpleWebhookEvent{
			Kind:           kind,
			RangeID:        strings.TrimSpace(dto.RangeID),
			TaskID:         taskID,
			TargetIP:       targetIP,
			MitreID:        mitreID,
			Analyst:        firstNonEmpty(dto.Analyst, dto.Assignee, dto.User),
			Notes:          firstNonEmpty(dto.Notes, dto.Comment),
			Action:         firstNonEmpty(dto.Action, dto.Remediation),
			Provider:       provider,
			Timestamp:      ts,
			RawPayloadJSON: append([]byte(nil), raw...),
		})
	}
	return out, nil
}

func (w *WebhookListener) signalReady(addr string, err error) {
	w.mu.Lock()
	w.boundAddr = addr
	w.startErr = err
	select {
	case <-w.readyCh:
	default:
		close(w.readyCh)
	}
	w.mu.Unlock()
}

func (w *WebhookListener) publishAlerts(ctx context.Context, events []domain.AlertEvent) {
	if len(events) == 0 {
		return
	}

	w.mu.RLock()
	if len(w.subscribers) > 0 {
		for _, evt := range events {
			for _, ch := range w.subscribers {
				select {
				case ch <- evt:
				default:
				}
			}
			select {
			case w.alerts <- evt:
			default:
			}
		}
		w.mu.RUnlock()
		return
	}
	w.mu.RUnlock()

	// Release the read lock before any potentially blocking legacy channel send so
	// concurrent writers (SubscribeAlerts, SetBearerToken, RegisterAdapter) never stall.
	for _, evt := range events {
		select {
		case w.alerts <- evt:
		case <-ctx.Done():
			return
		}
	}
}

func (w *WebhookListener) publishPurpleEvents(events []PurpleWebhookEvent) {
	if len(events) == 0 {
		return
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	for _, evt := range events {
		for _, ch := range w.purpleSubscribers {
			select {
			case ch <- evt:
			default:
			}
		}
	}
}
