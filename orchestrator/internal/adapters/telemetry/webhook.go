// SPDX-License-Identifier: MPL-2.0

package telemetry

import (
	"context"
	"crypto/subtle"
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

const maxWebhookBodyBytes = 1 << 20 // 1 MiB

// WebhookListener implements ports.TelemetryPort over HTTP for SIEM webhook ingestion.
type WebhookListener struct {
	mu          sync.RWMutex
	adapters    map[string]ports.SIEMNormalizer
	bearerToken string
	alerts      chan domain.AlertEvent
	boundAddr   string
	readyCh     chan struct{}
}

// NewWebhookListener constructs a WebhookListener with an internal buffered alert stream.
func NewWebhookListener() *WebhookListener {
	return &WebhookListener{
		adapters: make(map[string]ports.SIEMNormalizer),
		alerts:   make(chan domain.AlertEvent, 256),
		readyCh:  make(chan struct{}),
	}
}

// SetBearerToken configures an optional shared bearer token required on POST /webhook/{provider}.
func (w *WebhookListener) SetBearerToken(token string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.bearerToken = strings.TrimSpace(token)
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

// Alerts returns the read-only stream of normalized AlertEvents.
func (w *WebhookListener) Alerts() <-chan domain.AlertEvent {
	return w.alerts
}

// Addr blocks briefly until the listener binds and returns the actual listen address (useful with :0).
func (w *WebhookListener) Addr(ctx context.Context) (string, error) {
	select {
	case <-w.readyCh:
		w.mu.RLock()
		defer w.mu.RUnlock()
		return w.boundAddr, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// StartListener starts the HTTP webhook server on listenAddr and blocks until ctx is cancelled.
func (w *WebhookListener) StartListener(ctx context.Context, listenAddr string) error {
	if strings.TrimSpace(listenAddr) == "" {
		return fmt.Errorf("telemetry: listenAddr must not be empty")
	}

	lis, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("telemetry: listen %q: %w", listenAddr, err)
	}

	w.mu.Lock()
	w.boundAddr = lis.Addr().String()
	select {
	case <-w.readyCh:
	default:
		close(w.readyCh)
	}
	w.mu.Unlock()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("POST /webhook/{provider}", w.handleWebhook)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		err := srv.Serve(lis)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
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
	w.mu.RUnlock()

	if !ok {
		http.Error(rw, fmt.Sprintf("unknown telemetry provider %q", provider), http.StatusNotFound)
		return
	}

	if expectedToken != "" {
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		const prefix = "Bearer "
		if !strings.HasPrefix(authz, prefix) {
			http.Error(rw, "missing bearer token", http.StatusUnauthorized)
			return
		}
		got := strings.TrimSpace(strings.TrimPrefix(authz, prefix))
		if subtle.ConstantTimeCompare([]byte(got), []byte(expectedToken)) != 1 {
			http.Error(rw, "invalid bearer token", http.StatusUnauthorized)
			return
		}
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxWebhookBodyBytes+1))
	if err != nil {
		http.Error(rw, "failed to read webhook body", http.StatusBadRequest)
		return
	}
	if len(body) > maxWebhookBodyBytes {
		http.Error(rw, "webhook payload exceeds 1 MiB limit", http.StatusRequestEntityTooLarge)
		return
	}

	events, err := adapter.Normalize(body)
	if err != nil {
		http.Error(rw, fmt.Sprintf("normalize %s payload: %v", provider, err), http.StatusBadRequest)
		return
	}

	for _, evt := range events {
		select {
		case w.alerts <- evt:
		case <-r.Context().Done():
			return
		}
	}

	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(http.StatusAccepted)
	_, _ = fmt.Fprintf(rw, `{"accepted":%d}`, len(events))
}
