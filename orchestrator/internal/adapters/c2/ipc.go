// SPDX-License-Identifier: MPL-2.0

package c2

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

var (
	_ ports.AgentC2Port   = (*IPCClient)(nil)
	_ ports.TelemetryPort = (*IPCTelemetryClient)(nil)
)

const maxIPCScannerBytes = 1024 * 1024

// IPCServer exposes live C2 monitoring and operator controls over a local 0600 Unix socket.
type IPCServer struct {
	socketPath       string
	listener         net.Listener
	httpServer       *http.Server
	stopEventsCtx    context.Context
	stopEventsCancel context.CancelFunc

	telMu     sync.RWMutex
	telemetry ports.TelemetryPort
}

type ipcControlRequest struct {
	AgentID   string                 `json:"agent_id"`
	Directive ports.ControlDirective `json:"directive"`
}

type ipcPingRequest struct {
	AgentID string `json:"agent_id"`
}

// StartIPCServer binds a Unix domain socket at socketPath (mode 0600) backed by c2Srv.
func StartIPCServer(socketPath string, c2Srv *Server) (*IPCServer, error) {
	if strings.TrimSpace(socketPath) == "" {
		return nil, fmt.Errorf("c2 ipc: socketPath must not be empty")
	}
	if c2Srv == nil {
		return nil, fmt.Errorf("c2 ipc: server must not be nil")
	}
	dir := filepath.Dir(socketPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("c2 ipc: create socket dir %q: %w", dir, err)
		}
	}
	_ = os.Remove(socketPath)

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("c2 ipc: listen %q: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, fmt.Errorf("c2 ipc: chmod %q: %w", socketPath, err)
	}

	stopEventsCtx, stopEventsCancel := context.WithCancel(context.Background())
	ipcSrv := &IPCServer{
		socketPath:       socketPath,
		listener:         ln,
		stopEventsCtx:    stopEventsCtx,
		stopEventsCancel: stopEventsCancel,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /agents", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(c2Srv.ListAgents())
	})
	mux.HandleFunc("POST /control", func(rw http.ResponseWriter, r *http.Request) {
		var req ipcControlRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(rw, err.Error(), http.StatusBadRequest)
			return
		}
		if err := c2Srv.SendControl(r.Context(), req.AgentID, req.Directive); err != nil {
			http.Error(rw, err.Error(), http.StatusBadGateway)
			return
		}
		rw.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /ping", func(rw http.ResponseWriter, r *http.Request) {
		var req ipcPingRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(rw, err.Error(), http.StatusBadRequest)
			return
		}
		if err := c2Srv.Ping(r.Context(), req.AgentID); err != nil {
			http.Error(rw, err.Error(), http.StatusBadGateway)
			return
		}
		rw.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /events", func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/x-ndjson")
		flusher, _ := rw.(http.Flusher)
		ch, cancel := c2Srv.SubscribeEvents(r.Context())
		defer cancel()
		enc := json.NewEncoder(rw)
		for {
			select {
			case <-ipcSrv.stopEventsCtx.Done():
				return
			case <-r.Context().Done():
				return
			case evt, ok := <-ch:
				if !ok {
					return
				}
				if err := enc.Encode(evt); err != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
		}
	})
	mux.HandleFunc("GET /alerts", func(rw http.ResponseWriter, r *http.Request) {
		ipcSrv.telMu.RLock()
		tel := ipcSrv.telemetry
		ipcSrv.telMu.RUnlock()
		if tel == nil {
			rw.WriteHeader(http.StatusNoContent)
			return
		}
		rw.Header().Set("Content-Type", "application/x-ndjson")
		flusher, _ := rw.(http.Flusher)
		ch, cancel := tel.SubscribeAlerts(r.Context())
		defer cancel()
		enc := json.NewEncoder(rw)
		for {
			select {
			case <-ipcSrv.stopEventsCtx.Done():
				return
			case <-r.Context().Done():
				return
			case alert, ok := <-ch:
				if !ok {
					return
				}
				if err := enc.Encode(alert); err != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
		}
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	srv.SetKeepAlivesEnabled(false)
	ipcSrv.httpServer = srv
	go func() {
		_ = srv.Serve(ln)
	}()

	return ipcSrv, nil
}

// AttachTelemetry attaches a TelemetryPort to stream normalized SIEM alerts on GET /alerts.
func (s *IPCServer) AttachTelemetry(tel ports.TelemetryPort) {
	if s == nil {
		return
	}
	s.telMu.Lock()
	s.telemetry = tel
	s.telMu.Unlock()
}

// Close shuts down the IPC server and removes the Unix socket file.
func (s *IPCServer) Close() error {
	if s == nil {
		return nil
	}
	if s.stopEventsCancel != nil {
		s.stopEventsCancel()
	}
	var err error
	if s.httpServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err = s.httpServer.Shutdown(ctx)
		cancel()
		if err != nil {
			_ = s.httpServer.Close()
		}
	}
	if s.socketPath != "" {
		_ = os.Remove(s.socketPath)
	}
	return err
}

// IPCClient implements ports.AgentC2Port for standalone `meteor tui` over a local Unix socket.
type IPCClient struct {
	socketPath string
	httpClient *http.Client
}

// NewIPCClient creates an IPCClient bound to socketPath.
func NewIPCClient(socketPath string) *IPCClient {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	return &IPCClient{
		socketPath: socketPath,
		httpClient: &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return dialer.DialContext(ctx, "unix", socketPath)
				},
			},
		},
	}
}

// ProbeIPC returns true if socketPath exists and responds to GET /agents.
func ProbeIPC(ctx context.Context, socketPath string) bool {
	if _, err := os.Stat(socketPath); err != nil {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, "http://unix/agents", nil)
	if err != nil {
		return false
	}
	resp, err := NewIPCClient(socketPath).httpClient.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// ListAgents fetches connected agents from the running meteor load instance.
func (c *IPCClient) ListAgents() []ports.AgentInfo {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/agents", nil)
	if err != nil {
		return nil
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var agents []ports.AgentInfo
	if err := json.NewDecoder(resp.Body).Decode(&agents); err != nil {
		return nil
	}
	return agents
}

// WaitForAgent polls the IPC /agents endpoint until agentID connects or ctx expires.
func (c *IPCClient) WaitForAgent(ctx context.Context, agentID string) (ports.AgentInfo, error) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		for _, a := range c.ListAgents() {
			if a.AgentID == agentID && a.Connected {
				return a, nil
			}
		}
		select {
		case <-ctx.Done():
			return ports.AgentInfo{}, ctx.Err()
		case <-ticker.C:
		}
	}
}

// DispatchTask is unsupported over the operator TUI IPC channel.
func (c *IPCClient) DispatchTask(_ context.Context, _ string, _ ports.TaskDispatch) error {
	return errors.New("c2 ipc: task dispatch is only supported by the primary meteor load orchestrator")
}

// SendControl forwards a Pause, Resume, Prioritize, or Abort directive over IPC.
func (c *IPCClient) SendControl(ctx context.Context, agentID string, directive ports.ControlDirective) error {
	body, err := json.Marshal(ipcControlRequest{AgentID: agentID, Directive: directive})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/control", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("c2 ipc: control failed with status %d", resp.StatusCode)
	}
	return nil
}

// Ping forwards an immediate heartbeat ping over IPC.
func (c *IPCClient) Ping(ctx context.Context, agentID string) error {
	body, err := json.Marshal(ipcPingRequest{AgentID: agentID})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/ping", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("c2 ipc: ping failed with status %d", resp.StatusCode)
	}
	return nil
}

// SubscribeEvents streams live AgentEvents over the IPC NDJSON endpoint.
func (c *IPCClient) SubscribeEvents(ctx context.Context) (<-chan ports.AgentEvent, func()) {
	ch := make(chan ports.AgentEvent, 128)
	subCtx, cancelCtx := context.WithCancel(ctx)

	var once sync.Once
	cancel := func() {
		once.Do(cancelCtx)
	}

	go func() {
		defer close(ch)
		req, err := http.NewRequestWithContext(subCtx, http.MethodGet, "http://unix/events", nil)
		if err != nil {
			return
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return
		}

		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, 64*1024), maxIPCScannerBytes)
		for scanner.Scan() {
			var evt ports.AgentEvent
			if err := json.Unmarshal(scanner.Bytes(), &evt); err != nil {
				continue
			}
			select {
			case ch <- evt:
			case <-subCtx.Done():
				return
			}
		}
	}()

	return ch, cancel
}

// Telemetry returns a TelemetryPort view backed by the IPC /alerts NDJSON stream.
func (c *IPCClient) Telemetry() ports.TelemetryPort {
	return &IPCTelemetryClient{client: c}
}

// IPCTelemetryClient implements ports.TelemetryPort for standalone `meteor tui` over IPC.
type IPCTelemetryClient struct {
	client *IPCClient
}

// StartListener is unsupported on the read-only standalone TUI IPC telemetry client.
func (t *IPCTelemetryClient) StartListener(_ context.Context, _ string) error {
	return errors.New("c2 ipc: webhook listener runs in primary meteor load process")
}

// RegisterAdapter is unsupported on the read-only standalone TUI IPC telemetry client.
func (t *IPCTelemetryClient) RegisterAdapter(_ string, _ ports.SIEMNormalizer) error {
	return errors.New("c2 ipc: normalizer registration runs in primary meteor load process")
}

// Alerts returns a single-consumer channel bridged from SubscribeAlerts.
func (t *IPCTelemetryClient) Alerts() <-chan domain.AlertEvent {
	ch, _ := t.SubscribeAlerts(context.Background())
	return ch
}

// SubscribeAlerts streams live normalized AlertEvents over the IPC /alerts NDJSON endpoint.
func (t *IPCTelemetryClient) SubscribeAlerts(ctx context.Context) (<-chan domain.AlertEvent, func()) {
	ch := make(chan domain.AlertEvent, 128)
	subCtx, cancelCtx := context.WithCancel(ctx)
	var once sync.Once
	cancel := func() {
		once.Do(cancelCtx)
	}

	go func() {
		defer close(ch)
		if t == nil || t.client == nil {
			return
		}
		req, err := http.NewRequestWithContext(subCtx, http.MethodGet, "http://unix/alerts", nil)
		if err != nil {
			return
		}
		resp, err := t.client.httpClient.Do(req)
		if err != nil {
			return
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return
		}

		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, 64*1024), maxIPCScannerBytes)
		for scanner.Scan() {
			var alert domain.AlertEvent
			if err := json.Unmarshal(scanner.Bytes(), &alert); err != nil {
				continue
			}
			select {
			case ch <- alert:
			case <-subCtx.Done():
				return
			}
		}
	}()

	return ch, cancel
}
