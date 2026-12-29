// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type stubC2 struct {
	mu       sync.Mutex
	agents   []ports.AgentInfo
	controls []struct {
		agentID   string
		directive ports.ControlDirective
	}
	eventsCh chan ports.AgentEvent
}

func newStubC2(agents ...ports.AgentInfo) *stubC2 {
	return &stubC2{
		agents:   agents,
		eventsCh: make(chan ports.AgentEvent, 16),
	}
}

func (c *stubC2) WaitForAgent(_ context.Context, agentID string) (ports.AgentInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, a := range c.agents {
		if a.AgentID == agentID {
			return a, nil
		}
	}
	return ports.AgentInfo{}, ports.ErrNotFound
}

func (c *stubC2) ListAgents() []ports.AgentInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]ports.AgentInfo(nil), c.agents...)
}

func (c *stubC2) DispatchTask(_ context.Context, _ string, _ ports.TaskDispatch) error {
	return nil
}

func (c *stubC2) SendControl(_ context.Context, agentID string, directive ports.ControlDirective) error {
	c.mu.Lock()
	c.controls = append(c.controls, struct {
		agentID   string
		directive ports.ControlDirective
	}{agentID: agentID, directive: directive})
	c.mu.Unlock()
	return nil
}

func (c *stubC2) Ping(_ context.Context, _ string) error { return nil }

func (c *stubC2) SubscribeEvents(ctx context.Context) (<-chan ports.AgentEvent, func()) {
	out := make(chan ports.AgentEvent, 16)
	done := make(chan struct{})
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case ev, ok := <-c.eventsCh:
				if !ok {
					return
				}
				out <- ev
			}
		}
	}()
	var once sync.Once
	return out, func() { once.Do(func() { close(done) }) }
}

type stubTelemetry struct {
	ch chan domain.AlertEvent
}

func (t *stubTelemetry) StartListener(_ context.Context, _ string) error { return nil }
func (t *stubTelemetry) RegisterAdapter(_ string, _ ports.SIEMNormalizer) error {
	return nil
}
func (t *stubTelemetry) Alerts() <-chan domain.AlertEvent { return t.ch }
func (t *stubTelemetry) SubscribeAlerts(ctx context.Context) (<-chan domain.AlertEvent, func()) {
	out := make(chan domain.AlertEvent, 16)
	done := make(chan struct{})
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case ev, ok := <-t.ch:
				if !ok {
					return
				}
				out <- ev
			}
		}
	}()
	var once sync.Once
	return out, func() { once.Do(func() { close(done) }) }
}

func sampleAPITopology(name string) domain.Topology {
	return domain.Topology{
		APIVersion: "meteor.x-afe.org/v1alpha1",
		Kind:       "Topology",
		Metadata:   domain.Metadata{Name: name, License: "MIT"},
		Networks: []domain.Network{
			{Name: "corp-net", CIDR: "10.10.0.0/24", VLANID: 10, Egress: "deny"},
		},
		Nodes: []domain.Node{
			{
				ID:    "win-target",
				Image: "win2022",
				VCPU:  2,
				RAMMB: 4096,
				Interfaces: []domain.NodeInterface{
					{Network: "corp-net", IP: "10.10.0.10"},
				},
				Roles: []string{"target", "meteor-bot"},
			},
		},
		Telemetry: domain.TelemetrySpec{Provider: "wazuh", WebhookPort: 8443},
	}
}

func doJSONReq(t *testing.T, handler http.Handler, method, target, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request body: %v", err)
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, target, reader)
	req.Host = "127.0.0.1:8080"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestAPIServerRBACOwnerIsolationPurpleScoringAndC2(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	adminPlaintext := "mtr_bootstrap_admin_secret_token"
	adminUser, err := BootstrapAdmin(ctx, store, "admin", adminPlaintext)
	if err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	// Verify BootstrapAdmin is idempotent on restart.
	if _, err := BootstrapAdmin(ctx, store, "admin", adminPlaintext); err != nil {
		t.Fatalf("BootstrapAdmin second call: %v", err)
	}

	srv, err := NewServer(store, Config{
		AuthRequired:       true,
		CORSAllowedOrigins: []string{"https://console.meteor.local", "*"},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	h := srv.Handler()

	// 1. Health endpoint is unauthenticated.
	healthRec := doJSONReq(t, h, http.MethodGet, "/api/v1/health", "", nil)
	if healthRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/health status=%d body=%s", healthRec.Code, healthRec.Body.String())
	}
	var healthBody map[string]any
	if err := json.Unmarshal(healthRec.Body.Bytes(), &healthBody); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if healthBody["status"] != "ok" || healthBody["mode"] != "sqlite" || healthBody["auth_required"] != true {
		t.Fatalf("unexpected health body: %+v", healthBody)
	}

	// 2. Unauthenticated /auth/me must return 401.
	if rec := doJSONReq(t, h, http.MethodGet, "/api/v1/auth/me", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /auth/me, got %d", rec.Code)
	}

	// 3. Authenticated admin /auth/me returns identity.
	meRec := doJSONReq(t, h, http.MethodGet, "/api/v1/auth/me", adminPlaintext, nil)
	if meRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/me status=%d body=%s", meRec.Code, meRec.Body.String())
	}
	var meBody map[string]string
	_ = json.Unmarshal(meRec.Body.Bytes(), &meBody)
	if meBody["username"] != "admin" || meBody["role"] != "admin" || meBody["id"] != adminUser.ID {
		t.Fatalf("unexpected /auth/me: %+v", meBody)
	}

	// 4. Admin creates operator and viewer tokens.
	opTokRec := doJSONReq(t, h, http.MethodPost, "/api/v1/auth/tokens", adminPlaintext, map[string]any{
		"username":         "op-alice",
		"role":             "operator",
		"label":            "purple-ops",
		"expires_in_hours": 24,
	})
	if opTokRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/auth/tokens (operator) status=%d body=%s", opTokRec.Code, opTokRec.Body.String())
	}
	var opTokResp struct {
		ID     string `json:"id"`
		Token  string `json:"token"`
		Role   string `json:"role"`
		UserID string `json:"user_id"`
	}
	_ = json.Unmarshal(opTokRec.Body.Bytes(), &opTokResp)
	if !strings.HasPrefix(opTokResp.Token, "mtr_") || opTokResp.Role != "operator" {
		t.Fatalf("unexpected operator token response: %+v", opTokResp)
	}

	viewTokRec := doJSONReq(t, h, http.MethodPost, "/api/v1/auth/tokens", adminPlaintext, map[string]any{
		"username": "viewer-bob",
		"role":     "viewer",
	})
	if viewTokRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/auth/tokens (viewer) status=%d", viewTokRec.Code)
	}
	var viewTokResp struct {
		Token  string `json:"token"`
		UserID string `json:"user_id"`
	}
	_ = json.Unmarshal(viewTokRec.Body.Bytes(), &viewTokResp)

	// Non-admins must be forbidden from minting tokens.
	if rec := doJSONReq(t, h, http.MethodPost, "/api/v1/auth/tokens", opTokResp.Token, map[string]any{"username": "x", "role": "viewer"}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator creating tokens, got %d", rec.Code)
	}
	if rec := doJSONReq(t, h, http.MethodPost, "/api/v1/auth/tokens", viewTokResp.Token, map[string]any{"username": "x", "role": "viewer"}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer creating tokens, got %d", rec.Code)
	}

	// 5. Seed two ranges owned by operator-alice and viewer-bob.
	t0 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	alerted := t0.Add(6 * time.Second)
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:  "range-op",
		Name:     "op-range",
		Status:   "running",
		OwnerID:  opTokResp.UserID,
		Topology: sampleAPITopology("op-range"),
		Handles:  []domain.VMHandle{{ID: "vm-1", Name: "range-op-win-target", NodeID: "win-target"}},
	}); err != nil {
		t.Fatalf("SaveRange(range-op): %v", err)
	}
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:  "range-view",
		Name:     "view-range",
		Status:   "running",
		OwnerID:  viewTokResp.UserID,
		Topology: sampleAPITopology("view-range"),
	}); err != nil {
		t.Fatalf("SaveRange(range-view): %v", err)
	}
	if err := store.RecordMTTD(ctx, domain.MTTDRecord{
		RangeID:          "range-op",
		TaskID:           "task-t1087",
		TargetHost:       "10.10.0.10",
		MitreTechniqueID: "T1087.001",
		CommandHash:      "sha256:aaa",
		StartedAt:        t0,
		AlertedAt:        &alerted,
		SIEMProvider:     "wazuh",
	}); err != nil {
		t.Fatalf("RecordMTTD: %v", err)
	}
	if err := store.RecordExecutionLog(ctx, domain.ExecutionLog{
		RangeID:   "range-op",
		TaskID:    "task-t1087",
		AgentID:   "win-target",
		Stream:    "stdout",
		Chunk:     "net user output",
		Timestamp: t0.Add(1 * time.Second),
	}); err != nil {
		t.Fatalf("RecordExecutionLog: %v", err)
	}
	if err := store.RecordAgentHeartbeat(ctx, domain.AgentHeartbeat{
		RangeID:       "range-op",
		AgentID:       "win-target",
		CPUPct:        22.5,
		MemoryMB:      512,
		ActiveWorkers: 1,
		QueueDepth:    2,
		Timestamp:     t0.Add(2 * time.Second),
	}); err != nil {
		t.Fatalf("RecordAgentHeartbeat: %v", err)
	}

	// Admin lists both ranges; operator lists only range-op; viewer lists only range-view.
	adminList := doJSONReq(t, h, http.MethodGet, "/api/v1/ranges", adminPlaintext, nil)
	var listResp struct {
		Ranges []RangeSummary `json:"ranges"`
	}
	_ = json.Unmarshal(adminList.Body.Bytes(), &listResp)
	if len(listResp.Ranges) != 2 {
		t.Fatalf("expected admin to see 2 ranges, got %d", len(listResp.Ranges))
	}

	opList := doJSONReq(t, h, http.MethodGet, "/api/v1/ranges", opTokResp.Token, nil)
	listResp.Ranges = nil
	_ = json.Unmarshal(opList.Body.Bytes(), &listResp)
	if len(listResp.Ranges) != 1 || listResp.Ranges[0].RangeID != "range-op" {
		t.Fatalf("expected operator to see only range-op, got %+v", listResp.Ranges)
	}

	// Cross-tenant access must return 403.
	if rec := doJSONReq(t, h, http.MethodGet, "/api/v1/ranges/range-op", viewTokResp.Token, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer accessing operator's range, got %d", rec.Code)
	}
	if rec := doJSONReq(t, h, http.MethodGet, "/api/v1/ranges/nonexistent", adminPlaintext, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing range, got %d", rec.Code)
	}

	// 6. Inspect range detail, topology, mttd, logs.
	c2Mock := newStubC2(ports.AgentInfo{
		AgentID:   "win-target",
		Hostname:  "WIN-01",
		OS:        "windows",
		Connected: true,
	})
	srv.AttachC2("range-op", c2Mock)

	detailRec := doJSONReq(t, h, http.MethodGet, "/api/v1/ranges/range-op", opTokResp.Token, nil)
	if detailRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/ranges/range-op status=%d body=%s", detailRec.Code, detailRec.Body.String())
	}
	var detail struct {
		Range     RangeSummary           `json:"range"`
		Topology  domain.Topology        `json:"topology"`
		Agents    []AgentStatus          `json:"agents"`
		Scorecard PurpleScorecardSummary `json:"scorecard"`
		Records   []domain.MTTDRecord    `json:"records"`
		Logs      []domain.ExecutionLog  `json:"logs"`
	}
	if err := json.Unmarshal(detailRec.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detail.Range.RangeID != "range-op" || len(detail.Agents) != 1 || !detail.Agents[0].Connected || detail.Agents[0].CPUPct != 22.5 || len(detail.Logs) != 1 {
		t.Fatalf("unexpected range detail: %+v", detail)
	}

	topoRec := doJSONReq(t, h, http.MethodGet, "/api/v1/ranges/range-op/topology", opTokResp.Token, nil)
	if topoRec.Code != http.StatusOK || !strings.Contains(topoRec.Body.String(), `"corp-net"`) {
		t.Fatalf("GET /topology failed: %d %s", topoRec.Code, topoRec.Body.String())
	}

	logsRec := doJSONReq(t, h, http.MethodGet, "/api/v1/ranges/range-op/logs?limit=10", opTokResp.Token, nil)
	if logsRec.Code != http.StatusOK || !strings.Contains(logsRec.Body.String(), "net user output") {
		t.Fatalf("GET /logs failed: %d %s", logsRec.Code, logsRec.Body.String())
	}

	// 7. Purple Team triage & contain (viewer forbidden even on own range; operator succeeds).
	if rec := doJSONReq(t, h, http.MethodPost, "/api/v1/ranges/range-view/triage", viewTokResp.Token, map[string]any{
		"task_id": "t1", "analyst": "bob", "notes": "x",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer calling triage, got %d", rec.Code)
	}

	triagedAt := alerted.Add(15 * time.Second)
	triageRec := doJSONReq(t, h, http.MethodPost, "/api/v1/ranges/range-op/triage", opTokResp.Token, map[string]any{
		"task_id":    "task-t1087",
		"analyst":    "op-alice",
		"notes":      "Confirmed enum",
		"triaged_at": triagedAt,
	})
	if triageRec.Code != http.StatusOK {
		t.Fatalf("POST /triage status=%d body=%s", triageRec.Code, triageRec.Body.String())
	}
	var triageResp struct {
		Record    domain.MTTDRecord      `json:"record"`
		Scorecard PurpleScorecardSummary `json:"scorecard"`
	}
	_ = json.Unmarshal(triageRec.Body.Bytes(), &triageResp)
	if triageResp.Record.MTTTSec != 15.0 || triageResp.Scorecard.TriagedSteps != 1 || triageResp.Scorecard.TriageRatePct != 100.0 {
		t.Fatalf("unexpected triage response: %+v", triageResp)
	}

	containedAt := alerted.Add(45 * time.Second)
	containRec := doJSONReq(t, h, http.MethodPost, "/api/v1/ranges/range-op/contain", opTokResp.Token, map[string]any{
		"task_id":      "task-t1087",
		"analyst":      "op-alice",
		"action":       "disabled account",
		"contained_at": containedAt,
	})
	if containRec.Code != http.StatusOK {
		t.Fatalf("POST /contain status=%d body=%s", containRec.Code, containRec.Body.String())
	}
	var containResp struct {
		Record    domain.MTTDRecord      `json:"record"`
		Scorecard PurpleScorecardSummary `json:"scorecard"`
	}
	_ = json.Unmarshal(containRec.Body.Bytes(), &containResp)
	if containResp.Record.MTTCSec != 45.0 || containResp.Scorecard.ContainedSteps != 1 || containResp.Scorecard.MeanMTTCSec != 45.0 || containResp.Scorecard.MeanMTTDSec != 6.0 {
		t.Fatalf("unexpected contain response: %+v", containResp)
	}

	// Verify GET /mttd includes all MTTD/MTTT/MTTC summary fields.
	mttdRec := doJSONReq(t, h, http.MethodGet, "/api/v1/ranges/range-op/mttd", opTokResp.Token, nil)
	if mttdRec.Code != http.StatusOK {
		t.Fatalf("GET /mttd status=%d", mttdRec.Code)
	}
	if !strings.Contains(mttdRec.Body.String(), `"mean_mttt_sec":15`) || !strings.Contains(mttdRec.Body.String(), `"mean_mttc_sec":45`) {
		t.Fatalf("expected MTTT and MTTC in /mttd response, got %s", mttdRec.Body.String())
	}

	// 8. C2 control endpoint forwards directives including kill_switch.
	if rec := doJSONReq(t, h, http.MethodPost, "/api/v1/ranges/range-view/c2/control", viewTokResp.Token, map[string]any{
		"agent_id": "win-target", "action": "pause",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer calling c2/control, got %d", rec.Code)
	}

	for _, tc := range []struct {
		action string
		taskID string
		want   ports.ControlDirective
	}{
		{"pause", "", ports.ControlDirective{Action: ports.ControlActionPause}},
		{"resume", "", ports.ControlDirective{Action: ports.ControlActionResume}},
		{"prioritize", "task-t1087", ports.ControlDirective{Action: ports.ControlActionPrioritize, TaskID: "task-t1087"}},
		{"abort", "task-t1087", ports.ControlDirective{Action: ports.ControlActionAbort, TaskID: "task-t1087"}},
		{"kill_switch", "", ports.ControlDirective{Action: ports.ControlActionAbort, GlobalKillSwitch: true}},
	} {
		rec := doJSONReq(t, h, http.MethodPost, "/api/v1/ranges/range-op/c2/control", opTokResp.Token, map[string]any{
			"agent_id": "win-target",
			"action":   tc.action,
			"task_id":  tc.taskID,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /c2/control (%s) status=%d body=%s", tc.action, rec.Code, rec.Body.String())
		}
	}
	if len(c2Mock.controls) != 5 || !c2Mock.controls[4].directive.GlobalKillSwitch {
		t.Fatalf("unexpected C2 directives dispatched: %+v", c2Mock.controls)
	}

	// 9. Strict CORS allowlist rejects disallowed origin and wildcard.
	okPreflight := httptest.NewRequest(http.MethodOptions, "/api/v1/ranges", nil)
	okPreflight.Host = "127.0.0.1:8080"
	okPreflight.Header.Set("Origin", "https://console.meteor.local")
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okPreflight)
	if okRec.Code != http.StatusNoContent || okRec.Header().Get("Access-Control-Allow-Origin") != "https://console.meteor.local" {
		t.Fatalf("expected allowed CORS preflight, got status=%d header=%q", okRec.Code, okRec.Header().Get("Access-Control-Allow-Origin"))
	}

	badPreflight := httptest.NewRequest(http.MethodOptions, "/api/v1/ranges", nil)
	badPreflight.Host = "127.0.0.1:8080"
	badPreflight.Header.Set("Origin", "https://evil.example")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badPreflight)
	if badRec.Code != http.StatusForbidden || badRec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected forbidden CORS preflight, got status=%d header=%q", badRec.Code, badRec.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestWebSocketEventHubAuthFilteringAndBridges(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	adminToken := "mtr_ws_admin_token"
	adminUser, err := BootstrapAdmin(ctx, store, "admin", adminToken)
	if err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:  "ws-range",
		Name:     "ws-lab",
		Status:   "running",
		OwnerID:  adminUser.ID,
		Topology: sampleAPITopology("ws-lab"),
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	srv, err := NewServer(store, Config{AuthRequired: true})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/events"

	// Unauthenticated WS connect must fail with 401.
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, resp, err := websocket.Dial(dialCtx, wsURL+"?range_id=ws-range", nil)
	if err == nil {
		t.Fatalf("expected unauthenticated WS dial to fail")
	}
	if resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated WS dial, got resp=%+v err=%v", resp, err)
	}

	// Authenticated WS dial succeeds and receives range-filtered events.
	conn, _, err := websocket.Dial(dialCtx, wsURL+"?range_id=ws-range&token="+adminToken, nil)
	if err != nil {
		t.Fatalf("authenticated websocket.Dial failed: %v", err)
	}
	defer func() { _ = conn.CloseNow() }()

	// Wait until hub registers the subscriber.
	deadline := time.Now().Add(2 * time.Second)
	for srv.Hub().SubscriberCount() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	// Event for another range must be filtered out; event for ws-range must arrive.
	srv.Hub().Publish(EventFrame{Type: EventHeartbeat, RangeID: "other-range", Payload: map[string]any{"cpu_pct": 1.0}})

	c2Mock := newStubC2()
	stopC2 := srv.BridgeC2Events(ctx, "ws-range", c2Mock)
	defer stopC2()

	telMock := &stubTelemetry{ch: make(chan domain.AlertEvent, 4)}
	stopTel := srv.BridgeTelemetryAlerts(ctx, "ws-range", telMock)
	defer stopTel()

	c2Mock.eventsCh <- ports.AgentEvent{
		AgentID: "bot-1",
		Kind:    ports.EventHeartbeat,
		CPUPct:  42.0,
	}
	telMock.ch <- domain.AlertEvent{
		AlertID:  "alert-1",
		Provider: "wazuh",
		RuleID:   "100001",
		MitreIDs: []string{"T1082"},
	}

	gotTypes := make(map[EventType]bool)
	for i := 0; i < 2; i++ {
		var frame EventFrame
		readCtx, readCancel := context.WithTimeout(ctx, 3*time.Second)
		err := wsjson.Read(readCtx, conn, &frame)
		readCancel()
		if err != nil {
			t.Fatalf("wsjson.Read frame %d: %v", i, err)
		}
		if frame.RangeID != "ws-range" {
			t.Fatalf("received frame for unexpected range_id %q", frame.RangeID)
		}
		gotTypes[frame.Type] = true
	}
	if !gotTypes[EventHeartbeat] || !gotTypes[EventAlert] {
		t.Fatalf("expected heartbeat and alert WS frames, got %+v", gotTypes)
	}
}

func TestStaticSPADashboardAndTLS13Server(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	webDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<html>METEOR-SPA</html>"), 0o600); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "app.js"), []byte("console.log('meteor');"), 0o600); err != nil {
		t.Fatalf("write app.js: %v", err)
	}

	certFile, keyFile, certPool := generateSelfSignedCertFiles(t, t.TempDir())

	srv, err := NewServer(store, Config{
		ListenAddr:   "127.0.0.1:0",
		AuthRequired: false,
		WebDir:       webDir,
		TLSCertFile:  certFile,
		TLSKeyFile:   keyFile,
	})
	if err != nil {
		t.Fatalf("NewServer(TLS+SPA): %v", err)
	}

	ctx := context.Background()
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    certPool,
				MinVersion: tls.VersionTLS13,
			},
		},
		Timeout: 5 * time.Second,
	}
	baseURL := "https://" + srv.Addr()

	// 1. Verify TLS 1.3 handshake on /api/v1/health.
	resp, err := client.Get(baseURL + "/api/v1/health")
	if err != nil {
		t.Fatalf("GET /api/v1/health over TLS 1.3: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 200 OK, got status=%d tls=%+v", resp.StatusCode, resp.TLS)
	}

	// 2. Static asset serves directly.
	jsResp, err := client.Get(baseURL + "/app.js")
	if err != nil {
		t.Fatalf("GET /app.js: %v", err)
	}
	jsBody, _ := io.ReadAll(jsResp.Body)
	_ = jsResp.Body.Close()
	if jsResp.StatusCode != http.StatusOK || !strings.Contains(string(jsBody), "meteor") {
		t.Fatalf("unexpected /app.js response: %d %q", jsResp.StatusCode, string(jsBody))
	}

	// 3. SPA fallback serves index.html for client-side routes.
	spaResp, err := client.Get(baseURL + "/ranges/lab-01")
	if err != nil {
		t.Fatalf("GET /ranges/lab-01: %v", err)
	}
	spaBody, _ := io.ReadAll(spaResp.Body)
	_ = spaResp.Body.Close()
	if spaResp.StatusCode != http.StatusOK || !strings.Contains(string(spaBody), "METEOR-SPA") {
		t.Fatalf("expected SPA index.html fallback, got %d %q", spaResp.StatusCode, string(spaBody))
	}

	// 4. Unknown /api/ path must NOT fall back to index.html; must return JSON 404.
	api404Resp, err := client.Get(baseURL + "/api/v1/does-not-exist")
	if err != nil {
		t.Fatalf("GET /api/v1/does-not-exist: %v", err)
	}
	api404Body, _ := io.ReadAll(api404Resp.Body)
	_ = api404Resp.Body.Close()
	if api404Resp.StatusCode != http.StatusNotFound || strings.Contains(string(api404Body), "METEOR-SPA") {
		t.Fatalf("expected JSON 404 for unknown API route, got %d %q", api404Resp.StatusCode, string(api404Body))
	}

	// 5. Symlink escape inside webDir must be rejected (403) and never leak outside files.
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("TOP_SECRET_OUTSIDE"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(webDir, "leak.txt")); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	leakResp, err := client.Get(baseURL + "/leak.txt")
	if err != nil {
		t.Fatalf("GET /leak.txt: %v", err)
	}
	leakBody, _ := io.ReadAll(leakResp.Body)
	_ = leakResp.Body.Close()
	if leakResp.StatusCode != http.StatusForbidden || strings.Contains(string(leakBody), "TOP_SECRET_OUTSIDE") {
		t.Fatalf("expected 403 rejecting symlink escape, got status=%d body=%q", leakResp.StatusCode, string(leakBody))
	}
}

func TestSecurityHardeningTokenRolesWildcardOriginsWSEmptyRangeAndShutdown(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	adminToken := "mtr_hardening_admin_tok"
	adminUser, err := BootstrapAdmin(ctx, store, "admin", adminToken)
	if err != nil {
		t.Fatalf("BootstrapAdmin: %v", err)
	}

	// Seed a viewer user and a disabled user.
	viewerUser := &domain.UserRecord{Username: "viewer-only", Role: domain.RoleViewer}
	if err := store.UpsertUser(ctx, viewerUser); err != nil {
		t.Fatalf("UpsertUser(viewer): %v", err)
	}
	disabledUser := &domain.UserRecord{Username: "disabled-op", Role: domain.RoleOperator, Disabled: true}
	if err := store.UpsertUser(ctx, disabledUser); err != nil {
		t.Fatalf("UpsertUser(disabled): %v", err)
	}

	srv, err := NewServer(store, Config{
		ListenAddr:         "127.0.0.1:0",
		AuthRequired:       true,
		CORSAllowedOrigins: []string{"https://*", "https://*.example.com", "https://trusted.meteor.local"},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	h := srv.Handler()

	// 1. Minting a token with role exceeding user's role must fail with 400.
	if rec := doJSONReq(t, h, http.MethodPost, "/api/v1/auth/tokens", adminToken, map[string]any{
		"username": "viewer-only",
		"role":     "operator",
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when requested token role exceeds user role, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Minting a token for a disabled user must fail with 409.
	if rec := doJSONReq(t, h, http.MethodPost, "/api/v1/auth/tokens", adminToken, map[string]any{
		"username": "disabled-op",
		"role":     "viewer",
	}); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 when minting token for disabled user, got %d body=%s", rec.Code, rec.Body.String())
	}

	// Valid viewer token for viewer-only succeeds.
	vTokRec := doJSONReq(t, h, http.MethodPost, "/api/v1/auth/tokens", adminToken, map[string]any{
		"username": "viewer-only",
		"role":     "viewer",
	})
	if vTokRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for valid viewer token, got %d body=%s", vTokRec.Code, vTokRec.Body.String())
	}
	var vTok struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(vTokRec.Body.Bytes(), &vTok)

	// 3. Wildcard origins (https://*, https://*.example.com) must be ignored in both CORS and WS patterns.
	for _, pat := range srv.wsOriginPatterns() {
		if strings.Contains(pat, "*") {
			t.Fatalf("wsOriginPatterns must not include wildcard pattern %q", pat)
		}
	}
	wildReq := httptest.NewRequest(http.MethodOptions, "/api/v1/ranges", nil)
	wildReq.Host = "127.0.0.1:8080"
	wildReq.Header.Set("Origin", "https://sub.example.com")
	wildRec := httptest.NewRecorder()
	h.ServeHTTP(wildRec, wildReq)
	if wildRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for wildcard-pattern origin, got %d", wildRec.Code)
	}

	// 4. Empty RangeID WS frames must NOT leak to range-filtered or non-admin subscribers,
	//    and Server.Shutdown() must cleanly close active WebSocket connections.
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:  "viewer-range",
		Name:     "viewer-lab",
		Status:   "running",
		OwnerID:  viewerUser.ID,
		Topology: sampleAPITopology("viewer-lab"),
	}); err != nil {
		t.Fatalf("SaveRange(viewer-range): %v", err)
	}
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:  "admin-range",
		Name:     "admin-lab",
		Status:   "running",
		OwnerID:  adminUser.ID,
		Topology: sampleAPITopology("admin-lab"),
	}); err != nil {
		t.Fatalf("SaveRange(admin-range): %v", err)
	}

	if err := srv.Start(ctx); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	wsURL := "ws://" + srv.Addr() + "/ws/events"

	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(dialCtx, wsURL+"?token="+vTok.Token, nil)
	if err != nil {
		t.Fatalf("viewer websocket.Dial: %v", err)
	}
	defer func() { _ = conn.CloseNow() }()

	deadline := time.Now().Add(2 * time.Second)
	for srv.Hub().SubscriberCount() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	// Publish unscoped empty-RangeID frame and admin-only frame (both MUST be skipped), then viewer's frame.
	srv.Hub().Publish(EventFrame{Type: EventRangeUpdated, RangeID: "", Payload: map[string]any{"secret": "global"}})
	srv.Hub().Publish(EventFrame{Type: EventRangeUpdated, RangeID: "admin-range", Payload: map[string]any{"secret": "admin"}})
	srv.Hub().Publish(EventFrame{Type: EventRangeUpdated, RangeID: "viewer-range", Payload: map[string]any{"ok": true}})

	var gotFrame EventFrame
	readCtx, readCancel := context.WithTimeout(ctx, 3*time.Second)
	err = wsjson.Read(readCtx, conn, &gotFrame)
	readCancel()
	if err != nil {
		t.Fatalf("wsjson.Read viewer frame: %v", err)
	}
	if gotFrame.RangeID != "viewer-range" {
		t.Fatalf("non-admin subscriber received unauthorized frame: %+v", gotFrame)
	}

	// Shutdown must close active WS connections promptly via EventHub.Close().
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("srv.Shutdown: %v", err)
	}
	postShutCtx, postShutCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer postShutCancel()
	var afterClose EventFrame
	if err := wsjson.Read(postShutCtx, conn, &afterClose); err == nil {
		t.Fatalf("expected WS connection to close on Server.Shutdown, got frame %+v", afterClose)
	}
}

func generateSelfSignedCertFiles(t *testing.T, dir string) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ECDSA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create self-signed cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal EC key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certPath = filepath.Join(dir, "server.crt")
	keyPath = filepath.Join(dir, "server.key")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return certPath, keyPath, pool
}
