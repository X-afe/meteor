// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

func TestDashboardAndAPILiveE2E(t *testing.T) {
	runCase := func(t *testing.T, webDir string, expectBundleAsset bool) {
		t.Helper()

		dbPath := filepath.Join(t.TempDir(), "e2e-api.db")
		store, err := state.OpenSQLite(dbPath)
		if err != nil {
			t.Fatalf("OpenSQLite: %v", err)
		}
		defer func() { _ = store.Close() }()

		ctx := context.Background()
		const (
			adminToken = "meteor-e2e-admin-secret-token-123456"
			rangeID    = "e2e-purple-range"
			taskID     = "task-t1071-001"
		)

		adminUser, err := BootstrapAdmin(ctx, store, "admin", adminToken)
		if err != nil {
			t.Fatalf("BootstrapAdmin: %v", err)
		}

		now := time.Now().UTC().Truncate(time.Second)
		startedAt := now.Add(-15 * time.Second)
		alertedAt := now.Add(-10 * time.Second)

		if err := store.SaveRange(ctx, ports.RangeState{
			RangeID: rangeID,
			Name:    "E2E Purple Range",
			Status:  "running",
			OwnerID: adminUser.ID,
			Topology: domain.Topology{
				APIVersion: "meteor.x-afe.org/v1alpha1",
				Kind:       "Topology",
				Metadata:   domain.Metadata{Name: rangeID, License: "MIT"},
				Networks: []domain.Network{
					{Name: "mgmt-net", CIDR: "10.250.0.0/24", Management: true, Egress: "deny"},
					{Name: "corp-vlan20", CIDR: "10.20.0.0/24", VLANID: 20, Egress: "deny"},
				},
				Nodes: []domain.Node{
					{
						ID:    "target-linux",
						Image: "ubuntu-24.04-base",
						VCPU:  2,
						RAMMB: 2048,
						Interfaces: []domain.NodeInterface{
							{Network: "mgmt-net", IP: "10.250.0.10"},
							{Network: "corp-vlan20", IP: "10.20.0.10"},
						},
						Roles: []string{"target", "meteor-bot"},
					},
					{
						ID:    "fake-inet",
						Image: "ubuntu-24.04-base",
						VCPU:  1,
						RAMMB: 1024,
						Interfaces: []domain.NodeInterface{
							{Network: "mgmt-net", IP: "10.250.0.2"},
							{Network: "corp-vlan20", IP: "10.20.0.2"},
						},
						Roles: []string{"fake-internet"},
					},
				},
				Telemetry: domain.TelemetrySpec{Provider: "elk", WebhookPort: 8443},
			},
			Handles: []domain.VMHandle{
				{ID: "vm-target-linux", Name: "meteor-e2e-target-linux", NodeID: "target-linux"},
				{ID: "vm-fake-inet", Name: "meteor-e2e-fake-inet", NodeID: "fake-inet"},
			},
		}); err != nil {
			t.Fatalf("SaveRange: %v", err)
		}

		if err := store.RecordMTTD(ctx, domain.MTTDRecord{
			RangeID:          rangeID,
			TaskID:           taskID,
			TargetHost:       "10.20.0.10",
			MitreTechniqueID: "T1071.001",
			CommandHash:      "abcdef0123456789",
			StartedAt:        startedAt,
			AlertedAt:        &alertedAt,
			SIEMProvider:     "elk",
		}); err != nil {
			t.Fatalf("RecordMTTD: %v", err)
		}

		if err := store.RecordExecutionLog(ctx, domain.ExecutionLog{
			RangeID:   rangeID,
			TaskID:    taskID,
			AgentID:   "target-linux",
			Stream:    "stdout",
			Chunk:     "beacon check-in completed",
			Timestamp: startedAt.Add(time.Second),
		}); err != nil {
			t.Fatalf("RecordExecutionLog: %v", err)
		}

		c2Stub := newStubC2(ports.AgentInfo{
			AgentID:   "target-linux",
			Hostname:  "target-linux",
			OS:        "linux",
			Arch:      "amd64",
			Connected: true,
		})

		srv, err := NewServer(store, Config{
			ListenAddr:   "127.0.0.1:0",
			AuthRequired: true,
			WebDir:       webDir,
		})
		if err != nil {
			t.Fatalf("NewServer: %v", err)
		}
		srv.AttachC2(rangeID, c2Stub)

		if err := srv.Start(ctx); err != nil {
			t.Fatalf("Server.Start: %v", err)
		}
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := srv.Shutdown(shutCtx); err != nil {
				t.Errorf("Server.Shutdown: %v", err)
			}
		}()

		baseURL := "http://" + srv.Addr()
		httpClient := &http.Client{Timeout: 5 * time.Second}
		defer httpClient.CloseIdleConnections()

		// 1. Verify SPA root, client-side deep route fallback, and API 404 isolation.
		resp, err := httpClient.Get(baseURL + "/")
		if err != nil {
			t.Fatalf("GET /: %v", err)
		}
		rootBody, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(string(rootBody)), "<html") {
			t.Fatalf("expected SPA index.html at /, got status=%d body=%q", resp.StatusCode, string(rootBody))
		}

		resp, err = httpClient.Get(baseURL + "/ranges/" + rangeID + "/topology")
		if err != nil {
			t.Fatalf("GET SPA deep route: %v", err)
		}
		deepBody, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(string(deepBody)), "<html") {
			t.Fatalf("expected SPA index.html fallback on deep route, got status=%d", resp.StatusCode)
		}

		if expectBundleAsset {
			assetsDir := filepath.Join(webDir, "assets")
			entries, readErr := os.ReadDir(assetsDir)
			if readErr != nil || len(entries) == 0 {
				t.Fatalf("expected built Vite assets in %q: err=%v count=%d", assetsDir, readErr, len(entries))
			}
			assetResp, assetErr := httpClient.Get(baseURL + "/assets/" + entries[0].Name())
			if assetErr != nil {
				t.Fatalf("GET built asset %q: %v", entries[0].Name(), assetErr)
			}
			assetBody, readAssetErr := io.ReadAll(assetResp.Body)
			_ = assetResp.Body.Close()
			if readAssetErr != nil || assetResp.StatusCode != http.StatusOK || len(assetBody) == 0 {
				t.Fatalf("expected non-empty 200 for built asset %q, got status=%d len=%d err=%v", entries[0].Name(), assetResp.StatusCode, len(assetBody), readAssetErr)
			}
		}

		resp, err = httpClient.Get(baseURL + "/api/v1/does-not-exist")
		if err != nil {
			t.Fatalf("GET unknown API route: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected JSON 404 for unknown API route, got %d", resp.StatusCode)
		}

		doJSON := func(method, path string, body any, token string) (int, map[string]any) {
			t.Helper()
			var rdr io.Reader
			if body != nil {
				raw, marshalErr := json.Marshal(body)
				if marshalErr != nil {
					t.Fatalf("marshal request body: %v", marshalErr)
				}
				rdr = bytes.NewReader(raw)
			}
			req, reqErr := http.NewRequestWithContext(ctx, method, baseURL+path, rdr)
			if reqErr != nil {
				t.Fatalf("NewRequest %s %s: %v", method, path, reqErr)
			}
			if body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			httpResp, doErr := httpClient.Do(req)
			if doErr != nil {
				t.Fatalf("%s %s failed: %v", method, path, doErr)
			}
			defer func() { _ = httpResp.Body.Close() }()
			var out map[string]any
			if decErr := json.NewDecoder(httpResp.Body).Decode(&out); decErr != nil {
				t.Fatalf("decode %s %s response: %v", method, path, decErr)
			}
			return httpResp.StatusCode, out
		}

		// 2. Verify unauthenticated /health and authenticated REST reads.
		status, health := doJSON(http.MethodGet, "/api/v1/health", nil, "")
		if status != http.StatusOK || health["status"] != "ok" || health["auth_required"] != true {
			t.Fatalf("unexpected /health response (%d): %+v", status, health)
		}

		status, me := doJSON(http.MethodGet, "/api/v1/auth/me", nil, adminToken)
		if status != http.StatusOK || me["role"] != string(domain.RoleAdmin) {
			t.Fatalf("unexpected /auth/me response (%d): %+v", status, me)
		}

		status, rangesPayload := doJSON(http.MethodGet, "/api/v1/ranges", nil, adminToken)
		if status != http.StatusOK {
			t.Fatalf("GET /ranges failed (%d): %+v", status, rangesPayload)
		}
		if rangesList, ok := rangesPayload["ranges"].([]any); !ok || len(rangesList) != 1 {
			t.Fatalf("expected 1 range in /ranges, got %+v", rangesPayload)
		}

		status, topoPayload := doJSON(http.MethodGet, "/api/v1/ranges/"+rangeID+"/topology", nil, adminToken)
		if status != http.StatusOK {
			t.Fatalf("GET /topology failed (%d): %+v", status, topoPayload)
		}
		if nodes, ok := topoPayload["nodes"].([]any); !ok || len(nodes) != 2 {
			t.Fatalf("expected 2 topology nodes, got %+v", topoPayload)
		}

		status, mttdPayload := doJSON(http.MethodGet, "/api/v1/ranges/"+rangeID+"/mttd", nil, adminToken)
		if status != http.StatusOK {
			t.Fatalf("GET /mttd failed (%d): %+v", status, mttdPayload)
		}
		if recs, ok := mttdPayload["records"].([]any); !ok || len(recs) != 1 {
			t.Fatalf("expected 1 mttd record, got %+v", mttdPayload)
		}

		// 3. Connect live RFC 6455 WebSocket to /ws/events.
		wsURL := "ws://" + srv.Addr() + "/ws/events?range_id=" + rangeID + "&token=" + adminToken
		wsCtx, wsCancel := context.WithTimeout(ctx, 5*time.Second)
		defer wsCancel()
		wsConn, _, err := websocket.Dial(wsCtx, wsURL, nil)
		if err != nil {
			t.Fatalf("websocket.Dial %s: %v", wsURL, err)
		}
		defer func() { _ = wsConn.Close(websocket.StatusNormalClosure, "done") }()

		readWSFrame := func(wantType EventType) EventFrame {
			t.Helper()
			readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			var frame EventFrame
			if err := wsjson.Read(readCtx, wsConn, &frame); err != nil {
				t.Fatalf("wsjson.Read waiting for %q: %v", wantType, err)
			}
			if frame.Type != wantType || frame.RangeID != rangeID {
				t.Fatalf("expected WS frame type=%q range=%q, got type=%q range=%q", wantType, rangeID, frame.Type, frame.RangeID)
			}
			return frame
		}

		// 4. POST /triage -> verify REST response + live WebSocket triage_updated frame.
		triageTS := alertedAt.Add(3 * time.Second).Format(time.RFC3339)
		status, triageResp := doJSON(http.MethodPost, "/api/v1/ranges/"+rangeID+"/triage", map[string]any{
			"task_id":    taskID,
			"analyst":    "soc-alice",
			"notes":      "confirmed beacon to fake-inet",
			"triaged_at": triageTS,
		}, adminToken)
		if status != http.StatusOK {
			t.Fatalf("POST /triage failed (%d): %+v", status, triageResp)
		}
		_ = readWSFrame(EventTriageUpdated)

		// 5. POST /contain -> verify REST response + live WebSocket containment_updated frame.
		containTS := alertedAt.Add(8 * time.Second).Format(time.RFC3339)
		status, containResp := doJSON(http.MethodPost, "/api/v1/ranges/"+rangeID+"/contain", map[string]any{
			"task_id":      taskID,
			"analyst":      "soc-bob",
			"action":       "isolate-host",
			"contained_at": containTS,
		}, adminToken)
		if status != http.StatusOK {
			t.Fatalf("POST /contain failed (%d): %+v", status, containResp)
		}
		_ = readWSFrame(EventContainmentUpdated)

		// 6. POST /c2/control -> verify C2 directive + live WebSocket range_updated frame.
		status, c2Resp := doJSON(http.MethodPost, "/api/v1/ranges/"+rangeID+"/c2/control", map[string]any{
			"agent_id": "target-linux",
			"action":   "pause",
			"task_id":  taskID,
		}, adminToken)
		if status != http.StatusOK || c2Resp["status"] != "dispatched" {
			t.Fatalf("POST /c2/control failed (%d): %+v", status, c2Resp)
		}
		_ = readWSFrame(EventRangeUpdated)

		c2Stub.mu.Lock()
		controlCount := len(c2Stub.controls)
		c2Stub.mu.Unlock()
		if controlCount != 1 {
			t.Fatalf("expected 1 C2 control directive delivered, got %d", controlCount)
		}
	}

	t.Run("temp_spa_e2e", func(t *testing.T) {
		spaDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(spaDir, "index.html"), []byte("<!doctype html><html><body><div id=\"root\">METEOR</div></body></html>"), 0o600); err != nil {
			t.Fatalf("write temp index.html: %v", err)
		}
		runCase(t, spaDir, false)
	})

	_, file, _, ok := runtime.Caller(0)
	if ok {
		distDir := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", "..", "web", "dist"))
		if info, err := os.Stat(filepath.Join(distDir, "index.html")); err == nil && !info.IsDir() {
			t.Run("built_web_dist_e2e", func(t *testing.T) {
				runCase(t, distDir, true)
			})
		}
	}
}
