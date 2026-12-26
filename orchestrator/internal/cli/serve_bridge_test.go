// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/api"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/c2"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/pki"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/telemetry"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
	"github.com/X-afe/meteor/orchestrator/pkg/c2v1"
)

func TestServeIPCBridgeDynamicAttachAlertsAndReconnect(t *testing.T) {
	homeDir, err := os.MkdirTemp("/tmp", "mb-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(homeDir) })

	runDir := filepath.Join(homeDir, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(run): %v", err)
	}
	// Plant a stale non-listening socket file; bridge manager must ignore it cleanly.
	staleSock := filepath.Join(runDir, "stale-range.sock")
	if err := os.WriteFile(staleSock, nil, 0o600); err != nil {
		t.Fatalf("write stale sock: %v", err)
	}

	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "live-range",
		Name:    "live-range",
		Status:  "running",
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	srv, err := api.NewServer(store, api.Config{
		ListenAddr:   "127.0.0.1:0",
		AuthRequired: false,
		C2Resolver: func(ctx context.Context, rangeID string) ports.AgentC2Port {
			sockPath := ipcSocketPath(homeDir, rangeID)
			if c2.ProbeIPC(ctx, sockPath) {
				return c2.NewIPCClient(sockPath)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	bridgeMgr := newIPCBridgeManager(homeDir, srv, 20*time.Millisecond, 50*time.Millisecond, nil)
	bridgeMgr.Start(ctx)
	defer bridgeMgr.Stop()

	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()
	wsConn, _, err := websocket.Dial(dialCtx, "ws://"+srv.Addr()+"/ws/events?range_id=live-range", nil)
	if err != nil {
		t.Fatalf("websocket.Dial: %v", err)
	}
	defer func() { _ = wsConn.CloseNow() }()

	deadline := time.Now().Add(2 * time.Second)
	for srv.Hub().SubscriberCount() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	// Start meteor load's C2 + IPC server dynamically AFTER serve and bridge manager are running.
	rangePKI, err := pki.NewRangePKI("live-range", time.Hour)
	if err != nil {
		t.Fatalf("NewRangePKI: %v", err)
	}
	srvCert, err := rangePKI.IssueServerCert("meteor-core", []string{"meteor-core", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueServerCert: %v", err)
	}
	nodeCert, err := rangePKI.IssueNodeCert("bot-live", []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueNodeCert: %v", err)
	}
	srvTLS, err := rangePKI.ServerTLSConfig(srvCert)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	cliTLS, err := rangePKI.ClientTLSConfig(nodeCert, "meteor-core")
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}

	c2Srv := c2.NewServer()
	c2Addr, err := c2Srv.Start("127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("c2Srv.Start: %v", err)
	}
	defer c2Srv.Stop()

	sockPath := ipcSocketPath(homeDir, "live-range")
	ipcSrv, err := c2.StartIPCServer(sockPath, c2Srv)
	if err != nil {
		t.Fatalf("StartIPCServer: %v", err)
	}

	// Wait briefly before attaching telemetry so the alert-stream retry path is exercised.
	time.Sleep(80 * time.Millisecond)
	wh := telemetry.NewWebhookListener()
	if err := wh.RegisterAdapter("wazuh", telemetry.WazuhNormalizer{}); err != nil {
		t.Fatalf("RegisterAdapter: %v", err)
	}
	whCtx, whCancel := context.WithCancel(ctx)
	defer whCancel()
	go func() {
		_ = wh.StartListener(whCtx, "127.0.0.1:0")
	}()
	whAddr, err := wh.Addr(dialCtx)
	if err != nil {
		t.Fatalf("wh.Addr: %v", err)
	}
	ipcSrv.AttachTelemetry(wh)

	// Wait for the retried alert bridge and C2 bridge to come online, then send a heartbeat and alert.
	time.Sleep(150 * time.Millisecond)

	grpcConn, err := grpc.NewClient(c2Addr, grpc.WithTransportCredentials(credentials.NewTLS(cliTLS)))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer func() { _ = grpcConn.Close() }()
	client := c2v1.NewAgentServiceClient(grpcConn)
	if resp, err := client.Register(dialCtx, &c2v1.RegisterRequest{AgentId: "bot-live", ProtoVersion: "v1"}); err != nil || !resp.GetAccepted() {
		t.Fatalf("Register: resp=%+v err=%v", resp, err)
	}
	stream, err := client.ControlStream(dialCtx)
	if err != nil {
		t.Fatalf("ControlStream: %v", err)
	}
	if err := stream.Send(&c2v1.AgentEvent{
		AgentId: "bot-live",
		Kind:    &c2v1.AgentEvent_Heartbeat{Heartbeat: &c2v1.Heartbeat{CpuPct: 12.5}},
	}); err != nil {
		t.Fatalf("stream.Send(heartbeat): %v", err)
	}

	postWazuhAlert := func(alertID string) {
		t.Helper()
		payload := []byte(`{"id":"` + alertID + `","timestamp":"2026-12-26T08:00:00Z","agent":{"name":"win01","ip":"10.250.0.10"},"rule":{"id":"92052","description":"test alert","mitre":{"id":["T1033"]}}}`)
		resp, err := http.Post("http://"+whAddr+"/api/v1/webhooks/wazuh", "application/json", bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("POST wazuh alert %s: %v", alertID, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("POST wazuh alert %s status=%d", alertID, resp.StatusCode)
		}
	}

	readUntil := func(match func(api.EventFrame) bool, desc string) {
		t.Helper()
		readDeadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(readDeadline) {
			readCtx, readCancel := context.WithTimeout(ctx, time.Until(readDeadline))
			var frame api.EventFrame
			err := wsjson.Read(readCtx, wsConn, &frame)
			readCancel()
			if err != nil {
				t.Fatalf("timed out waiting for %s: %v", desc, err)
			}
			if frame.RangeID != "live-range" {
				t.Fatalf("unexpected range_id %q while waiting for %s", frame.RangeID, desc)
			}
			if match(frame) {
				return
			}
		}
		t.Fatalf("timed out waiting for %s", desc)
	}

	readUntil(func(f api.EventFrame) bool {
		return f.Type == api.EventHeartbeat && f.Payload["agent_id"] == "bot-live"
	}, "live heartbeat frame")

	postWazuhAlert("alert-1")
	readUntil(func(f api.EventFrame) bool {
		return f.Type == api.EventAlert && f.Payload["alert_id"] == "alert-1"
	}, "first live alert frame")

	// Confirm GET /api/v1/ranges/live-range reports the connected agent via IPC.
	getResp, err := http.Get("http://" + srv.Addr() + "/api/v1/ranges/live-range")
	if err != nil {
		t.Fatalf("GET /api/v1/ranges/live-range: %v", err)
	}
	var detail struct {
		Agents []struct {
			AgentID   string `json:"agent_id"`
			Connected bool   `json:"connected"`
		} `json:"agents"`
	}
	decodeErr := json.NewDecoder(getResp.Body).Decode(&detail)
	_ = getResp.Body.Close()
	if decodeErr != nil || getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET range detail status=%d err=%v", getResp.StatusCode, decodeErr)
	}
	foundAgent := false
	for _, ag := range detail.Agents {
		if ag.AgentID == "bot-live" && ag.Connected {
			foundAgent = true
		}
	}
	if !foundAgent {
		t.Fatalf("expected bot-live connected in GET range detail, got %+v", detail.Agents)
	}

	// Close the IPC server and start a new one on the same socket to verify detach + re-attach.
	if err := ipcSrv.Close(); err != nil {
		t.Fatalf("ipcSrv.Close: %v", err)
	}
	readUntil(func(f api.EventFrame) bool {
		return f.Type == api.EventAgentDisconnected
	}, "disconnect frame after IPC close")

	ipcSrv2, err := c2.StartIPCServer(sockPath, c2Srv)
	if err != nil {
		t.Fatalf("StartIPCServer(2): %v", err)
	}
	defer func() { _ = ipcSrv2.Close() }()
	ipcSrv2.AttachTelemetry(wh)

	time.Sleep(150 * time.Millisecond)
	postWazuhAlert("alert-2")
	readUntil(func(f api.EventFrame) bool {
		return f.Type == api.EventAlert && f.Payload["alert_id"] == "alert-2"
	}, "second live alert frame after reconnect")
}
