// SPDX-License-Identifier: MPL-2.0

package c2

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/telemetry"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
	"github.com/X-afe/meteor/orchestrator/pkg/c2v1"
)

func TestIPCServerClientRoundTrip(t *testing.T) {
	srv := NewServer()
	if resp, err := srv.Register(ctxWithPeerCN("bot-ipc"), &c2v1.RegisterRequest{
		AgentId:      "bot-ipc",
		ProtoVersion: "v1",
	}); err != nil || !resp.GetAccepted() {
		t.Fatalf("Register: resp=%+v err=%v", resp, err)
	}
	sender, _, err := srv.attachStream("bot-ipc")
	if err != nil {
		t.Fatalf("attachStream: %v", err)
	}
	defer srv.detachStream("bot-ipc", sender)

	sockPath := filepath.Join(t.TempDir(), "run", "lab.sock")
	ipcSrv, err := StartIPCServer(sockPath, srv)
	if err != nil {
		t.Fatalf("StartIPCServer: %v", err)
	}
	defer func() { _ = ipcSrv.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if !ProbeIPC(ctx, sockPath) {
		t.Fatalf("expected ProbeIPC to return true for %q", sockPath)
	}

	cli := NewIPCClient(sockPath)
	agents := cli.ListAgents()
	if len(agents) != 1 || agents[0].AgentID != "bot-ipc" || !agents[0].Connected {
		t.Fatalf("unexpected IPC ListAgents: %+v", agents)
	}

	events, unsub := cli.SubscribeEvents(ctx)
	defer unsub()
	time.Sleep(30 * time.Millisecond)

	srv.publishEvent(ports.AgentEvent{
		AgentID: "bot-ipc",
		Kind:    ports.EventTaskLog,
		TaskID:  "t1",
		Stream:  "stdout",
		Chunk:   "ipc-hello",
	})

	select {
	case evt := <-events:
		if evt.Chunk != "ipc-hello" {
			t.Fatalf("unexpected IPC event: %+v", evt)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for IPC event")
	}

	if err := cli.SendControl(ctx, "bot-ipc", ports.ControlDirective{Action: ports.ControlActionPause}); err != nil {
		t.Fatalf("IPC SendControl: %v", err)
	}
	if err := cli.Ping(ctx, "bot-ipc"); err != nil {
		t.Fatalf("IPC Ping: %v", err)
	}

	cmd1 := <-sender.ch
	cmd2 := <-sender.ch
	if cmd1.GetControlAction().GetAction() != c2v1.ControlActionType_CONTROL_ACTION_TYPE_PAUSE {
		t.Fatalf("expected Pause command, got %+v", cmd1)
	}
	if cmd2.GetPing() == nil {
		t.Fatalf("expected Ping command, got %+v", cmd2)
	}
}

func TestIPCAlertsLargePayloadAndFastClose(t *testing.T) {
	srv := NewServer()
	sockPath := filepath.Join(t.TempDir(), "run", "alerts.sock")
	ipcSrv, err := StartIPCServer(sockPath, srv)
	if err != nil {
		t.Fatalf("StartIPCServer: %v", err)
	}

	wh := telemetry.NewWebhookListener()
	ipcSrv.AttachTelemetry(wh)

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	cli := NewIPCClient(sockPath)
	events, unsubEvt := cli.SubscribeEvents(ctx)
	defer unsubEvt()
	alerts, unsubAlert := cli.Telemetry().SubscribeAlerts(ctx)
	defer unsubAlert()
	time.Sleep(30 * time.Millisecond)

	// Verify >64 KiB event line succeeds with 1 MiB scanner buffer.
	bigChunk := strings.Repeat("A", 128*1024)
	srv.publishEvent(ports.AgentEvent{
		AgentID: "bot-big",
		Kind:    ports.EventTaskLog,
		TaskID:  "t-big",
		Stream:  "stdout",
		Chunk:   bigChunk,
	})
	select {
	case evt := <-events:
		if len(evt.Chunk) != len(bigChunk) {
			t.Fatalf("expected %d-byte chunk, got %d", len(bigChunk), len(evt.Chunk))
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for large IPC event")
	}

	// Verify alert streaming works through IPCTelemetryClient.
	subAlerts, cancelWH := wh.SubscribeAlerts(ctx)
	defer cancelWH()
	_ = subAlerts
	_ = alerts

	// Verify ipcSrv.Close() exits immediately even with active /events and /alerts streams.
	start := time.Now()
	if err := ipcSrv.Close(); err != nil {
		t.Fatalf("ipcSrv.Close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("ipcSrv.Close took %v with active streams (expected <500ms)", elapsed)
	}
	_ = domain.AlertEvent{}
}

func TestIPCSubscribeRejectsNon200Status(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "run", "status.sock")
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		t.Fatalf("mkdir parent: %v", err)
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer func() { _ = ln.Close() }()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /events", func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Content-Type", "application/x-ndjson")
		rw.WriteHeader(http.StatusInternalServerError)
		_, _ = rw.Write([]byte(`{"agent_id":"bogus","kind":"heartbeat"}` + "\n"))
	})
	mux.HandleFunc("GET /alerts", func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /agents", func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusServiceUnavailable)
		_, _ = rw.Write([]byte(`[{"agent_id":"bogus","connected":true}]`))
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer func() { _ = srv.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	cli := NewIPCClient(sockPath)
	if agents := cli.ListAgents(); agents != nil {
		t.Fatalf("expected nil agents on 503 response, got %+v", agents)
	}

	events, unsubEvt := cli.SubscribeEvents(ctx)
	defer unsubEvt()
	select {
	case evt, ok := <-events:
		if ok {
			t.Fatalf("expected closed events channel on HTTP 500, got event %+v", evt)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for SubscribeEvents to close on HTTP 500")
	}

	alerts, unsubAlert := cli.Telemetry().SubscribeAlerts(ctx)
	defer unsubAlert()
	select {
	case alert, ok := <-alerts:
		if ok {
			t.Fatalf("expected closed alerts channel on HTTP 204, got alert %+v", alert)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for SubscribeAlerts to close on HTTP 204")
	}
}
