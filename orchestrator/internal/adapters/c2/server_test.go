// SPDX-License-Identifier: MPL-2.0

package c2

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/pki"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
	"github.com/X-afe/meteor/orchestrator/pkg/c2v1"
)

func buildMeteorBotForTest(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatalf("resolve caller path")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", ".."))
	agentDir := filepath.Join(repoRoot, "agent")

	cmd := exec.Command("cargo", "build")
	cmd.Dir = agentDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cargo build meteor-bot failed: %v\n%s", err, string(out))
	}

	binName := "meteor-bot"
	if runtime.GOOS == "windows" {
		binName = "meteor-bot.exe"
	}
	binPath := filepath.Join(agentDir, "target", "debug", binName)
	if _, err := os.Stat(binPath); err != nil {
		t.Fatalf("expected meteor-bot binary at %q: %v", binPath, err)
	}
	return binPath
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(s)))
	return hex.EncodeToString(sum[:])
}

func TestGoRustMTLSControlStreamE2E(t *testing.T) {
	botBin := buildMeteorBotForTest(t)

	rangePKI, err := pki.NewRangePKI("e2e-range", time.Hour)
	if err != nil {
		t.Fatalf("NewRangePKI: %v", err)
	}
	serverCert, err := rangePKI.IssueServerCert("meteor-core", []string{"meteor-core", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueServerCert: %v", err)
	}
	nodeCert, err := rangePKI.IssueNodeCert("attacker-bot", []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueNodeCert: %v", err)
	}
	serverTLS, err := rangePKI.ServerTLSConfig(serverCert)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}

	certDir := t.TempDir()
	caPath := filepath.Join(certDir, "ca.crt")
	certPath := filepath.Join(certDir, "node.crt")
	keyPath := filepath.Join(certDir, "node.key")
	if err := os.WriteFile(caPath, nodeCert.CAPEM, 0o644); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}
	if err := os.WriteFile(certPath, nodeCert.CertPEM, 0o644); err != nil {
		t.Fatalf("write node.crt: %v", err)
	}
	if err := os.WriteFile(keyPath, nodeCert.KeyPEM, 0o600); err != nil {
		t.Fatalf("write node.key: %v", err)
	}

	srv := NewServer()
	listenAddr, err := srv.Start("127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatalf("c2 Server.Start: %v", err)
	}
	defer srv.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	botCmd := exec.CommandContext(
		ctx,
		botBin,
		"--endpoint", "https://"+listenAddr,
		"--server-name", "meteor-core",
		"--ca-cert", caPath,
		"--client-cert", certPath,
		"--client-key", keyPath,
		"--agent-id", "attacker-bot",
		"--heartbeat-sec", "1",
		"--max-workers", "2",
	)
	var botOutput strings.Builder
	botCmd.Stdout = &botOutput
	botCmd.Stderr = &botOutput
	if err := botCmd.Start(); err != nil {
		t.Fatalf("start meteor-bot: %v", err)
	}
	defer func() {
		_ = botCmd.Process.Kill()
		_ = botCmd.Wait()
	}()

	agentInfo, err := srv.WaitForAgent(ctx, "attacker-bot")
	if err != nil {
		t.Fatalf("WaitForAgent: %v (bot output: %s)", err, botOutput.String())
	}
	if !agentInfo.Connected || agentInfo.AgentID != "attacker-bot" {
		t.Fatalf("unexpected agent info: %+v", agentInfo)
	}

	events, unsub := srv.SubscribeEvents(ctx)
	defer unsub()

	// 1. Dispatch a raw Bash task and an ART YAML task.
	rawCmd := "echo meteor-e2e-ok"
	if err := srv.DispatchTask(ctx, "attacker-bot", ports.TaskDispatch{
		TaskID:           "task-bash",
		MitreTechniqueID: "T1033",
		TargetHost:       "10.10.20.11",
		Executor:         "bash",
		Payload:          rawCmd,
		TimeoutSec:       5,
		Priority:         5,
	}); err != nil {
		t.Fatalf("DispatchTask(task-bash): %v", err)
	}

	artPayload := `
attack_technique: T1087.001
display_name: Local Account Discovery
atomic_tests:
  - name: ART E2E Echo
    supported_platforms:
      - linux
    input_arguments:
      marker:
        default: art-yaml-ok
    executor:
      name: bash
      command: "echo #{marker}"
`
	if err := srv.DispatchTask(ctx, "attacker-bot", ports.TaskDispatch{
		TaskID:           "task-art",
		MitreTechniqueID: "T1087.001",
		TargetHost:       "10.10.20.11",
		Executor:         "unspecified",
		Payload:          artPayload,
		TimeoutSec:       5,
		Priority:         1,
	}); err != nil {
		t.Fatalf("DispatchTask(task-art): %v", err)
	}

	// 2. Dispatch a long sleep task, then abort it via ControlAction.
	if err := srv.DispatchTask(ctx, "attacker-bot", ports.TaskDispatch{
		TaskID:           "task-abort",
		MitreTechniqueID: "T1499",
		TargetHost:       "10.10.20.11",
		Executor:         "bash",
		Payload:          "sleep 15",
		TimeoutSec:       20,
		Priority:         1,
	}); err != nil {
		t.Fatalf("DispatchTask(task-abort): %v", err)
	}

	startedHashes := make(map[string]string)
	logs := make(map[string][]string)
	completed := make(map[string]ports.AgentEvent)
	abortSent := false

	for len(completed) < 3 {
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for E2E events (completed=%v, bot=%s)", completed, botOutput.String())
		case evt := <-events:
			switch evt.Kind {
			case ports.EventTaskStarted:
				startedHashes[evt.TaskID] = evt.ProcessCmdHash
				if evt.TaskID == "task-abort" && !abortSent {
					abortSent = true
					if err := srv.SendControl(ctx, "attacker-bot", ports.ControlDirective{
						Action: ports.ControlActionAbort,
						TaskID: "task-abort",
					}); err != nil {
						t.Fatalf("SendControl(abort): %v", err)
					}
				}
			case ports.EventTaskLog:
				logs[evt.TaskID] = append(logs[evt.TaskID], evt.Chunk)
			case ports.EventTaskCompleted:
				completed[evt.TaskID] = evt
			}
		}
	}

	if got, want := startedHashes["task-bash"], sha256Hex(rawCmd); got != want {
		t.Fatalf("task-bash ProcessCmdHash = %q, want %q", got, want)
	}
	if got, want := startedHashes["task-art"], sha256Hex("echo art-yaml-ok"); got != want {
		t.Fatalf("task-art ProcessCmdHash = %q, want %q", got, want)
	}
	if completed["task-bash"].ExitCode != 0 || completed["task-art"].ExitCode != 0 {
		t.Fatalf("expected 0 exit codes for bash & art tasks, got bash=%+v art=%+v", completed["task-bash"], completed["task-art"])
	}
	if completed["task-abort"].ExitCode == 0 || !strings.Contains(completed["task-abort"].ErrorMessage, "aborted") {
		t.Fatalf("expected task-abort to be aborted, got %+v", completed["task-abort"])
	}
	if !strings.Contains(strings.Join(logs["task-bash"], "\n"), "meteor-e2e-ok") {
		t.Fatalf("missing expected stdout log for task-bash: %v", logs["task-bash"])
	}
	if !strings.Contains(strings.Join(logs["task-art"], "\n"), "art-yaml-ok") {
		t.Fatalf("missing expected stdout log for task-art: %v", logs["task-art"])
	}

	if err := srv.Ping(ctx, "attacker-bot"); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}
}

func ctxWithPeerCN(cn string) context.Context {
	cert := &x509.Certificate{
		Subject: pkix.Name{CommonName: cn},
	}
	return peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{
			State: tls.ConnectionState{
				VerifiedChains: [][]*x509.Certificate{{cert}},
			},
		},
	})
}

func TestC2ServerSecurityHandshakeAndConcurrency(t *testing.T) {
	srv := NewServer()

	// Reject TLS < 1.3 and non-mTLS configs.
	if _, err := srv.Start("127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert}); err == nil {
		t.Fatalf("expected TLS 1.2 Server.Start to fail")
	}
	if _, err := srv.Start("127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.NoClientCert}); err == nil {
		t.Fatalf("expected non-mTLS Server.Start to fail")
	}

	// Enforce ProtoVersion in Register (Risk T05).
	badResp, err := srv.Register(ctxWithPeerCN("bot-bad"), &c2v1.RegisterRequest{
		AgentId:      "bot-bad",
		ProtoVersion: "v99",
	})
	if err != nil {
		t.Fatalf("Register returned rpc error: %v", err)
	}
	if badResp.GetAccepted() {
		t.Fatalf("expected unsupported proto_version to be rejected")
	}

	// Verify WaitForAgent cleans up waiter entry on context cancellation.
	waitCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := srv.WaitForAgent(waitCtx, "ghost-agent"); err == nil {
		t.Fatalf("expected WaitForAgent timeout error")
	}
	srv.mu.RLock()
	remainingWaiters := len(srv.waiters["ghost-agent"])
	srv.mu.RUnlock()
	if remainingWaiters != 0 {
		t.Fatalf("expected 0 remaining waiters after cancel, got %d", remainingWaiters)
	}

	// Verify ControlStream rejects unregistered agents (NEW-P1-02).
	if _, _, err := srv.attachStream("unregistered-bot"); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("expected FailedPrecondition for unregistered ControlStream, got %v", err)
	}

	// Verify concurrent send + detachStream does not panic.
	if resp, regErr := srv.Register(ctxWithPeerCN("race-bot"), &c2v1.RegisterRequest{
		AgentId:      "race-bot",
		ProtoVersion: "v1",
	}); regErr != nil || !resp.GetAccepted() {
		t.Fatalf("Register(race-bot): resp=%+v err=%v", resp, regErr)
	}
	sender, _, err := srv.attachStream("race-bot")
	if err != nil {
		t.Fatalf("attachStream(race-bot): %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_ = srv.Ping(context.Background(), "race-bot")
		}
	}()
	go func() {
		defer wg.Done()
		time.Sleep(time.Millisecond)
		srv.detachStream("race-bot", sender)
	}()
	wg.Wait()
}

func TestServerStopAndControlStreamHandshakeE2E(t *testing.T) {
	rangePKI, err := pki.NewRangePKI("stop-range", time.Hour)
	if err != nil {
		t.Fatalf("NewRangePKI: %v", err)
	}
	srvCert, err := rangePKI.IssueServerCert("meteor-core", []string{"meteor-core", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueServerCert: %v", err)
	}
	nodeCert, err := rangePKI.IssueNodeCert("bot-stop", []net.IP{net.ParseIP("127.0.0.1")})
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

	srv := NewServer()
	addr, err := srv.Start("127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cliTLS)))
	if err != nil {
		srv.Stop()
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer func() { _ = conn.Close() }()

	client := c2v1.NewAgentServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Unregistered ControlStream (with matching peer cert) must fail with FailedPrecondition.
	unregStream, err := client.ControlStream(ctx)
	if err != nil {
		srv.Stop()
		t.Fatalf("open unregistered stream: %v", err)
	}
	_ = unregStream.Send(&c2v1.AgentEvent{AgentId: "bot-stop"})
	if _, recvErr := unregStream.Recv(); status.Code(recvErr) != codes.FailedPrecondition {
		srv.Stop()
		t.Fatalf("expected FailedPrecondition for unregistered stream, got %v", recvErr)
	}

	// Register then open active ControlStream, then call srv.Stop() while stream is open.
	regResp, err := client.Register(ctx, &c2v1.RegisterRequest{AgentId: "bot-stop", ProtoVersion: "v1"})
	if err != nil || !regResp.GetAccepted() {
		srv.Stop()
		t.Fatalf("Register failed: resp=%+v err=%v", regResp, err)
	}
	stream, err := client.ControlStream(ctx)
	if err != nil {
		srv.Stop()
		t.Fatalf("ControlStream: %v", err)
	}
	if err := stream.Send(&c2v1.AgentEvent{
		AgentId: "bot-stop",
		Kind:    &c2v1.AgentEvent_Heartbeat{Heartbeat: &c2v1.Heartbeat{}},
	}); err != nil {
		srv.Stop()
		t.Fatalf("Send heartbeat: %v", err)
	}
	if _, err := srv.WaitForAgent(ctx, "bot-stop"); err != nil {
		srv.Stop()
		t.Fatalf("WaitForAgent: %v", err)
	}

	stopped := make(chan struct{})
	go func() {
		srv.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatalf("srv.Stop() hung on open ControlStream")
	}
}

func TestC2RejectsMismatchedPeerCertificateIdentity(t *testing.T) {
	rangePKI, err := pki.NewRangePKI("authz-range", time.Hour)
	if err != nil {
		t.Fatalf("NewRangePKI: %v", err)
	}
	srvCert, err := rangePKI.IssueServerCert("meteor-core", []string{"meteor-core", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueServerCert: %v", err)
	}
	nodeACert, err := rangePKI.IssueNodeCert("node-a", []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueNodeCert(node-a): %v", err)
	}
	nodeBCert, err := rangePKI.IssueNodeCert("node-b", []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueNodeCert(node-b): %v", err)
	}
	srvTLS, err := rangePKI.ServerTLSConfig(srvCert)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	cliATLS, err := rangePKI.ClientTLSConfig(nodeACert, "meteor-core")
	if err != nil {
		t.Fatalf("ClientTLSConfig(node-a): %v", err)
	}
	cliBTLS, err := rangePKI.ClientTLSConfig(nodeBCert, "meteor-core")
	if err != nil {
		t.Fatalf("ClientTLSConfig(node-b): %v", err)
	}

	srv := NewServer()
	addr, err := srv.Start("127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Legitimate node-b registers first.
	connB, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cliBTLS)))
	if err != nil {
		t.Fatalf("grpc.NewClient(node-b): %v", err)
	}
	defer func() { _ = connB.Close() }()
	clientB := c2v1.NewAgentServiceClient(connB)
	if resp, err := clientB.Register(ctx, &c2v1.RegisterRequest{AgentId: "node-b", ProtoVersion: "v1"}); err != nil || !resp.GetAccepted() {
		t.Fatalf("legitimate node-b Register failed: resp=%+v err=%v", resp, err)
	}

	// Compromised node-a attempts to impersonate node-b in Register and ControlStream.
	connA, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cliATLS)))
	if err != nil {
		t.Fatalf("grpc.NewClient(node-a): %v", err)
	}
	defer func() { _ = connA.Close() }()
	clientA := c2v1.NewAgentServiceClient(connA)

	if _, err := clientA.Register(ctx, &c2v1.RegisterRequest{AgentId: "node-b", ProtoVersion: "v1"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for spoofed Register, got %v", err)
	}

	spoofStream, err := clientA.ControlStream(ctx)
	if err != nil {
		t.Fatalf("open spoofStream: %v", err)
	}
	_ = spoofStream.Send(&c2v1.AgentEvent{AgentId: "node-b", Kind: &c2v1.AgentEvent_Heartbeat{Heartbeat: &c2v1.Heartbeat{}}})
	if _, err := spoofStream.Recv(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for spoofed ControlStream, got %v", err)
	}

	// Also reject mid-stream agent_id spoofing after authentic handshake.
	if resp, err := clientA.Register(ctx, &c2v1.RegisterRequest{AgentId: "node-a", ProtoVersion: "v1"}); err != nil || !resp.GetAccepted() {
		t.Fatalf("node-a Register failed: resp=%+v err=%v", resp, err)
	}
	streamA, err := clientA.ControlStream(ctx)
	if err != nil {
		t.Fatalf("open streamA: %v", err)
	}
	if err := streamA.Send(&c2v1.AgentEvent{AgentId: "node-a", Kind: &c2v1.AgentEvent_Heartbeat{Heartbeat: &c2v1.Heartbeat{}}}); err != nil {
		t.Fatalf("send initial node-a heartbeat: %v", err)
	}
	if err := streamA.Send(&c2v1.AgentEvent{AgentId: "node-b", Kind: &c2v1.AgentEvent_Heartbeat{Heartbeat: &c2v1.Heartbeat{}}}); err != nil {
		t.Fatalf("send spoofed mid-stream event: %v", err)
	}
	if _, err := streamA.Recv(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for mid-stream agent_id spoofing, got %v", err)
	}
}

func TestC2PopulatesEmptySubsequentAgentIDFromAuthenticatedStream(t *testing.T) {
	rangePKI, err := pki.NewRangePKI("empty-id-range", time.Hour)
	if err != nil {
		t.Fatalf("NewRangePKI: %v", err)
	}
	srvCert, err := rangePKI.IssueServerCert("meteor-core", []string{"meteor-core", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueServerCert: %v", err)
	}
	nodeCert, err := rangePKI.IssueNodeCert("node-a", []net.IP{net.ParseIP("127.0.0.1")})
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

	srv := NewServer()
	addr, err := srv.Start("127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	events, unsub := srv.SubscribeEvents(ctx)
	defer unsub()

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(cliTLS)))
	if err != nil {
		t.Fatalf("grpc.NewClient: %v", err)
	}
	defer func() { _ = conn.Close() }()
	client := c2v1.NewAgentServiceClient(conn)

	if resp, err := client.Register(ctx, &c2v1.RegisterRequest{AgentId: "node-a", ProtoVersion: "v1"}); err != nil || !resp.GetAccepted() {
		t.Fatalf("Register failed: resp=%+v err=%v", resp, err)
	}
	stream, err := client.ControlStream(ctx)
	if err != nil {
		t.Fatalf("ControlStream: %v", err)
	}
	if err := stream.Send(&c2v1.AgentEvent{
		AgentId: "node-a",
		Kind:    &c2v1.AgentEvent_Heartbeat{Heartbeat: &c2v1.Heartbeat{CpuPct: 1.0}},
	}); err != nil {
		t.Fatalf("send first heartbeat: %v", err)
	}
	if err := stream.Send(&c2v1.AgentEvent{
		AgentId: "",
		Kind:    &c2v1.AgentEvent_Heartbeat{Heartbeat: &c2v1.Heartbeat{CpuPct: 2.5}},
	}); err != nil {
		t.Fatalf("send subsequent empty-id heartbeat: %v", err)
	}

	seen := 0
	for seen < 2 {
		select {
		case evt := <-events:
			if evt.AgentID != "node-a" {
				t.Fatalf("expected canonical AgentID \"node-a\", got %q (%+v)", evt.AgentID, evt)
			}
			seen++
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for heartbeat events (seen=%d)", seen)
		}
	}

	// Mismatched non-empty AgentId must still be rejected.
	if err := stream.Send(&c2v1.AgentEvent{
		AgentId: "node-b",
		Kind:    &c2v1.AgentEvent_Heartbeat{Heartbeat: &c2v1.Heartbeat{}},
	}); err != nil {
		t.Fatalf("send mismatched heartbeat: %v", err)
	}
	if _, err := stream.Recv(); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("expected PermissionDenied for mismatched AgentId, got %v", err)
	}
}

func TestC2EmitsTaskQueuedAndAgentDisconnectedEvents(t *testing.T) {
	srv := NewServer()
	if resp, err := srv.Register(ctxWithPeerCN("bot-events"), &c2v1.RegisterRequest{
		AgentId:      "bot-events",
		ProtoVersion: "v1",
	}); err != nil || !resp.GetAccepted() {
		t.Fatalf("Register: resp=%+v err=%v", resp, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	events, unsub := srv.SubscribeEvents(ctx)
	defer unsub()

	sender, _, err := srv.attachStream("bot-events")
	if err != nil {
		t.Fatalf("attachStream: %v", err)
	}

	if err := srv.DispatchTask(ctx, "bot-events", ports.TaskDispatch{
		TaskID:           "queued-task-1",
		MitreTechniqueID: "T1033",
		TargetHost:       "10.250.0.10",
		Executor:         "bash",
		Payload:          "id",
	}); err != nil {
		t.Fatalf("DispatchTask: %v", err)
	}

	select {
	case evt := <-events:
		if evt.Kind != EventTaskQueued || evt.TaskID != "queued-task-1" || evt.AgentID != "bot-events" {
			t.Fatalf("expected EventTaskQueued for queued-task-1, got %+v", evt)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for EventTaskQueued")
	}

	srv.detachStream("bot-events", sender)

	select {
	case evt := <-events:
		if evt.Kind != EventAgentDisconnected || evt.AgentID != "bot-events" {
			t.Fatalf("expected EventAgentDisconnected for bot-events, got %+v", evt)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for EventAgentDisconnected")
	}
}
