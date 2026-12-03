// SPDX-License-Identifier: MPL-2.0

package c2

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/pki"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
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
}
