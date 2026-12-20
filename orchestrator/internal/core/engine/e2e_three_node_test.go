// SPDX-License-Identifier: MPL-2.0

package engine_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/c2"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/pki"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/telemetry"
	"github.com/X-afe/meteor/orchestrator/internal/core/config"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/engine"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
	"github.com/X-afe/meteor/orchestrator/internal/tui"
)

func buildRustAgent(t *testing.T, repoRoot string) string {
	t.Helper()
	agentDir := filepath.Join(repoRoot, "agent")
	cmd := exec.Command("cargo", "build")
	cmd.Dir = agentDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cargo build meteor-bot: %v\n%s", err, string(out))
	}
	binName := "meteor-bot"
	if runtime.GOOS == "windows" {
		binName = "meteor-bot.exe"
	}
	return filepath.Join(agentDir, "target", "debug", binName)
}

func TestThreeNodeWazuhLabEndToEnd(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatalf("resolve caller path")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", ".."))

	topo, err := config.LoadTopology(filepath.Join(repoRoot, "templates", "three-node-wazuh-lab", "topology.yaml"))
	if err != nil {
		t.Fatalf("LoadTopology: %v", err)
	}
	sc, err := config.LoadScenario(filepath.Join(repoRoot, "templates", "basic-ad-discovery", "scenario.yaml"))
	if err != nil {
		t.Fatalf("LoadScenario: %v", err)
	}

	// On a Linux host test, target-win01 is not a booted Windows VM, so adapt target-win01
	// OS image and steps to bash while preserving attacker-bot as executor, target-win01 IP, and 4-key MTTD.
	for i := range topo.Nodes {
		if topo.Nodes[i].ID == "target-win01" {
			topo.Nodes[i].Image = "ubuntu-24.04-base"
			topo.Nodes[i].Roles = []string{"target", "sysmon", "wazuh-agent"}
		}
	}
	sc.Selectors["executor_node"] = domain.NodeSelector{Role: "meteor-bot", OS: "linux"}
	sc.Selectors["primary_target"] = domain.NodeSelector{Role: "target", OS: "linux"}
	for i := range sc.Steps {
		sc.Steps[i].DelaySec = 0
		sc.Steps[i].Executor = "bash"
		if sc.Steps[i].TechniqueID == "T1033" {
			sc.Steps[i].Command = "id"
		} else {
			sc.Steps[i].Command = "echo domain-users"
		}
	}

	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	rangeID := topo.Metadata.Name
	rs := ports.RangeState{
		RangeID:  rangeID,
		Name:     topo.Metadata.Name,
		Status:   "running",
		Topology: topo,
	}
	if err := store.SaveRange(ctx, rs); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	// 1. Ephemeral PKI + Go mTLS C2 Server + real Rust meteor-bot ("attacker-bot")
	rangePKI, err := pki.NewRangePKI(rangeID, time.Hour)
	if err != nil {
		t.Fatalf("NewRangePKI: %v", err)
	}
	srvCert, err := rangePKI.IssueServerCert("meteor-core", []string{"meteor-core", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueServerCert: %v", err)
	}
	nodeCert, err := rangePKI.IssueNodeCert("attacker-bot", []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueNodeCert: %v", err)
	}
	srvTLS, err := rangePKI.ServerTLSConfig(srvCert)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}

	certDir := t.TempDir()
	caPath := filepath.Join(certDir, "ca.crt")
	certPath := filepath.Join(certDir, "node.crt")
	keyPath := filepath.Join(certDir, "node.key")
	_ = os.WriteFile(caPath, nodeCert.CAPEM, 0o644)
	_ = os.WriteFile(certPath, nodeCert.CertPEM, 0o644)
	_ = os.WriteFile(keyPath, nodeCert.KeyPEM, 0o600)

	c2Srv := c2.NewServer()
	c2Addr, err := c2Srv.Start("127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("c2Srv.Start: %v", err)
	}
	defer c2Srv.Stop()

	botBin := buildRustAgent(t, repoRoot)
	botCmd := exec.CommandContext(
		ctx,
		botBin,
		"--endpoint", "https://"+c2Addr,
		"--server-name", "meteor-core",
		"--ca-cert", caPath,
		"--client-cert", certPath,
		"--client-key", keyPath,
		"--agent-id", "attacker-bot",
		"--heartbeat-sec", "1",
	)
	if err := botCmd.Start(); err != nil {
		t.Fatalf("start meteor-bot: %v", err)
	}
	defer func() {
		_ = botCmd.Process.Kill()
		_ = botCmd.Wait()
	}()

	// 2. Start Wazuh Webhook Listener + Multi-Key MTTD Correlator
	listener := telemetry.NewWebhookListener()
	if err := listener.RegisterAdapter("wazuh", telemetry.WazuhNormalizer{}); err != nil {
		t.Fatalf("RegisterAdapter: %v", err)
	}
	go func() {
		_ = listener.StartListener(ctx, "127.0.0.1:0")
	}()
	webhookAddr, err := listener.Addr(ctx)
	if err != nil {
		t.Fatalf("listener.Addr: %v", err)
	}

	correlator := engine.NewMTTDCorrelator(store, topo, sc.Expectations)
	matchedCh := make(chan domain.MTTDRecord, 8)
	corrErrCh := make(chan error, 1)
	go func() {
		corrErrCh <- correlator.Run(ctx, rangeID, listener.Alerts(), func(rec domain.MTTDRecord) {
			matchedCh <- rec
		})
	}()

	// 3. Execute Scenario via AttackEngine -> meteor-bot over mTLS
	atk := engine.NewAttackEngine(c2Srv, store)
	outcomes, err := atk.RunScenario(ctx, rangeID, topo, sc)
	if err != nil {
		t.Fatalf("RunScenario: %v", err)
	}
	if len(outcomes) != 2 {
		t.Fatalf("expected 2 step outcomes, got %d", len(outcomes))
	}

	// Negative TLS 1.2 check: Go C2 server must reject TLS 1.2-only clients.
	cliCert, err := rangePKI.IssueNodeCert("tls12-probe", []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueNodeCert(tls12-probe): %v", err)
	}
	pair, err := tls.X509KeyPair(cliCert.CertPEM, cliCert.KeyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	tls12Cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS12,
		Certificates:       []tls.Certificate{pair},
		InsecureSkipVerify: true, //nolint:gosec
	}
	if conn, dialErr := tls.Dial("tcp", c2Addr, tls12Cfg); dialErr == nil {
		_ = conn.Close()
		t.Fatalf("expected TLS 1.2 client handshake to fail against TLS 1.3-only C2 server")
	}

	// 4. Post simulated Wazuh Sysmon alerts for both steps to canonical /api/v1/webhooks/wazuh
	for i, step := range sc.Steps {
		ts := time.Now().UTC().Format(time.RFC3339Nano)
		payload := fmt.Sprintf(`{
			"id": "wazuh-%d",
			"timestamp": %q,
			"agent": {"id": "001", "name": "target-win01", "ip": "10.250.0.10"},
			"rule": {"id": "9205%d", "description": "Sysmon process create", "mitre": {"id": [%q]}},
			"data": {"win": {"eventdata": {"commandLine": %q}}}
		}`, i+1, ts, i+1, step.TechniqueID, step.Command)

		resp, err := http.Post("http://"+webhookAddr+"/api/v1/webhooks/wazuh", "application/json", bytes.NewBufferString(payload))
		if err != nil {
			t.Fatalf("POST /api/v1/webhooks/wazuh: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("expected 202 from webhook listener, got %d", resp.StatusCode)
		}
	}

	for i := 0; i < 2; i++ {
		select {
		case <-matchedCh:
		case err := <-corrErrCh:
			t.Fatalf("correlator exited early: %v", err)
		case <-time.After(5 * time.Second):
			postRecords, _ := store.ListMTTD(ctx, rangeID)
			t.Fatalf("timed out waiting for correlated MTTD match %d (records=%+v)", i+1, postRecords)
		}
	}

	records, err := store.ListMTTD(ctx, rangeID)
	if err != nil {
		t.Fatalf("ListMTTD: %v", err)
	}
	scorecard := engine.ComputeScorecard(records)
	if scorecard.TotalSteps != 2 || scorecard.DetectedSteps != 2 || scorecard.DetectionRatePct != 100.0 {
		t.Fatalf("expected 100%% (2/2) multi-key MTTD detection, got %+v", scorecard)
	}

	// 5. Render Bubble Tea v2 Command Center TUI with correlated state
	model := tui.NewModel(rs, c2Srv, records)
	view := model.View()
	for _, needle := range []string{"three-node-wazuh-lab", "Detection: 100% (2/2)", "T1033", "T1087.002", "target-win01"} {
		if !strings.Contains(view.Content, needle) {
			t.Fatalf("expected %q in TUI view:\n%s", needle, view.Content)
		}
	}
}
