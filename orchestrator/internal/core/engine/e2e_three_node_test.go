// SPDX-License-Identifier: MPL-2.0

package engine_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/c2"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/pki"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/staging"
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

	// 1. Validate the canonical 3-node topology unmodified (do not mutate target-win01 into Linux).
	topo, err := config.LoadTopology(filepath.Join(repoRoot, "templates", "three-node-wazuh-lab", "topology.yaml"))
	if err != nil {
		t.Fatalf("LoadTopology: %v", err)
	}
	if len(topo.Nodes) != 3 {
		t.Fatalf("expected 3 nodes in three-node-wazuh-lab, got %d", len(topo.Nodes))
	}
	if _, err := config.LoadScenario(filepath.Join(repoRoot, "templates", "basic-ad-discovery", "scenario.yaml")); err != nil {
		t.Fatalf("LoadScenario(basic-ad-discovery): %v", err)
	}
	labScenarioPath := filepath.Join(repoRoot, "templates", "three-node-wazuh-lab", "scenario.yaml")
	labScenario, err := config.LoadScenario(labScenarioPath)
	if err != nil {
		t.Fatalf("LoadScenario(three-node-wazuh-lab): %v", err)
	}
	var labLinuxStep domain.ScenarioStep
	foundLabLinuxStep := false
	for _, st := range labScenario.Steps {
		if st.ID == "linux-system-info-discovery" {
			labLinuxStep = st
			foundLabLinuxStep = true
			break
		}
	}
	if !foundLabLinuxStep {
		t.Fatalf("expected step %q in %s", "linux-system-info-discovery", labScenarioPath)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	// 2. Build Rust meteor-bot and verify Ephemeral HTTP Staging (loopback bind, bearer auth, SHA-256, teardown).
	botBin := buildRustAgent(t, repoRoot)
	artCache := staging.NewArtifactCache(t.TempDir())
	stagedBot, err := artCache.Put(ctx, "meteor-bot-linux-amd64", botBin, "")
	if err != nil {
		t.Fatalf("ArtifactCache.Put(meteor-bot): %v", err)
	}
	stagingSrv, err := staging.StartEphemeralServer("127.0.0.1", []staging.Artifact{stagedBot})
	if err != nil {
		t.Fatalf("StartEphemeralServer: %v", err)
	}
	artURL, err := stagingSrv.ArtifactURL("meteor-bot-linux-amd64")
	if err != nil {
		t.Fatalf("ArtifactURL: %v", err)
	}

	// Unauthenticated staging request must fail with 401.
	unauthResp, err := http.Get(artURL) //nolint:gosec // local test server
	if err != nil {
		t.Fatalf("unauth GET %q: %v", artURL, err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated staging download, got %d", unauthResp.StatusCode)
	}

	// Authenticated staging download must match X-Meteor-SHA256 and cached artifact digest.
	authReq, err := http.NewRequestWithContext(ctx, http.MethodGet, artURL, nil)
	if err != nil {
		t.Fatalf("NewRequest staging: %v", err)
	}
	authReq.Header.Set("Authorization", "Bearer "+stagingSrv.Token())
	authResp, err := http.DefaultClient.Do(authReq)
	if err != nil {
		t.Fatalf("auth GET %q: %v", artURL, err)
	}
	bodyBytes, readErr := io.ReadAll(authResp.Body)
	_ = authResp.Body.Close()
	if readErr != nil {
		t.Fatalf("read staged artifact: %v", readErr)
	}
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from staging server, got %d", authResp.StatusCode)
	}
	gotHeaderSHA := authResp.Header.Get("X-Meteor-SHA256")
	bodySum := sha256.Sum256(bodyBytes)
	gotBodySHA := hex.EncodeToString(bodySum[:])
	if !strings.EqualFold(gotHeaderSHA, stagedBot.SHA256) || !strings.EqualFold(gotBodySHA, stagedBot.SHA256) {
		t.Fatalf("staging SHA-256 mismatch: header=%s body=%s expected=%s", gotHeaderSHA, gotBodySHA, stagedBot.SHA256)
	}
	if err := stagingSrv.Close(ctx); err != nil {
		t.Fatalf("stagingSrv.Close: %v", err)
	}
	if _, postCloseErr := http.Get(artURL); postCloseErr == nil { //nolint:gosec // verifying teardown
		t.Fatalf("expected staging server to reject requests after Close()")
	}

	// 3. Persist unmodified topology in SQLite StatePort.
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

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

	// 4. Real ephemeral PKI (CA + C2 server cert + Webhook server cert + attacker-bot client cert).
	rangePKI, err := pki.NewRangePKI(rangeID, time.Hour)
	if err != nil {
		t.Fatalf("NewRangePKI: %v", err)
	}
	srvCert, err := rangePKI.IssueServerCert("meteor-core", []string{"meteor-core", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueServerCert(c2): %v", err)
	}
	whCert, err := rangePKI.IssueServerCert("meteor-webhook", []string{"meteor-webhook", "meteor-core", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueServerCert(webhook): %v", err)
	}
	nodeCert, err := rangePKI.IssueNodeCert("attacker-bot", []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueNodeCert(attacker-bot): %v", err)
	}
	srvTLS, err := rangePKI.ServerTLSConfig(srvCert)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	whTLS, err := rangePKI.WebhookTLSConfig(whCert)
	if err != nil {
		t.Fatalf("WebhookTLSConfig: %v", err)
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

	c2Srv := c2.NewServer()
	c2Addr, err := c2Srv.Start("127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("c2Srv.Start: %v", err)
	}
	defer c2Srv.Stop()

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

	// 5. Start real Rust meteor-bot ("attacker-bot", max-workers=1 for deterministic queue control).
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
		"--max-workers", "1",
	)
	var botOut bytes.Buffer
	botCmd.Stdout = &botOut
	botCmd.Stderr = &botOut
	if err := botCmd.Start(); err != nil {
		t.Fatalf("start meteor-bot: %v", err)
	}
	defer func() {
		_ = botCmd.Process.Kill()
		_ = botCmd.Wait()
	}()

	if _, err := c2Srv.WaitForAgent(ctx, "attacker-bot"); err != nil {
		t.Fatalf("WaitForAgent(attacker-bot): %v\n%s", err, botOut.String())
	}

	// 6. Exercise live ControlStream (Pause -> Prioritize queued task -> Resume -> Abort) on real meteor-bot.
	ctrlEvents, cancelCtrlEvents := c2Srv.SubscribeEvents(ctx)
	if err := c2Srv.SendControl(ctx, "attacker-bot", ports.ControlDirective{Action: ports.ControlActionPause}); err != nil {
		t.Fatalf("SendControl(Pause): %v", err)
	}
	if err := c2Srv.DispatchTask(ctx, "attacker-bot", ports.TaskDispatch{
		TaskID: "ctrl-first", MitreTechniqueID: "T1033", TargetHost: "192.168.10.10", Executor: "bash", Payload: "echo first", Priority: 1, TimeoutSec: 5,
	}); err != nil {
		t.Fatalf("DispatchTask(ctrl-first): %v", err)
	}
	if err := c2Srv.DispatchTask(ctx, "attacker-bot", ports.TaskDispatch{
		TaskID: "ctrl-promoted", MitreTechniqueID: "T1033", TargetHost: "192.168.10.10", Executor: "bash", Payload: "echo promoted", Priority: 1, TimeoutSec: 5,
	}); err != nil {
		t.Fatalf("DispatchTask(ctrl-promoted): %v", err)
	}
	if err := c2Srv.SendControl(ctx, "attacker-bot", ports.ControlDirective{Action: ports.ControlActionPrioritize, TaskID: "ctrl-promoted"}); err != nil {
		t.Fatalf("SendControl(Prioritize): %v", err)
	}
	if err := c2Srv.SendControl(ctx, "attacker-bot", ports.ControlDirective{Action: ports.ControlActionResume}); err != nil {
		t.Fatalf("SendControl(Resume): %v", err)
	}

	var ctrlStartOrder []string
	ctrlDone := 0
	for ctrlDone < 2 {
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for live ControlStream Pause/Prioritize/Resume: started=%v done=%d\n%s", ctrlStartOrder, ctrlDone, botOut.String())
		case evt := <-ctrlEvents:
			if evt.TaskID != "ctrl-first" && evt.TaskID != "ctrl-promoted" {
				continue
			}
			switch evt.Kind {
			case ports.EventTaskStarted:
				ctrlStartOrder = append(ctrlStartOrder, evt.TaskID)
			case ports.EventTaskCompleted:
				ctrlDone++
			}
		}
	}
	if len(ctrlStartOrder) != 2 || ctrlStartOrder[0] != "ctrl-promoted" || ctrlStartOrder[1] != "ctrl-first" {
		t.Fatalf("expected live Prioritize to run ctrl-promoted before ctrl-first, got %v", ctrlStartOrder)
	}
	cancelCtrlEvents()

	// 6b. Execute the unmodified Linux ART step ("linux-system-info-discovery") from
	// templates/three-node-wazuh-lab/scenario.yaml against real meteor-bot using the
	// unmodified topology and scenario selectors (proving attacker-bot selector routing).
	labLinuxExecStep := labLinuxStep
	labLinuxExecStep.DependsOn = nil
	labLinuxExecStep.DelaySec = 0
	labLinuxScenario := labScenario
	labLinuxScenario.Steps = []domain.ScenarioStep{labLinuxExecStep}

	labAtk := engine.NewAttackEngine(c2Srv, store)
	labOutcomes, err := labAtk.RunScenario(ctx, rangeID, topo, labLinuxScenario)
	if err != nil {
		t.Fatalf("RunScenario(three-node-wazuh-lab linux-system-info-discovery): %v\n%s", err, botOut.String())
	}
	if len(labOutcomes) != 1 {
		t.Fatalf("expected 1 outcome for linux-system-info-discovery, got %d", len(labOutcomes))
	}
	if labOutcomes[0].AgentID != "attacker-bot" || labOutcomes[0].ExitCode != 0 {
		t.Fatalf("unexpected linux-system-info-discovery outcome: %+v", labOutcomes[0])
	}
	wantLabCmdSum := sha256.Sum256([]byte("uname -a && id"))
	wantLabCmdHash := hex.EncodeToString(wantLabCmdSum[:])
	if !strings.EqualFold(labOutcomes[0].CommandHash, wantLabCmdHash) {
		t.Fatalf("linux-system-info-discovery command hash = %q, want %q", labOutcomes[0].CommandHash, wantLabCmdHash)
	}

	// 7. Start Wazuh Webhook Listener with TLS 1.3 + mandatory Bearer token authentication.
	webhookToken := "meteor-e2e-webhook-secret-token"
	listener := telemetry.NewWebhookListener()
	if err := listener.RegisterAdapter("wazuh", telemetry.WazuhNormalizer{}); err != nil {
		t.Fatalf("RegisterAdapter: %v", err)
	}
	listener.SetBearerToken(webhookToken)
	listener.SetRequireAuth(true)
	if err := listener.SetTLSConfig(whTLS); err != nil {
		t.Fatalf("SetTLSConfig: %v", err)
	}
	go func() {
		_ = listener.StartListener(ctx, "127.0.0.1:0")
	}()
	webhookAddr, err := listener.Addr(ctx)
	if err != nil {
		t.Fatalf("listener.Addr: %v", err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(whCert.CAPEM) {
		t.Fatalf("append range CA PEM to pool")
	}
	httpsClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    caPool,
				ServerName: "meteor-webhook",
			},
		},
	}

	// Verify unauthenticated HTTPS webhook request is rejected with 401.
	noAuthResp, err := httpsClient.Post("https://"+webhookAddr+"/api/v1/webhooks/wazuh", "application/json", bytes.NewBufferString(`{}`))
	if err != nil {
		t.Fatalf("unauthenticated HTTPS POST to webhook: %v", err)
	}
	_ = noAuthResp.Body.Close()
	if noAuthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated webhook POST, got %d", noAuthResp.StatusCode)
	}

	// 8. Build inline ART YAML scenario targeting attacker-bot on the UNMODIFIED 3-node topology.
	artStep1YAML := `attack_technique: T1033
display_name: System Owner/User Discovery
atomic_tests:
  - name: Linux System User Discovery
    supported_platforms:
      - linux
    input_arguments:
      probe_target:
        default: "{{target_ip}}"
    dependencies:
      - description: "Verify echo utility is available"
        prereq_command: "command -v echo"
    executor:
      name: bash
      elevation_required: false
      command: "echo art-t1033-target=#{probe_target}"
      cleanup_command: "echo art-t1033-cleanup-ok"
`
	artStep2YAML := `attack_technique: T1087.001
display_name: Local Account Discovery
atomic_tests:
  - name: Local Account Probe
    supported_platforms:
      - linux
    executor:
      name: bash
      command: "echo art-t1087-target={{target_ip}}"
`
	artStep3YAML := `attack_technique: T1082
display_name: System Information Discovery
atomic_tests:
  - name: System Info Probe
    supported_platforms:
      - linux
    executor:
      name: bash
      command: "echo art-t1082-host={{target_id}}"
`

	sc := domain.Scenario{
		APIVersion: "meteor.x-afe.org/v1alpha1",
		Kind:       "Scenario",
		Metadata: domain.ScenarioMetadata{
			Name:    "three-node-art-e2e",
			License: "MIT",
		},
		Selectors: map[string]domain.NodeSelector{
			"executor_node":  {Role: "meteor-bot", OS: "linux"},
			"primary_target": {Role: "target", OS: "windows"},
		},
		Steps: []domain.ScenarioStep{
			{
				ID:          "step-t1033",
				TechniqueID: "T1033",
				ArtTest:     "Linux System User Discovery",
				TargetRef:   "primary_target",
				Executor:    "bash",
				Command:     artStep1YAML,
				TimeoutSec:  10,
				Priority:    2,
			},
			{
				ID:          "step-t1087",
				TechniqueID: "T1087.001",
				ArtTest:     "1",
				TargetRef:   "primary_target",
				Executor:    "bash",
				Command:     artStep2YAML,
				TimeoutSec:  10,
				Priority:    1,
			},
			{
				ID:          "step-t1082",
				TechniqueID: "T1082",
				ArtTest:     "System Info Probe",
				TargetRef:   "primary_target",
				Executor:    "bash",
				Command:     artStep3YAML,
				DependsOn:   []string{"step-t1033", "step-t1087"},
				TimeoutSec:  10,
				Priority:    1,
			},
		},
		Expectations: domain.Expectations{
			MTTDWindowSec:    120,
			MatchKeys:        []string{"target_ip", "mitre_technique_id", "time_window", "command_hash"},
			ExpectedRuleIDs:  []string{"92051", "92052", "92053"},
			ExpectedMitreIDs: []string{"T1033", "T1087.001", "T1082"},
		},
	}

	// Subscribe live TUI streams before running scenario so the TUI model observes live C2 + SIEM events.
	tuiModel := tui.NewModel(rs, c2Srv, nil).WithContext(ctx).WithState(store).WithTelemetry(listener)
	c2EvtsForTUI, cancelTUIEvents := c2Srv.SubscribeEvents(ctx)
	defer cancelTUIEvents()
	alertEvtsForTUI, cancelTUIAlerts := listener.SubscribeAlerts(ctx)
	defer cancelTUIAlerts()

	corrAlerts, cancelCorrAlerts := listener.SubscribeAlerts(ctx)
	defer cancelCorrAlerts()

	atk := engine.NewAttackEngine(c2Srv, store)
	correlator := engine.NewMTTDCorrelator(store, topo, sc.Expectations)
	correlator.SetTaskFilter(atk.HasDispatchedTaskID)
	matchedCh := make(chan domain.MTTDRecord, 8)
	corrErrCh := make(chan error, 1)
	go func() {
		corrErrCh <- correlator.Run(ctx, rangeID, corrAlerts, func(rec domain.MTTDRecord) {
			matchedCh <- rec
		})
	}()

	// 9. Execute Scenario via AttackEngine -> meteor-bot over TLS 1.3 mTLS (DAG wave dispatch + inline ART YAML).
	outcomes, err := atk.RunScenario(ctx, rangeID, topo, sc)
	if err != nil {
		t.Fatalf("RunScenario: %v\n%s", err, botOut.String())
	}
	if len(outcomes) != 3 {
		t.Fatalf("expected 3 step outcomes, got %d", len(outcomes))
	}

	// Post a negative Wazuh alert with unexpected RuleID (must NOT correlate).
	postWazuhAlert := func(id, ruleID, mitreID, cmdLine string) {
		t.Helper()
		ts := time.Now().UTC().Format(time.RFC3339Nano)
		payload := fmt.Sprintf(`{
			"id": %q,
			"timestamp": %q,
			"agent": {"id": "001", "name": "target-win01", "ip": "10.250.0.10"},
			"rule": {"id": %q, "description": "Wazuh ART detection", "mitre": {"id": [%q]}},
			"data": {"win": {"eventdata": {"commandLine": %q}}}
		}`, id, ts, ruleID, mitreID, cmdLine)
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+webhookAddr+"/api/v1/webhooks/wazuh", bytes.NewBufferString(payload))
		if reqErr != nil {
			t.Fatalf("NewRequest webhook: %v", reqErr)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+webhookToken)
		resp, doErr := httpsClient.Do(req)
		if doErr != nil {
			t.Fatalf("HTTPS POST /api/v1/webhooks/wazuh: %v", doErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("expected 202 from TLS webhook listener, got %d", resp.StatusCode)
		}
	}

	// Unexpected rule ID should be rejected by ExpectedRuleIDs enforcement.
	postWazuhAlert("wazuh-neg", "99999", "T1033", "echo art-t1033-target=192.168.10.10")
	select {
	case rec := <-matchedCh:
		t.Fatalf("expected unexpected RuleID 99999 not to correlate, got %+v", rec)
	case <-time.After(150 * time.Millisecond):
	}

	// Post valid alerts over TLS 1.3 + Bearer auth for all 3 rendered ART commands.
	// Note target-win01's mgmt IP (10.250.0.10) correlates via topology alias group with corp-vlan10 IP (192.168.10.10).
	postWazuhAlert("wazuh-1", "92051", "T1033", "echo art-t1033-target=192.168.10.10")
	postWazuhAlert("wazuh-2", "92052", "T1087.001", "echo art-t1087-target=192.168.10.10")
	postWazuhAlert("wazuh-3", "92053", "T1082", "echo art-t1082-host=target-win01")

	for i := 0; i < 3; i++ {
		select {
		case <-matchedCh:
		case err := <-corrErrCh:
			t.Fatalf("correlator exited early: %v", err)
		case <-time.After(5 * time.Second):
			postRecords, _ := store.ListMTTD(ctx, rangeID)
			t.Fatalf("timed out waiting for correlated MTTD match %d (records=%+v)", i+1, postRecords)
		}
	}

	allRecords, err := store.ListMTTD(ctx, rangeID)
	if err != nil {
		t.Fatalf("ListMTTD: %v", err)
	}
	runRecords := engine.FilterMTTDRecordsByTaskIDs(allRecords, atk.DispatchedTaskIDs())
	scorecard := engine.ComputeRunScorecard(allRecords, atk.DispatchedTaskIDs())
	if scorecard.TotalSteps != 3 || scorecard.DetectedSteps != 3 || scorecard.DetectionRatePct != 100.0 {
		t.Fatalf("expected 100%% (3/3) multi-key MTTD detection, got %+v", scorecard)
	}
	matchedMitre, missingMitre := engine.EvaluateExpectedMitreIDs(runRecords, sc.Expectations.ExpectedMitreIDs)
	if len(matchedMitre) != 3 || len(missingMitre) != 0 {
		t.Fatalf("expected all 3 ExpectedMitreIDs matched, got matched=%v missing=%v", matchedMitre, missingMitre)
	}

	// 10. Feed live C2 events, SIEM alerts, and correlated MTTD records into Bubble Tea v2 TUI model and verify view.
	nextModel, _ := tuiModel.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	tuiModel = nextModel.(tui.Model)

drainC2:
	for {
		select {
		case evt := <-c2EvtsForTUI:
			nextModel, _ = tuiModel.Update(tui.AgentEventMsg{Event: evt})
			tuiModel = nextModel.(tui.Model)
		default:
			break drainC2
		}
	}
drainAlerts:
	for {
		select {
		case alert := <-alertEvtsForTUI:
			nextModel, _ = tuiModel.Update(tui.AlertEventMsg{Alert: alert})
			tuiModel = nextModel.(tui.Model)
		default:
			break drainAlerts
		}
	}
	nextModel, _ = tuiModel.Update(tui.MTTDUpdatedMsg{Records: runRecords})
	tuiModel = nextModel.(tui.Model)

	view := tuiModel.View()
	if !view.AltScreen {
		t.Fatalf("expected Bubble Tea v2 AltScreen=true")
	}
	for _, needle := range []string{
		"three-node-wazuh-lab",
		"Detection: 100% (3/3)",
		"T1033",
		"T1087.001",
		"T1082",
		"target-win01",
		"[C2:ONLINE]",
		"[ALERT:wazuh]",
	} {
		if !strings.Contains(view.Content, needle) {
			t.Fatalf("expected %q in live TUI view:\n%s", needle, view.Content)
		}
	}
}
