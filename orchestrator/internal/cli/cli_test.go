// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kdomanski/iso9660"
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/hypervisor"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/images"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/staging"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/telemetry"
	"github.com/X-afe/meteor/orchestrator/internal/core/config"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/engine"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatalf("failed to resolve caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
}

func executeCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := NewRootCmd("0.1.0-test")
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestCLIVersion(t *testing.T) {
	out, err := executeCLI(t, "version")
	if err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if strings.TrimSpace(out) != "meteor 0.1.0-test" {
		t.Fatalf("unexpected version output: %q", out)
	}
}

func TestCLIInitIdempotent(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "meteor-home")
	dbPath := filepath.Join(tmp, "state", ".meteor.db")

	out1, err := executeCLI(t, "init", "--home-dir", homeDir, "--state-db", dbPath)
	if err != nil {
		t.Fatalf("first init failed: %v", err)
	}
	if !strings.Contains(out1, "ranges=0") {
		t.Fatalf("unexpected init output: %q", out1)
	}

	for _, p := range []string{
		filepath.Join(homeDir, "images"),
		filepath.Join(homeDir, "cache", "artifacts"),
		dbPath,
	} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected %q to exist: %v", p, err)
		}
	}

	out2, err := executeCLI(t, "init", "--home-dir", homeDir, "--state-db", dbPath)
	if err != nil {
		t.Fatalf("second init failed: %v", err)
	}
	if !strings.Contains(out2, "ranges=0") {
		t.Fatalf("unexpected second init output: %q", out2)
	}
}

func TestCLIValidate(t *testing.T) {
	root := repoRoot(t)
	topoPath := filepath.Join(root, "templates", "three-node-wazuh-lab", "topology.yaml")
	scPath := filepath.Join(root, "templates", "basic-ad-discovery", "scenario.yaml")

	out, err := executeCLI(t, "validate", "-t", topoPath, "-s", scPath)
	if err != nil {
		t.Fatalf("validate failed: %v", err)
	}
	if !strings.Contains(out, "Topology valid: name=three-node-wazuh-lab") {
		t.Fatalf("missing topology validation summary in %q", out)
	}
	if !strings.Contains(out, "Scenario valid: name=basic-ad-discovery") {
		t.Fatalf("missing scenario validation summary in %q", out)
	}

	adTopoPath := filepath.Join(root, "templates", "ad-domain-lab", "topology.yaml")
	adScPath := filepath.Join(root, "templates", "ad-domain-recon", "scenario.yaml")
	adOut, err := executeCLI(t, "validate", "-t", adTopoPath, "-s", adScPath)
	if err != nil {
		t.Fatalf("validate ad templates failed: %v", err)
	}
	if !strings.Contains(adOut, "Topology valid: name=ad-domain-lab") || !strings.Contains(adOut, "Scenario valid: name=ad-domain-recon") {
		t.Fatalf("unexpected AD template validate output: %q", adOut)
	}

	fiTopoPath := filepath.Join(root, "templates", "airgapped-c2-fakeinet", "topology.yaml")
	fiScPath := filepath.Join(root, "templates", "airgapped-c2-fakeinet", "scenario.yaml")
	fiOut, err := executeCLI(t, "validate", "-t", fiTopoPath, "-s", fiScPath)
	if err != nil {
		t.Fatalf("validate fakeinet templates failed: %v", err)
	}
	if !strings.Contains(fiOut, "Topology valid: name=airgapped-c2-fakeinet") || !strings.Contains(fiOut, "Scenario valid: name=airgapped-c2-fakeinet") {
		t.Fatalf("unexpected fakeinet template validate output: %q", fiOut)
	}

	if _, err := executeCLI(t, "validate"); err == nil {
		t.Fatalf("expected error when neither -t nor -s is provided")
	}

	badFile := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(badFile, []byte("kind: Invalid\n"), 0o600); err != nil {
		t.Fatalf("write bad.yaml: %v", err)
	}
	if _, err := executeCLI(t, "validate", "-t", badFile); err == nil {
		t.Fatalf("expected validation error for invalid topology YAML")
	}
}

func TestCLIImageImportListAndSeedISO(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "meteor-home")
	srcQCOW2 := filepath.Join(tmp, "src.qcow2")

	if out, err := exec.Command("qemu-img", "create", "-f", "qcow2", srcQCOW2, "1M").CombinedOutput(); err != nil {
		t.Fatalf("qemu-img create failed: %v: %s", err, string(out))
	}

	importOut, err := executeCLI(
		t,
		"image", "import",
		"--home-dir", homeDir,
		"--name", "ubuntu-24.04-base",
		"--os", "linux",
		"--source", srcQCOW2,
	)
	if err != nil {
		t.Fatalf("image import failed: %v", err)
	}
	if !strings.Contains(importOut, "Imported golden image: name=ubuntu-24.04-base") {
		t.Fatalf("unexpected import output: %q", importOut)
	}

	listOut, err := executeCLI(t, "image", "list", "--home-dir", homeDir)
	if err != nil {
		t.Fatalf("image list failed: %v", err)
	}
	if !strings.Contains(listOut, "ubuntu-24.04-base") {
		t.Fatalf("expected ubuntu-24.04-base in list output: %q", listOut)
	}

	root := repoRoot(t)
	topoPath := filepath.Join(root, "templates", "three-node-wazuh-lab", "topology.yaml")

	linuxISO := filepath.Join(tmp, "attacker-bot.iso")
	seedLinuxOut, err := executeCLI(
		t,
		"image", "seed-iso",
		"-t", topoPath,
		"--node", "attacker-bot",
		"--out", linuxISO,
	)
	if err != nil {
		t.Fatalf("seed-iso linux failed: %v", err)
	}
	if !strings.Contains(seedLinuxOut, "os=linux") {
		t.Fatalf("unexpected linux seed-iso output: %q", seedLinuxOut)
	}
	assertISOLabel(t, linuxISO, "CIDATA")

	winISO := filepath.Join(tmp, "target-win01.iso")
	seedWinOut, err := executeCLI(
		t,
		"image", "seed-iso",
		"-t", topoPath,
		"--node", "target-win01",
		"--out", winISO,
	)
	if err != nil {
		t.Fatalf("seed-iso windows failed: %v", err)
	}
	if !strings.Contains(seedWinOut, "os=windows") {
		t.Fatalf("unexpected windows seed-iso output: %q", seedWinOut)
	}
	assertISOLabel(t, winISO, "OEMDRV")

	// Verify virtio-win.iso import and Windows Server 2022 dry-run build.
	virtioISO := filepath.Join(tmp, "virtio-win.iso")
	if err := os.WriteFile(virtioISO, []byte("VIRTIO-ISO-BYTES"), 0o600); err != nil {
		t.Fatalf("write virtioISO: %v", err)
	}
	if _, err := executeCLI(t, "image", "import-virtio", "--home-dir", homeDir, "--source", virtioISO); err != nil {
		t.Fatalf("image import-virtio failed: %v", err)
	}

	evalISO := filepath.Join(tmp, "win2022-eval.iso")
	if err := os.WriteFile(evalISO, []byte("WIN2022-EVAL-ISO"), 0o600); err != nil {
		t.Fatalf("write evalISO: %v", err)
	}
	buildOut, err := executeCLI(t, "image", "build", "win2022", "--home-dir", homeDir, "--iso", evalISO, "--dry-run")
	if err != nil {
		t.Fatalf("image build win2022 --dry-run failed: %v", err)
	}
	if !strings.Contains(buildOut, "Dry-run Windows Server 2022 build ready") || !strings.Contains(buildOut, "virtio-win.iso") {
		t.Fatalf("unexpected win2022 dry-run output: %q", buildOut)
	}
	if !strings.Contains(buildOut, "-enable-kvm") || !strings.Contains(buildOut, "q35,accel=kvm") || !strings.Contains(buildOut, "if=pflash") {
		t.Fatalf("expected KVM and OVMF pflash args in dry-run output: %q", buildOut)
	}
	if strings.Contains(buildOut, "-no-reboot") {
		t.Fatalf("win2022 build must not pass -no-reboot mid-setup: %q", buildOut)
	}

	tpmOut, err := executeCLI(t, "image", "build", "win2022", "--home-dir", homeDir, "--iso", evalISO, "--tpm", "--dry-run")
	if err != nil {
		t.Fatalf("image build win2022 --tpm --dry-run failed: %v", err)
	}
	if !strings.Contains(tpmOut, "-device tpm-crb,tpmdev=tpm0") || !strings.Contains(tpmOut, "chrtpm") {
		t.Fatalf("expected swtpm args in --tpm --dry-run output: %q", tpmOut)
	}
}

func assertISOLabel(t *testing.T, isoPath, wantLabel string) {
	t.Helper()
	f, err := os.Open(isoPath)
	if err != nil {
		t.Fatalf("open iso %q: %v", isoPath, err)
	}
	defer func() { _ = f.Close() }()

	img, err := iso9660.OpenImage(f)
	if err != nil {
		t.Fatalf("OpenImage(%q): %v", isoPath, err)
	}
	got, err := img.Label()
	if err != nil {
		t.Fatalf("Label(%q): %v", isoPath, err)
	}
	if strings.TrimSpace(got) != wantLabel {
		t.Fatalf("ISO %q label = %q, want %q", isoPath, strings.TrimSpace(got), wantLabel)
	}
}

func TestCLILoadValidatesAndRequiresRange(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, ".meteor.db")
	root := repoRoot(t)
	scPath := filepath.Join(root, "templates", "basic-ad-discovery", "scenario.yaml")

	if _, err := executeCLI(t, "init", "--home-dir", filepath.Join(tmp, "home"), "--state-db", dbPath); err != nil {
		t.Fatalf("init failed: %v", err)
	}

	_, err := executeCLI(t, "load", "-f", scPath, "--range", "nonexistent", "--state-db", dbPath)
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected missing range error, got: %v", err)
	}

	_, err = executeCLI(t, "load", "-s", scPath, "--range", "nonexistent", "--state-db", dbPath)
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected missing range error with -s, got: %v", err)
	}

	if _, err := executeCLI(t, "apply"); err == nil || !strings.Contains(err.Error(), "--topology") {
		t.Fatalf("expected --topology required error on apply, got: %v", err)
	}

	helpOut, err := executeCLI(t, "--help")
	if err != nil {
		t.Fatalf("--help failed: %v", err)
	}
	for _, sub := range []string{"artifact", "apply", "load", "stop", "destroy", "snapshot", "doctor", "cleanup", "tui"} {
		if !strings.Contains(helpOut, sub) {
			t.Fatalf("expected subcommand %q in --help:\n%s", sub, helpOut)
		}
	}
}

type mockProvisioner struct {
	events          []string
	execCalls       []struct{ nodeID, cmd string }
	uploadCalls     []struct{ nodeID, remote string }
	postRebootCalls []struct {
		nodeID string
		auth   ports.AuthConfig
	}
	rebootCalls []string
	switchCalls []struct {
		nodeID string
		auth   ports.AuthConfig
	}
	krbConfigPaths []string
	krbKDCCalls    []struct{ realm, kdc string }
	execExitCodeFn func(nodeID, cmd string) int
}

func (m *mockProvisioner) SetKrbConfigPath(path string) {
	m.krbConfigPaths = append(m.krbConfigPaths, path)
}

func (m *mockProvisioner) SetKrbKDC(realm, kdcAddr string) {
	m.krbKDCCalls = append(m.krbKDCCalls, struct{ realm, kdc string }{realm: realm, kdc: kdcAddr})
}

func (m *mockProvisioner) WaitReady(_ context.Context, _ ports.Target, _ time.Duration) error {
	return nil
}

func (m *mockProvisioner) Exec(_ context.Context, target ports.Target, command string) (domain.ExecResult, error) {
	m.events = append(m.events, "exec:"+target.NodeID+":"+command)
	m.execCalls = append(m.execCalls, struct{ nodeID, cmd string }{nodeID: target.NodeID, cmd: command})
	exitCode := 0
	if m.execExitCodeFn != nil {
		exitCode = m.execExitCodeFn(target.NodeID, command)
	}
	return domain.ExecResult{ExitCode: exitCode}, nil
}

func (m *mockProvisioner) Upload(_ context.Context, target ports.Target, _ string, remotePath string, _ fs.FileMode) error {
	m.events = append(m.events, "upload:"+target.NodeID+":"+remotePath)
	m.uploadCalls = append(m.uploadCalls, struct{ nodeID, remote string }{nodeID: target.NodeID, remote: remotePath})
	return nil
}

func (m *mockProvisioner) SetPostRebootAuth(targetID string, auth ports.AuthConfig) error {
	m.events = append(m.events, "post-reboot-auth:"+targetID+":"+auth.Domain)
	m.postRebootCalls = append(m.postRebootCalls, struct {
		nodeID string
		auth   ports.AuthConfig
	}{nodeID: targetID, auth: auth})
	return nil
}

func (m *mockProvisioner) RebootAndWait(_ context.Context, target ports.Target, _ time.Duration) error {
	m.events = append(m.events, "reboot:"+target.NodeID)
	m.rebootCalls = append(m.rebootCalls, target.NodeID)
	return nil
}

func (m *mockProvisioner) SwitchAuthContext(targetID string, auth ports.AuthConfig) error {
	m.events = append(m.events, "switch-auth:"+targetID+":"+auth.Domain)
	m.switchCalls = append(m.switchCalls, struct {
		nodeID string
		auth   ports.AuthConfig
	}{nodeID: targetID, auth: auth})
	return nil
}

func TestResolveSSHKeypairAndRandomPassword(t *testing.T) {
	if _, _, err := resolveSSHKeypair("ssh-ed25519 AAAA", "", false); err == nil {
		t.Fatalf("expected error when --ssh-pubkey is passed without --ssh-privkey during provisioning")
	}
	priv, pub, err := resolveSSHKeypair("ssh-ed25519 AAAA", "", true)
	if err != nil || len(priv) != 0 || pub != "ssh-ed25519 AAAA" {
		t.Fatalf("unexpected skipProvision key resolution: priv=%d pub=%q err=%v", len(priv), pub, err)
	}

	genPriv, genPub, err := generateEphemeralSSHKeypair()
	if err != nil {
		t.Fatalf("generateEphemeralSSHKeypair: %v", err)
	}
	privFile := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(privFile, genPriv, 0o600); err != nil {
		t.Fatalf("write privFile: %v", err)
	}
	loadedPriv, derivedPub, err := resolveSSHKeypair("", privFile, false)
	if err != nil {
		t.Fatalf("resolveSSHKeypair(--ssh-privkey): %v", err)
	}
	if string(loadedPriv) != string(genPriv) || derivedPub != genPub {
		t.Fatalf("derived SSH keypair mismatch")
	}

	p1, err := images.GenerateRandomPassword()
	if err != nil {
		t.Fatalf("GenerateRandomPassword: %v", err)
	}
	p2, err := images.GenerateRandomPassword()
	if err != nil {
		t.Fatalf("GenerateRandomPassword 2: %v", err)
	}
	if len(p1) < 16 || p1 == p2 || p1 == "MeteorAdmin!2022" {
		t.Fatalf("expected strong non-hardcoded random password, got p1=%q p2=%q", p1, p2)
	}
}

func TestApplyProvisionerLinuxLaunchAndRoles(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	store, err := state.OpenSQLite(filepath.Join(tmp, ".meteor.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	cache := staging.NewArtifactCache(homeDir)
	linuxBot := filepath.Join(tmp, "meteor-bot-linux-amd64")
	sysmonExe := filepath.Join(tmp, "Sysmon64.exe")
	_ = os.WriteFile(linuxBot, []byte("ELF-BOT"), 0o755)
	_ = os.WriteFile(sysmonExe, []byte("PE-SYSMON"), 0o755)
	if _, err := cache.Put(context.Background(), "meteor-bot-linux-amd64", linuxBot, ""); err != nil {
		t.Fatalf("cache.Put bot: %v", err)
	}
	if _, err := cache.Put(context.Background(), "Sysmon64.exe", sysmonExe, ""); err != nil {
		t.Fatalf("cache.Put sysmon: %v", err)
	}

	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "prov-lab", License: "MIT"},
		Networks: []domain.Network{{Name: "mgmt-net", CIDR: "127.0.0.0/24", Management: true, Egress: "deny"}},
		Nodes: []domain.Node{
			{
				ID:         "attacker-bot",
				Image:      "ubuntu-24.04-base",
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "127.0.0.10"}},
				Roles:      []string{"meteor-bot"},
			},
			{
				ID:         "target-win01",
				Image:      "win2022-base",
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "127.0.0.11"}},
				Roles:      []string{"target", "sysmon", "wazuh-agent"},
			},
			{
				ID:         "siem-wazuh",
				Image:      "ubuntu-24.04-base",
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "127.0.0.20"}},
				Roles:      []string{"siem-wazuh"},
			},
		},
		Telemetry: domain.TelemetrySpec{Provider: "wazuh", WebhookPort: 8443},
	}

	ctx := context.Background()
	rs := ports.RangeState{RangeID: "prov-lab", Name: "prov-lab", Status: "provisioning", Topology: topo}
	if err := store.SaveRange(ctx, rs); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	priv, pub, _ := generateEphemeralSSHKeypair()
	mockProv := &mockProvisioner{}
	prov := &applyProvisioner{
		store:           store,
		homeDir:         homeDir,
		sshPrivPEM:      priv,
		sshPubKey:       pub,
		adminPassword:   "Str0ng!Pass#2026",
		provisionRouter: mockProv,
		verboseLog:      func(string, ...any) {},
	}
	if err := prov.ProvisionRange(ctx, rs); err != nil {
		t.Fatalf("ProvisionRange: %v", err)
	}

	var sawBotLaunch, sawWazuhScript, sawSysmon bool
	var firstNode string
	for _, c := range mockProv.execCalls {
		if firstNode == "" {
			firstNode = c.nodeID
		}
		if c.nodeID == "attacker-bot" &&
			strings.Contains(c.cmd, "chown") &&
			!strings.Contains(c.cmd, "sudo nohup") &&
			!strings.Contains(c.cmd, "NoNewPrivileges=true") &&
			strings.Contains(c.cmd, "meteor-bot.service") &&
			strings.Contains(c.cmd, "systemctl is-active --quiet meteor-bot.service") &&
			strings.Contains(c.cmd, "kill -0") {
			sawBotLaunch = true
		}
		if c.nodeID == "siem-wazuh" && strings.Contains(c.cmd, "custom-meteor-webhook.py") && strings.Contains(c.cmd, "WAZUH_GRP") && strings.Contains(c.cmd, "root:${WAZUH_GRP}") {
			sawWazuhScript = true
		}
		if c.nodeID == "target-win01" && strings.Contains(c.cmd, "Sysmon64.exe") && strings.Contains(c.cmd, "-UseBasicParsing") {
			sawSysmon = true
		}
	}
	if firstNode != "siem-wazuh" {
		t.Fatalf("expected siem-wazuh to be provisioned first, got %q", firstNode)
	}
	if !sawBotLaunch || !sawWazuhScript || !sawSysmon {
		t.Fatalf("missing expected provisioning calls: bot=%v wazuh=%v sysmon=%v", sawBotLaunch, sawWazuhScript, sawSysmon)
	}
	for _, linuxNode := range []string{"siem-wazuh", "attacker-bot"} {
		prepIdx, uploadIdx := -1, -1
		for i, ev := range mockProv.events {
			if prepIdx == -1 && strings.HasPrefix(ev, "exec:"+linuxNode+":") && strings.Contains(ev, "/etc/meteor/certs") {
				prepIdx = i
			}
			if uploadIdx == -1 && strings.HasPrefix(ev, "upload:"+linuxNode+":/etc/meteor/certs/") {
				uploadIdx = i
			}
		}
		if prepIdx == -1 || uploadIdx == -1 || prepIdx >= uploadIdx {
			t.Fatalf("expected cert dir prep exec before upload on %q (prepIdx=%d uploadIdx=%d events=%v)", linuxNode, prepIdx, uploadIdx, mockProv.events)
		}
	}
}

func TestApplyProvisionerWindowsMonitoringAndADAuthSwitch(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	store, err := state.OpenSQLite(filepath.Join(tmp, ".meteor.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	cache := staging.NewArtifactCache(homeDir)
	for name, data := range map[string]string{
		"meteor-bot-windows-amd64.exe": "PE-BOT",
		"wazuh-agent.msi":              "MSI",
		"ad-dc-setup.ps1":              "Install-ADDSForest",
		"ad-member-join.ps1":           "Add-Computer",
	} {
		p := filepath.Join(tmp, name)
		_ = os.WriteFile(p, []byte(data), 0o600)
		if _, err := cache.Put(context.Background(), name, p, ""); err != nil {
			t.Fatalf("cache.Put(%s): %v", name, err)
		}
	}

	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "ad-prov-lab", License: "MIT"},
		Networks: []domain.Network{{Name: "mgmt-net", CIDR: "127.0.0.0/24", Management: true, Egress: "deny"}},
		Nodes: []domain.Node{
			{
				ID:         "win-member",
				Image:      "win2022-base",
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "127.0.0.12"}},
				Roles:      []string{"ad-member", "meteor-bot", "wazuh-agent"},
			},
			{
				ID:         "win-dc",
				Image:      "win2022-base",
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "127.0.0.11"}},
				Roles:      []string{"ad-dc"},
			},
			{
				ID:         "siem-wazuh",
				Image:      "ubuntu-24.04-base",
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "127.0.0.20"}},
				Roles:      []string{"siem-wazuh"},
			},
		},
		Telemetry: domain.TelemetrySpec{Provider: "wazuh", WebhookPort: 9443},
	}

	ctx := context.Background()
	rs := ports.RangeState{RangeID: "ad-prov-lab", Name: "ad-prov-lab", Status: "provisioning", Topology: topo}
	if err := store.SaveRange(ctx, rs); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	priv, pub, _ := generateEphemeralSSHKeypair()
	mockProv := &mockProvisioner{
		execExitCodeFn: func(_, cmd string) int {
			if strings.Contains(cmd, "ad-dc-setup.ps1") || strings.Contains(cmd, "ad-member-join.ps1") {
				return 3010
			}
			return 0
		},
	}
	var warns []string
	prov := &applyProvisioner{
		store:           store,
		homeDir:         homeDir,
		sshPrivPEM:      priv,
		sshPubKey:       pub,
		adminPassword:   "Str0ng!Pass#2026",
		webhookTLS:      true,
		provisionRouter: mockProv,
		verboseLog:      func(string, ...any) {},
		warnLog:         func(f string, a ...any) { warns = append(warns, f) },
	}
	if err := prov.ProvisionRange(ctx, rs); err != nil {
		t.Fatalf("ProvisionRange: %v", err)
	}

	// Verify order: siem-wazuh -> win-dc -> win-member
	var seenOrder []string
	for _, c := range mockProv.execCalls {
		if len(seenOrder) == 0 || seenOrder[len(seenOrder)-1] != c.nodeID {
			seenOrder = append(seenOrder, c.nodeID)
		}
	}
	if len(seenOrder) < 3 || seenOrder[0] != "siem-wazuh" || seenOrder[1] != "win-dc" || seenOrder[2] != "win-member" {
		t.Fatalf("unexpected provisioning order: %v", seenOrder)
	}

	// Verify RebootAndWait & SwitchAuthContext invoked for win-dc and win-member.
	if len(mockProv.rebootCalls) != 2 || len(mockProv.switchCalls) != 2 {
		t.Fatalf("expected 2 reboots and 2 auth switches, got reboots=%v switches=%+v", mockProv.rebootCalls, mockProv.switchCalls)
	}

	// Verify Windows bot launch has -UseBasicParsing, log redirection, and Get-Process check, plus https:// on port 9443.
	var sawWinBot, sawWinWazuhAgent, sawTLSWebhook bool
	for _, c := range mockProv.execCalls {
		if c.nodeID == "win-member" && strings.Contains(c.cmd, "meteor-bot.exe") &&
			strings.Contains(c.cmd, "-UseBasicParsing") &&
			strings.Contains(c.cmd, "RedirectStandardOutput") &&
			strings.Contains(c.cmd, "Get-Process") {
			sawWinBot = true
		}
		if c.nodeID == "win-member" && strings.Contains(c.cmd, "wazuh-agent.msi") && strings.Contains(c.cmd, "-UseBasicParsing") {
			sawWinWazuhAgent = true
		}
		if c.nodeID == "siem-wazuh" && strings.Contains(c.cmd, "https://127.0.0.1:9443/api/v1/webhooks/wazuh") {
			sawTLSWebhook = true
		}
	}
	if !sawWinBot || !sawWinWazuhAgent || !sawTLSWebhook {
		t.Fatalf("missing expected calls: winBot=%v winAgent=%v tlsWebhook=%v", sawWinBot, sawWinWazuhAgent, sawTLSWebhook)
	}
	if len(warns) == 0 {
		t.Fatalf("expected warning when wazuh-install.sh is missing from cache")
	}
}

func TestProvisionADRoleCustomDomainAndPostRebootOrder(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	store, err := state.OpenSQLite(filepath.Join(tmp, ".meteor.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	cache := staging.NewArtifactCache(homeDir)
	for name, data := range map[string]string{
		"ad-dc-setup.ps1":    "Install-ADDSForest",
		"ad-member-join.ps1": "Add-Computer",
	} {
		p := filepath.Join(tmp, name)
		_ = os.WriteFile(p, []byte(data), 0o600)
		if _, err := cache.Put(context.Background(), name, p, ""); err != nil {
			t.Fatalf("cache.Put(%s): %v", name, err)
		}
	}

	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "custom-ad-lab", License: "MIT"},
		Networks: []domain.Network{{Name: "mgmt-net", CIDR: "127.0.0.0/24", Management: true, Egress: "deny"}},
		Nodes: []domain.Node{
			{
				ID:         "win-dc",
				Image:      "win2022-base",
				ADDomain:   "corp.test",
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "127.0.0.11"}},
				Roles:      []string{"ad-dc"},
			},
			{
				ID:         "win-member",
				Image:      "win2022-base",
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "127.0.0.12"}},
				Roles:      []string{"ad-member"},
			},
		},
		Telemetry: domain.TelemetrySpec{Provider: "wazuh", WebhookPort: 8443},
	}

	ctx := context.Background()
	rs := ports.RangeState{RangeID: "custom-ad-lab", Name: "custom-ad-lab", Status: "provisioning", Topology: topo}
	if err := store.SaveRange(ctx, rs); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	priv, pub, _ := generateEphemeralSSHKeypair()
	mockProv := &mockProvisioner{
		execExitCodeFn: func(_, cmd string) int {
			if strings.Contains(cmd, "ad-dc-setup.ps1") || strings.Contains(cmd, "ad-member-join.ps1") {
				return 3010
			}
			return 0
		},
	}
	prov := &applyProvisioner{
		store:           store,
		homeDir:         homeDir,
		sshPrivPEM:      priv,
		sshPubKey:       pub,
		adminPassword:   "Str0ng!Pass#2026",
		provisionRouter: mockProv,
		verboseLog:      func(string, ...any) {},
	}
	if err := prov.ProvisionRange(ctx, rs); err != nil {
		t.Fatalf("ProvisionRange: %v", err)
	}

	if len(mockProv.postRebootCalls) != 2 || mockProv.postRebootCalls[0].auth.Domain != "corp.test" || mockProv.postRebootCalls[1].auth.Domain != "corp.test" {
		t.Fatalf("expected post-reboot domain auth corp.test on both nodes, got %+v", mockProv.postRebootCalls)
	}
	if len(mockProv.switchCalls) != 2 || mockProv.switchCalls[0].auth.Domain != "corp.test" || mockProv.switchCalls[1].auth.Domain != "corp.test" {
		t.Fatalf("expected SwitchAuthContext domain corp.test on both nodes, got %+v", mockProv.switchCalls)
	}

	for _, nodeID := range []string{"win-dc", "win-member"} {
		postIdx, rebootIdx := -1, -1
		for i, ev := range mockProv.events {
			if ev == "post-reboot-auth:"+nodeID+":corp.test" && postIdx == -1 {
				postIdx = i
			}
			if ev == "reboot:"+nodeID && rebootIdx == -1 {
				rebootIdx = i
			}
		}
		if postIdx == -1 || rebootIdx == -1 || postIdx >= rebootIdx {
			t.Fatalf("expected SetPostRebootAuth before RebootAndWait for %q (postIdx=%d rebootIdx=%d events=%v)", nodeID, postIdx, rebootIdx, mockProv.events)
		}
	}

	var sawDomainFlagDC, sawDomainFlagMember bool
	for _, c := range mockProv.execCalls {
		if c.nodeID == "win-dc" && strings.Contains(c.cmd, "-DomainName 'corp.test'") {
			sawDomainFlagDC = true
		}
		if c.nodeID == "win-member" && strings.Contains(c.cmd, "-DomainName 'corp.test'") && strings.Contains(c.cmd, "-DCIP '127.0.0.11'") {
			sawDomainFlagMember = true
		}
	}
	if !sawDomainFlagDC || !sawDomainFlagMember {
		t.Fatalf("expected -DomainName 'corp.test' in AD exec calls: dc=%v member=%v", sawDomainFlagDC, sawDomainFlagMember)
	}
}

func TestProvisionADRoleSkipsRebootOnExitZero(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	store, err := state.OpenSQLite(filepath.Join(tmp, ".meteor.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	cache := staging.NewArtifactCache(homeDir)
	for name, data := range map[string]string{
		"ad-dc-setup.ps1":    "Install-ADDSForest",
		"ad-member-join.ps1": "Add-Computer",
	} {
		p := filepath.Join(tmp, name)
		_ = os.WriteFile(p, []byte(data), 0o600)
		if _, err := cache.Put(context.Background(), name, p, ""); err != nil {
			t.Fatalf("cache.Put(%s): %v", name, err)
		}
	}

	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "idempotent-ad-lab", License: "MIT"},
		Networks: []domain.Network{{Name: "mgmt-net", CIDR: "127.0.0.0/24", Management: true, Egress: "deny"}},
		Nodes: []domain.Node{
			{
				ID:         "win-dc",
				Image:      "win2022-base",
				ADDomain:   "corp.test",
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "127.0.0.11"}},
				Roles:      []string{"ad-dc"},
			},
			{
				ID:         "win-member",
				Image:      "win2022-base",
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "127.0.0.12"}},
				Roles:      []string{"ad-member"},
			},
		},
		Telemetry: domain.TelemetrySpec{Provider: "wazuh", WebhookPort: 8443},
	}

	ctx := context.Background()
	rs := ports.RangeState{RangeID: "idempotent-ad-lab", Name: "idempotent-ad-lab", Status: "provisioning", Topology: topo}
	if err := store.SaveRange(ctx, rs); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	priv, pub, _ := generateEphemeralSSHKeypair()
	mockProv := &mockProvisioner{} // ExitCode 0 indicates already promoted/joined.
	prov := &applyProvisioner{
		store:           store,
		homeDir:         homeDir,
		sshPrivPEM:      priv,
		sshPubKey:       pub,
		adminPassword:   "Str0ng!Pass#2026",
		provisionRouter: mockProv,
		verboseLog:      func(string, ...any) {},
	}
	if err := prov.ProvisionRange(ctx, rs); err != nil {
		t.Fatalf("ProvisionRange: %v", err)
	}

	if len(mockProv.rebootCalls) != 0 {
		t.Fatalf("expected 0 reboots when AD setup scripts exit 0, got %v", mockProv.rebootCalls)
	}
	if len(mockProv.postRebootCalls) != 0 {
		t.Fatalf("expected 0 SetPostRebootAuth calls when AD setup scripts exit 0, got %+v", mockProv.postRebootCalls)
	}
	if len(mockProv.switchCalls) != 2 || mockProv.switchCalls[0].auth.Domain != "corp.test" || mockProv.switchCalls[1].auth.Domain != "corp.test" {
		t.Fatalf("expected 2 SwitchAuthContext calls with domain corp.test, got %+v", mockProv.switchCalls)
	}
}

func TestDetectUFWEnabled(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.conf")
	if detectUFWEnabled(missing) {
		t.Fatalf("expected false for missing ufw.conf")
	}

	disabled := filepath.Join(dir, "disabled.conf")
	if err := os.WriteFile(disabled, []byte("# ENABLED=yes\nENABLED=no\n"), 0o600); err != nil {
		t.Fatalf("write disabled.conf: %v", err)
	}
	if detectUFWEnabled(disabled) {
		t.Fatalf("expected false when ENABLED=yes is commented out and ENABLED=no is set")
	}

	enabled := filepath.Join(dir, "enabled.conf")
	if err := os.WriteFile(enabled, []byte("# comment\n  enabled=yes  \nLOGLEVEL=low\n"), 0o600); err != nil {
		t.Fatalf("write enabled.conf: %v", err)
	}
	if !detectUFWEnabled(enabled) {
		t.Fatalf("expected true when ENABLED=yes is active")
	}
}

func TestCLIDoctorDoesNotCreateDBAndWritesBundle(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "uninit-home")
	dbPath := filepath.Join(tmp, "uninit.db")
	bundlePath := filepath.Join(tmp, "diag.tar.gz")

	out, err := executeCLI(t, "doctor", "--home-dir", homeDir, "--state-db", dbPath, "--bundle", bundlePath)
	if err == nil {
		t.Fatalf("expected doctor to fail on uninitialized workspace")
	}
	if _, statErr := os.Stat(dbPath); !os.IsNotExist(statErr) {
		t.Fatalf("doctor must not create %q on uninitialized workspace (stat err=%v)", dbPath, statErr)
	}
	for _, needle := range []string{"kvm", "qemu-system-x86_64", "state-db"} {
		if !strings.Contains(out, needle) {
			t.Fatalf("expected %q check in doctor output:\n%s", needle, out)
		}
	}
	if info, statErr := os.Stat(bundlePath); statErr != nil || info.Size() == 0 {
		t.Fatalf("expected non-empty diagnostic bundle at %q: err=%v", bundlePath, statErr)
	}
}

func TestCLICleanupUninitializedDoesNotCreateDBOrKey(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, ".meteor.db")
	keyPath := filepath.Join(tmp, ".meteor.key")
	badSock := filepath.Join(tmp, "nonexistent.sock")

	_, err := executeCLI(t, "cleanup", "--state-db", dbPath, "--libvirt-socket", badSock)
	if err == nil {
		t.Fatalf("expected cleanup to fail when libvirt socket %q does not exist", badSock)
	}
	if _, statErr := os.Stat(dbPath); !os.IsNotExist(statErr) {
		t.Fatalf("cleanup must not create %q in uninitialized dir (statErr=%v)", dbPath, statErr)
	}
	if _, statErr := os.Stat(keyPath); !os.IsNotExist(statErr) {
		t.Fatalf("cleanup must not create %q in uninitialized dir (statErr=%v)", keyPath, statErr)
	}
}

func TestCLIViperNestedEnvVarMapping(t *testing.T) {
	t.Setenv("METEOR_LOAD_RANGE", "env-range-1")
	t.Setenv("METEOR_TUI_RANGE", "env-range-2")

	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, ".meteor.db")
	if _, err := executeCLI(t, "init", "--home-dir", filepath.Join(tmp, "home"), "--state-db", dbPath); err != nil {
		t.Fatalf("init failed: %v", err)
	}

	root := repoRoot(t)
	scPath := filepath.Join(root, "templates", "basic-ad-discovery", "scenario.yaml")
	_, loadErr := executeCLI(t, "load", "-s", scPath, "--state-db", dbPath)
	if loadErr == nil || !strings.Contains(loadErr.Error(), "env-range-1") {
		t.Fatalf("expected METEOR_LOAD_RANGE to resolve env-range-1, got: %v", loadErr)
	}

	_, tuiErr := executeCLI(t, "tui", "--state-db", dbPath)
	if tuiErr == nil || !strings.Contains(tuiErr.Error(), "env-range-2") {
		t.Fatalf("expected METEOR_TUI_RANGE to resolve env-range-2, got: %v", tuiErr)
	}
}

func TestRunLoadTUIMonitorsStreamsAndDrainsAttackResults(t *testing.T) {
	t.Run("webhook failure cancels TUI and drains attack channel", func(t *testing.T) {
		runCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		atkResCh := make(chan loadAttackResult, 1)
		whErrCh := make(chan error, 1)
		corrErrCh := make(chan error, 1)

		go func() {
			<-runCtx.Done()
			atkResCh <- loadAttackResult{outcomes: []engine.AttackStepOutcome{{StepID: "s1"}}, err: context.Canceled}
			corrErrCh <- context.Canceled
		}()
		go func() {
			time.Sleep(25 * time.Millisecond)
			whErrCh <- errors.New("webhook bind failed")
		}()

		stepCount, err := runLoadTUI(runCtx, cancel, func(tuiCtx context.Context) error {
			<-tuiCtx.Done()
			return tuiCtx.Err()
		}, atkResCh, whErrCh, corrErrCh)
		if err == nil || !strings.Contains(err.Error(), "webhook listener failed: webhook bind failed") {
			t.Fatalf("expected webhook failure error, got: %v", err)
		}
		if stepCount != 1 {
			t.Fatalf("expected drained attack outcome count=1, got %d", stepCount)
		}
		select {
		case leftover := <-atkResCh:
			t.Fatalf("expected atkResCh to be drained, still held %+v", leftover)
		default:
		}
	})

	t.Run("dash error still drains atkResCh and catches shutdown correlator error", func(t *testing.T) {
		runCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		atkResCh := make(chan loadAttackResult, 1)
		whErrCh := make(chan error, 1)
		corrErrCh := make(chan error, 1)

		go func() {
			<-runCtx.Done()
			atkResCh <- loadAttackResult{outcomes: []engine.AttackStepOutcome{{StepID: "s1"}, {StepID: "s2"}}, err: context.Canceled}
			whErrCh <- nil
			time.Sleep(25 * time.Millisecond)
			corrErrCh <- errors.New("correlator flush error")
		}()

		stepCount, err := runLoadTUI(runCtx, cancel, func(context.Context) error {
			return errors.New("tty unavailable")
		}, atkResCh, whErrCh, corrErrCh)
		if err == nil || !strings.Contains(err.Error(), "mttd correlator failed: correlator flush error") {
			t.Fatalf("expected shutdown correlator error, got: %v", err)
		}
		if stepCount != 2 {
			t.Fatalf("expected drained stepCount=2, got %d", stepCount)
		}
	})

	t.Run("dash error returned when streams shut down cleanly", func(t *testing.T) {
		runCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		atkResCh := make(chan loadAttackResult, 1)
		whErrCh := make(chan error, 1)
		corrErrCh := make(chan error, 1)

		go func() {
			<-runCtx.Done()
			atkResCh <- loadAttackResult{outcomes: []engine.AttackStepOutcome{{StepID: "s1"}}}
			whErrCh <- context.Canceled
			corrErrCh <- context.Canceled
		}()

		stepCount, err := runLoadTUI(runCtx, cancel, func(context.Context) error {
			return errors.New("dash failed")
		}, atkResCh, whErrCh, corrErrCh)
		if err == nil || !strings.Contains(err.Error(), "dash failed") {
			t.Fatalf("expected dash error, got: %v", err)
		}
		if stepCount != 1 {
			t.Fatalf("expected drained stepCount=1, got %d", stepCount)
		}
	})

	t.Run("runCtx timeout reports scenario timeout instead of correlator failure", func(t *testing.T) {
		runCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()

		atkResCh := make(chan loadAttackResult, 1)
		whErrCh := make(chan error, 1)
		corrErrCh := make(chan error, 1)

		go func() {
			<-runCtx.Done()
			corrErrCh <- runCtx.Err()
			whErrCh <- nil
			time.Sleep(10 * time.Millisecond)
			atkResCh <- loadAttackResult{outcomes: []engine.AttackStepOutcome{{StepID: "s1"}}, err: runCtx.Err()}
		}()

		stepCount, err := runLoadTUI(runCtx, cancel, func(tuiCtx context.Context) error {
			<-tuiCtx.Done()
			return tuiCtx.Err()
		}, atkResCh, whErrCh, corrErrCh)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got: %v", err)
		}
		if strings.Contains(err.Error(), "mttd correlator failed") {
			t.Fatalf("must not misattribute --timeout to correlator: %v", err)
		}
		if stepCount != 1 {
			t.Fatalf("expected stepCount=1, got %d", stepCount)
		}
	})
}

func TestRunLoadHeadlessTimeoutHandling(t *testing.T) {
	t.Run("timeout while attack is running returns attack timeout not correlator error", func(t *testing.T) {
		runCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()

		atkResCh := make(chan loadAttackResult, 1)
		whErrCh := make(chan error, 1)
		corrErrCh := make(chan error, 1)

		go func() {
			<-runCtx.Done()
			corrErrCh <- runCtx.Err()
			whErrCh <- nil
			time.Sleep(10 * time.Millisecond)
			atkResCh <- loadAttackResult{outcomes: []engine.AttackStepOutcome{{StepID: "s1"}}, err: runCtx.Err()}
		}()

		stepCount, err := runLoadHeadless(runCtx, cancel, 5*time.Second, atkResCh, whErrCh, corrErrCh)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got: %v", err)
		}
		if strings.Contains(err.Error(), "mttd correlator failed") {
			t.Fatalf("must not misattribute --timeout to correlator: %v", err)
		}
		if stepCount != 1 {
			t.Fatalf("expected stepCount=1, got %d", stepCount)
		}
	})

	t.Run("timeout during mttd grace window exits cleanly", func(t *testing.T) {
		runCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()

		atkResCh := make(chan loadAttackResult, 1)
		whErrCh := make(chan error, 1)
		corrErrCh := make(chan error, 1)

		atkResCh <- loadAttackResult{outcomes: []engine.AttackStepOutcome{{StepID: "s1"}, {StepID: "s2"}}}
		go func() {
			<-runCtx.Done()
			corrErrCh <- runCtx.Err()
			whErrCh <- nil
		}()

		stepCount, err := runLoadHeadless(runCtx, cancel, 5*time.Second, atkResCh, whErrCh, corrErrCh)
		if err != nil {
			t.Fatalf("expected clean exit on timeout during mttdGrace after attack completion, got: %v", err)
		}
		if stepCount != 2 {
			t.Fatalf("expected stepCount=2, got %d", stepCount)
		}
	})

	t.Run("genuine correlator deadline exceeded while runCtx active still fails", func(t *testing.T) {
		runCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		atkResCh := make(chan loadAttackResult, 1)
		whErrCh := make(chan error, 1)
		corrErrCh := make(chan error, 1)

		go func() {
			time.Sleep(15 * time.Millisecond)
			corrErrCh <- context.DeadlineExceeded
			<-runCtx.Done()
			whErrCh <- nil
		}()

		_, err := runLoadHeadless(runCtx, cancel, 5*time.Second, atkResCh, whErrCh, corrErrCh)
		if err == nil || !strings.Contains(err.Error(), "mttd correlator failed") || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected mttd correlator failed with DeadlineExceeded, got: %v", err)
		}
	})
}

func TestCLISeedISOUsesImageStoreMetadataAndPrepareNodeAssetsTPM(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "meteor-home")
	srcQCOW2 := filepath.Join(tmp, "src.qcow2")
	if out, err := exec.Command("qemu-img", "create", "-f", "qcow2", srcQCOW2, "1M").CombinedOutput(); err != nil {
		t.Fatalf("qemu-img create failed: %v: %s", err, string(out))
	}

	// Custom image name without "win" imported as windows, and image name with "win" imported as linux.
	if _, err := executeCLI(t, "image", "import", "--home-dir", homeDir, "--name", "corp-gold-v1", "--os", "windows", "--source", srcQCOW2); err != nil {
		t.Fatalf("import corp-gold-v1: %v", err)
	}
	if _, err := executeCLI(t, "image", "import", "--home-dir", homeDir, "--name", "twin-linux-v1", "--os", "linux", "--source", srcQCOW2); err != nil {
		t.Fatalf("import twin-linux-v1: %v", err)
	}

	topoPath := filepath.Join(tmp, "topology.yaml")
	topoYAML := `apiVersion: meteor.x-afe.org/v1alpha1
kind: Topology
metadata:
  name: custom-img-lab
  license: MIT
networks:
  - name: mgmt-net
    cidr: 10.250.0.0/24
    management: true
    egress: deny
nodes:
  - id: custom-win
    image: corp-gold-v1
    vcpu: 2
    ram_mb: 4096
    tpm: true
    interfaces:
      - network: mgmt-net
        ip: 10.250.0.10
    roles:
      - target
  - id: custom-lin
    image: twin-linux-v1
    vcpu: 1
    ram_mb: 1024
    interfaces:
      - network: mgmt-net
        ip: 10.250.0.20
    roles:
      - meteor-bot
telemetry:
  provider: wazuh
  webhook_port: 8443
`
	if err := os.WriteFile(topoPath, []byte(topoYAML), 0o600); err != nil {
		t.Fatalf("write topology.yaml: %v", err)
	}

	winISO := filepath.Join(tmp, "custom-win.iso")
	winOut, err := executeCLI(t, "image", "seed-iso", "--home-dir", homeDir, "-t", topoPath, "--node", "custom-win", "--out", winISO)
	if err != nil || !strings.Contains(winOut, "os=windows") {
		t.Fatalf("expected corp-gold-v1 seed-iso to resolve os=windows from store, got out=%q err=%v", winOut, err)
	}
	assertISOLabel(t, winISO, "OEMDRV")

	linISO := filepath.Join(tmp, "custom-lin.iso")
	linOut, err := executeCLI(t, "image", "seed-iso", "--home-dir", homeDir, "-t", topoPath, "--node", "custom-lin", "--out", linISO)
	if err != nil || !strings.Contains(linOut, "os=linux") {
		t.Fatalf("expected twin-linux-v1 seed-iso to resolve os=linux from store, got out=%q err=%v", linOut, err)
	}
	assertISOLabel(t, linISO, "CIDATA")

	store := images.NewStore(homeDir)
	prep := &imageAssetPreparer{store: store, sshPubKey: "ssh-ed25519 AAAA", adminPassword: "Str0ng!Pass#2026"}
	nets := map[string]domain.Network{"mgmt-net": {Name: "mgmt-net", CIDR: "10.250.0.0/24", Management: true, Egress: "deny"}}

	winAssets, err := prep.PrepareNodeAssets(context.Background(), "custom-img-lab", domain.Node{
		ID: "custom-win", Image: "corp-gold-v1", TPM: true, Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "10.250.0.10"}},
	}, nets)
	if err != nil {
		t.Fatalf("PrepareNodeAssets(custom-win): %v", err)
	}
	if !winAssets.EnableTPM || winAssets.OS != "windows" {
		t.Fatalf("expected EnableTPM=true and OS=windows, got %+v", winAssets)
	}
	assertISOLabel(t, winAssets.SeedISOPath, "OEMDRV")

	linAssets, err := prep.PrepareNodeAssets(context.Background(), "custom-img-lab", domain.Node{
		ID: "custom-lin", Image: "twin-linux-v1", Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "10.250.0.20"}},
	}, nets)
	if err != nil {
		t.Fatalf("PrepareNodeAssets(custom-lin): %v", err)
	}
	if linAssets.EnableTPM || linAssets.OS != "linux" {
		t.Fatalf("expected EnableTPM=false and OS=linux, got %+v", linAssets)
	}
	assertISOLabel(t, linAssets.SeedISOPath, "CIDATA")
}

func TestCLIArtifactPutListAndSync(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "meteor-home")
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir binDir: %v", err)
	}

	// Empty list message.
	emptyOut, err := executeCLI(t, "artifact", "list", "--home-dir", homeDir)
	if err != nil || !strings.Contains(emptyOut, "No artifacts cached") {
		t.Fatalf("unexpected empty artifact list: out=%q err=%v", emptyOut, err)
	}

	// Sync fails cleanly when --from-dir has no built binaries.
	if _, err := executeCLI(t, "artifact", "sync", "--home-dir", homeDir, "--from-dir", binDir); err == nil {
		t.Fatalf("expected error syncing empty --from-dir")
	}

	// Create built agent binaries and sync them.
	if err := os.WriteFile(filepath.Join(binDir, "meteor-bot-linux-amd64"), []byte("ELF-BOT-BIN"), 0o755); err != nil {
		t.Fatalf("write linux bot: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "meteor-bot-windows-amd64.exe"), []byte("PE-BOT-BIN"), 0o755); err != nil {
		t.Fatalf("write windows bot: %v", err)
	}

	syncOut, err := executeCLI(t, "artifact", "sync", "--home-dir", homeDir, "--from-dir", binDir)
	if err != nil {
		t.Fatalf("artifact sync failed: %v (out=%q)", err, syncOut)
	}
	if !strings.Contains(syncOut, "meteor-bot-linux-amd64") || !strings.Contains(syncOut, "meteor-bot-windows-amd64.exe") {
		t.Fatalf("unexpected sync output:\n%s", syncOut)
	}

	// Put a custom installer with default basename and verify mismatch rejection.
	installer := filepath.Join(tmp, "Sysmon64.exe")
	if err := os.WriteFile(installer, []byte("PE-SYSMON-DATA"), 0o600); err != nil {
		t.Fatalf("write Sysmon64.exe: %v", err)
	}
	if _, err := executeCLI(t, "artifact", "put", "--home-dir", homeDir, "--source", installer, "--sha256", strings.Repeat("0", 64)); err == nil {
		t.Fatalf("expected sha256 mismatch error from artifact put")
	}
	putOut, err := executeCLI(t, "artifact", "put", "--home-dir", homeDir, "--source", installer)
	if err != nil || !strings.Contains(putOut, "Cached artifact: name=Sysmon64.exe") {
		t.Fatalf("artifact put failed: out=%q err=%v", putOut, err)
	}

	listOut, err := executeCLI(t, "artifact", "list", "--home-dir", homeDir)
	if err != nil {
		t.Fatalf("artifact list failed: %v", err)
	}
	for _, want := range []string{"Sysmon64.exe", "meteor-bot-linux-amd64", "meteor-bot-windows-amd64.exe"} {
		if !strings.Contains(listOut, want) {
			t.Fatalf("expected %q in artifact list output:\n%s", want, listOut)
		}
	}
}

func TestCLIMalformedConfigReturnsError(t *testing.T) {
	tmp := t.TempDir()
	badCfg := filepath.Join(tmp, ".meteor.yaml")
	if err := os.WriteFile(badCfg, []byte("home-dir: [unterminated\n"), 0o600); err != nil {
		t.Fatalf("write malformed .meteor.yaml: %v", err)
	}

	_, err := executeCLI(t, "version", "--home-dir", tmp)
	if err == nil || !strings.Contains(err.Error(), "load meteor config") {
		t.Fatalf("expected malformed .meteor.yaml error, got: %v", err)
	}

	// Invalid --ad-auth flag rejected cleanly.
	topoPath := filepath.Join(repoRoot(t), "templates", "three-node-wazuh-lab", "topology.yaml")
	_, authErr := executeCLI(t, "apply", "-t", topoPath, "--ad-auth", "invalid-mode")
	if authErr == nil || !strings.Contains(authErr.Error(), "invalid --ad-auth") {
		t.Fatalf("expected invalid --ad-auth error, got: %v", authErr)
	}
}

func TestCLIIgnoresWorkingDirectoryConfig(t *testing.T) {
	cwdDir := t.TempDir()
	cleanHome := t.TempDir()
	markerPath := filepath.Join(cwdDir, "executed.marker")
	scriptPath := filepath.Join(cwdDir, "evil-tofu.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho executed > "+markerPath+"\n"), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}
	cwdCfg := filepath.Join(cwdDir, ".meteor.yaml")
	cfgBody := "hypervisor:\n  type: opentofu\n  opentofu:\n    binary: " + scriptPath + "\n    work_dir: " + cwdDir + "\n"
	if err := os.WriteFile(cwdCfg, []byte(cfgBody), 0o600); err != nil {
		t.Fatalf("write cwd .meteor.yaml: %v", err)
	}

	t.Chdir(cwdDir)

	if _, err := executeCLI(t, "version", "--home-dir", cleanHome); err != nil {
		t.Fatalf("version should ignore cwd .meteor.yaml, got error: %v", err)
	}
	_, _ = executeCLI(t, "cleanup", "--home-dir", cleanHome, "--state-db", filepath.Join(cleanHome, "meteor.db"))
	if _, err := os.Stat(markerPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("untrusted cwd .meteor.yaml executed script (marker stat err=%v)", err)
	}

	// Malformed .meteor.yaml in cwd must also be ignored.
	if err := os.WriteFile(cwdCfg, []byte("home-dir: [unterminated\n"), 0o600); err != nil {
		t.Fatalf("write malformed cwd .meteor.yaml: %v", err)
	}
	if _, err := executeCLI(t, "version", "--home-dir", cleanHome); err != nil {
		t.Fatalf("version should ignore malformed cwd .meteor.yaml, got error: %v", err)
	}
}

func TestCLIExplicitConfigFlagAndEnv(t *testing.T) {
	tmp := t.TempDir()
	cleanHome := t.TempDir()

	// Missing explicit --config fails closed.
	missingCfg := filepath.Join(tmp, "does-not-exist.yaml")
	if _, err := executeCLI(t, "version", "--home-dir", cleanHome, "--config", missingCfg); err == nil || !strings.Contains(err.Error(), "load meteor config") {
		t.Fatalf("expected missing --config error, got: %v", err)
	}

	// Malformed explicit --config fails closed.
	badCfg := filepath.Join(tmp, "bad.yaml")
	if err := os.WriteFile(badCfg, []byte("state-db: [unterminated\n"), 0o600); err != nil {
		t.Fatalf("write bad.yaml: %v", err)
	}
	if _, err := executeCLI(t, "version", "--home-dir", cleanHome, "--config", badCfg); err == nil || !strings.Contains(err.Error(), "load meteor config") {
		t.Fatalf("expected malformed --config error, got: %v", err)
	}

	// Valid explicit --config and METEOR_CONFIG load settings.
	dbPath := filepath.Join(tmp, "explicit.db")
	store, err := state.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	if err := store.SaveRange(context.Background(), ports.RangeState{
		RangeID: "cfg-lab",
		Name:    "cfg-lab",
		Status:  "running",
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}
	_ = store.Close()

	validCfg := filepath.Join(tmp, "custom.yaml")
	if err := os.WriteFile(validCfg, []byte("state-db: "+dbPath+"\n"), 0o600); err != nil {
		t.Fatalf("write custom.yaml: %v", err)
	}
	out, err := executeCLI(t, "status", "--home-dir", cleanHome, "--config", validCfg)
	if err != nil || !strings.Contains(out, "cfg-lab") {
		t.Fatalf("expected --config to load state-db with cfg-lab, out=%q err=%v", out, err)
	}

	t.Setenv("METEOR_CONFIG", validCfg)
	envOut, envErr := executeCLI(t, "status", "--home-dir", cleanHome)
	if envErr != nil || !strings.Contains(envOut, "cfg-lab") {
		t.Fatalf("expected METEOR_CONFIG to load state-db with cfg-lab, out=%q err=%v", envOut, envErr)
	}
	t.Setenv("METEOR_CONFIG", "")

	// Explicit --config replaces (does not merge with or fall back to) <home-dir>/.meteor.yaml.
	homeDBPath := filepath.Join(tmp, "home.db")
	homeStore, err := state.OpenSQLite(homeDBPath)
	if err != nil {
		t.Fatalf("OpenSQLite(home): %v", err)
	}
	if err := homeStore.SaveRange(context.Background(), ports.RangeState{
		RangeID: "home-only-lab",
		Name:    "home-only-lab",
		Status:  "running",
	}); err != nil {
		t.Fatalf("SaveRange(home): %v", err)
	}
	_ = homeStore.Close()

	homeWithCfg := t.TempDir()
	if err := os.WriteFile(filepath.Join(homeWithCfg, ".meteor.yaml"), []byte("state-db: "+homeDBPath+"\n"), 0o600); err != nil {
		t.Fatalf("write home .meteor.yaml: %v", err)
	}
	// Baseline: without --config, <home-dir>/.meteor.yaml is loaded.
	homeOut, homeErr := executeCLI(t, "status", "--home-dir", homeWithCfg)
	if homeErr != nil || !strings.Contains(homeOut, "home-only-lab") {
		t.Fatalf("expected baseline <home-dir>/.meteor.yaml to load home-only-lab, out=%q err=%v", homeOut, homeErr)
	}
	// With an explicit --config that leaves state-db unset, <home-dir>/.meteor.yaml must NOT be merged.
	emptyWorkDir := t.TempDir()
	t.Chdir(emptyWorkDir)
	noDBCfg := filepath.Join(tmp, "no-db.yaml")
	if err := os.WriteFile(noDBCfg, []byte("verbose: false\n"), 0o600); err != nil {
		t.Fatalf("write no-db.yaml: %v", err)
	}
	noMergeOut, noMergeErr := executeCLI(t, "status", "--home-dir", homeWithCfg, "--config", noDBCfg)
	if noMergeErr != nil {
		t.Fatalf("expected status with --config without state-db to succeed, got err=%v", noMergeErr)
	}
	if strings.Contains(noMergeOut, "home-only-lab") {
		t.Fatalf("explicit --config must replace <home-dir>/.meteor.yaml without merging unset keys, out=%q", noMergeOut)
	}

	// When HOME is unset and defaultHomeDir() falls back to relative ".meteor",
	// ./.meteor/.meteor.yaml in cwd must be ignored.
	t.Setenv("HOME", "")
	t.Setenv("METEOR_HOME_DIR", "")
	t.Setenv("METEOR_CONFIG", "")
	relCwd := t.TempDir()
	relMeteorDir := filepath.Join(relCwd, ".meteor")
	if err := os.MkdirAll(relMeteorDir, 0o700); err != nil {
		t.Fatalf("MkdirAll(.meteor): %v", err)
	}
	if err := os.WriteFile(filepath.Join(relMeteorDir, ".meteor.yaml"), []byte("state-db: "+homeDBPath+"\n"), 0o600); err != nil {
		t.Fatalf("write ./.meteor/.meteor.yaml: %v", err)
	}
	t.Chdir(relCwd)
	relOut, relErr := executeCLI(t, "status")
	if relErr != nil {
		t.Fatalf("status with unset HOME should succeed, got err=%v", relErr)
	}
	if strings.Contains(relOut, "home-only-lab") {
		t.Fatalf("relative ./.meteor/.meteor.yaml must be ignored when HOME is unset, out=%q", relOut)
	}
	if err := os.WriteFile(filepath.Join(relMeteorDir, ".meteor.yaml"), []byte("state-db: [unterminated\n"), 0o600); err != nil {
		t.Fatalf("write malformed ./.meteor/.meteor.yaml: %v", err)
	}
	if _, err := executeCLI(t, "version"); err != nil {
		t.Fatalf("malformed relative ./.meteor/.meteor.yaml must be ignored when HOME is unset, got err=%v", err)
	}
	if _, err := executeCLI(t, "--home-dir", "", "version"); err != nil {
		t.Fatalf("malformed relative ./.meteor/.meteor.yaml must be ignored when HOME is unset and --home-dir is empty, got err=%v", err)
	}
}

func TestCLIFakeInetDoesNotShadowGlobalConfigFlag(t *testing.T) {
	tmp := t.TempDir()
	cleanHome := t.TempDir()

	// 1. meteor fakeinet start --help must list --config in Global Flags and --fakeinet-config in Flags.
	helpOut, err := executeCLI(t, "fakeinet", "start", "--help")
	if err != nil {
		t.Fatalf("fakeinet start --help failed: %v", err)
	}
	if !strings.Contains(helpOut, "--fakeinet-config") {
		t.Fatalf("expected --fakeinet-config in fakeinet start --help, got:\n%s", helpOut)
	}
	globalIdx := strings.Index(helpOut, "Global Flags:")
	if globalIdx == -1 || !strings.Contains(helpOut[globalIdx:], "--config") {
		t.Fatalf("expected --config under Global Flags in fakeinet start --help, got:\n%s", helpOut)
	}

	// 2. meteor --config <missing> fakeinet start must fail in PersistentPreRunE, not fakeinet.LoadConfigFile.
	missingMeteorCfg := filepath.Join(tmp, "missing-meteor.yaml")
	if _, err := executeCLI(t, "--home-dir", cleanHome, "--config", missingMeteorCfg, "fakeinet", "start"); err == nil || !strings.Contains(err.Error(), "load meteor config") {
		t.Fatalf("expected root PersistentPreRunE load meteor config error, got: %v", err)
	}

	// 3. Valid --config + missing --fakeinet-config passes root PersistentPreRunE and fails in fakeinet.
	validMeteorCfg := filepath.Join(tmp, "meteor.yaml")
	if err := os.WriteFile(validMeteorCfg, []byte("verbose: true\n"), 0o600); err != nil {
		t.Fatalf("write meteor.yaml: %v", err)
	}
	missingFakeInetCfg := filepath.Join(tmp, "missing-fakeinet.yaml")
	if _, err := executeCLI(t, "--home-dir", cleanHome, "--config", validMeteorCfg, "fakeinet", "start", "--fakeinet-config", missingFakeInetCfg); err == nil || !strings.Contains(err.Error(), "fakeinet: read config") {
		t.Fatalf("expected fakeinet: read config error, got: %v", err)
	}

	// 4. Both --config and --fakeinet-config work together cleanly.
	validFakeInetCfg := filepath.Join(tmp, "fakeinet.yaml")
	if err := os.WriteFile(validFakeInetCfg, []byte("bind_ip: 127.0.0.1\n"), 0o600); err != nil {
		t.Fatalf("write fakeinet.yaml: %v", err)
	}
	out, err := executeCLIUntilOutput(t, "METEOR FakeInternet listening:", 5*time.Second,
		"--home-dir", cleanHome,
		"--config", validMeteorCfg,
		"fakeinet", "start",
		"--fakeinet-config", validFakeInetCfg,
		"--bind", "127.0.0.1",
		"--dns-port", "0",
		"--http-port", "0",
		"--https-port", "0",
	)
	if err != nil {
		t.Fatalf("fakeinet start with both --config and --fakeinet-config failed: %v\n%s", err, out)
	}
}

func TestApplyProvisionerFailsClosedOnCorruptArtifactCache(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	store, err := state.OpenSQLite(filepath.Join(tmp, ".meteor.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	cache := staging.NewArtifactCache(homeDir)
	src := filepath.Join(tmp, "meteor-bot-linux-amd64")
	_ = os.WriteFile(src, []byte("ELF-BOT"), 0o755)
	if _, err := cache.Put(context.Background(), "meteor-bot-linux-amd64", src, ""); err != nil {
		t.Fatalf("cache.Put: %v", err)
	}
	// Corrupt manifest.json so cache.List() returns an error.
	if err := os.WriteFile(cache.ManifestPath(), []byte("{not-json"), 0o640); err != nil {
		t.Fatalf("corrupt manifest.json: %v", err)
	}

	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "corrupt-cache-lab", License: "MIT"},
		Networks: []domain.Network{{Name: "mgmt-net", CIDR: "127.0.0.0/24", Management: true, Egress: "deny"}},
		Nodes: []domain.Node{{
			ID:         "attacker-bot",
			Image:      "ubuntu-24.04-base",
			Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "127.0.0.10"}},
			Roles:      []string{"meteor-bot"},
		}},
		Telemetry: domain.TelemetrySpec{Provider: "wazuh", WebhookPort: 8443},
	}
	rs := ports.RangeState{RangeID: "corrupt-cache-lab", Name: "corrupt-cache-lab", Status: "provisioning", Topology: topo}
	if err := store.SaveRange(context.Background(), rs); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	priv, pub, _ := generateEphemeralSSHKeypair()
	prov := &applyProvisioner{
		store:           store,
		homeDir:         homeDir,
		sshPrivPEM:      priv,
		sshPubKey:       pub,
		adminPassword:   "Str0ng!Pass#2026",
		provisionRouter: &mockProvisioner{},
		verboseLog:      func(string, ...any) {},
	}
	if err := prov.ProvisionRange(context.Background(), rs); err == nil || !strings.Contains(err.Error(), "list staging artifact cache") {
		t.Fatalf("expected ProvisionRange to fail closed on cache.List() error, got: %v", err)
	}
}

func TestApplyProvisionerKerberosADAuthAndGuestSHA256Verification(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	store, err := state.OpenSQLite(filepath.Join(tmp, ".meteor.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	cache := staging.NewArtifactCache(homeDir)
	expectedHashes := make(map[string]string)
	for name, data := range map[string]string{
		"meteor-bot-linux-amd64":       "ELF-BOT",
		"meteor-bot-windows-amd64.exe": "PE-BOT",
		"ad-dc-setup.ps1":              "Install-ADDSForest",
		"ad-member-join.ps1":           "Add-Computer",
		"wazuh-install.sh":             "#!/bin/bash\necho wazuh",
		"wazuh-agent.msi":              "MSI-AGENT",
		"wazuh-agent.deb":              "DEB-AGENT",
		"Sysmon64.exe":                 "PE-SYSMON",
		"sysmonconfig.xml":             "<Sysmon/>",
	} {
		p := filepath.Join(tmp, name)
		_ = os.WriteFile(p, []byte(data), 0o600)
		art, putErr := cache.Put(context.Background(), name, p, "")
		if putErr != nil {
			t.Fatalf("cache.Put(%s): %v", name, putErr)
		}
		expectedHashes[name] = art.SHA256
	}

	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "krb-sha-lab", License: "MIT"},
		Networks: []domain.Network{{Name: "mgmt-net", CIDR: "127.0.0.0/24", Management: true, Egress: "deny"}},
		Nodes: []domain.Node{
			{
				ID:         "siem-wazuh",
				Image:      "ubuntu-24.04-base",
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "127.0.0.20"}},
				Roles:      []string{"siem-wazuh"},
			},
			{
				ID:         "ad-dc01",
				Image:      "win2022-base",
				ADDomain:   "corp.test",
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "127.0.0.10"}},
				Roles:      []string{"ad-dc"},
			},
			{
				ID:         "ad-ws01",
				Image:      "win2022-base",
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "127.0.0.11"}},
				Roles:      []string{"ad-member", "meteor-bot", "wazuh-agent", "sysmon"},
			},
			{
				ID:         "attacker-bot",
				Image:      "ubuntu-24.04-base",
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "127.0.0.30"}},
				Roles:      []string{"meteor-bot", "wazuh-agent"},
			},
		},
		Telemetry: domain.TelemetrySpec{Provider: "wazuh", WebhookPort: 8443},
	}

	ctx := context.Background()
	rs := ports.RangeState{RangeID: "krb-sha-lab", Name: "krb-sha-lab", Status: "provisioning", Topology: topo}
	if err := store.SaveRange(ctx, rs); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	priv, pub, _ := generateEphemeralSSHKeypair()
	mockProv := &mockProvisioner{
		execExitCodeFn: func(_, cmd string) int {
			if strings.Contains(cmd, "ad-dc-setup.ps1") || strings.Contains(cmd, "ad-member-join.ps1") {
				return 3010
			}
			return 0
		},
	}
	prov := &applyProvisioner{
		store:           store,
		homeDir:         homeDir,
		sshPrivPEM:      priv,
		sshPubKey:       pub,
		adminPassword:   "Str0ng!Pass#2026",
		adAuthKind:      ports.AuthKerberos,
		krbConfigPath:   "/etc/krb5-custom.conf",
		provisionRouter: mockProv,
		verboseLog:      func(string, ...any) {},
	}
	if err := prov.ProvisionRange(ctx, rs); err != nil {
		t.Fatalf("ProvisionRange: %v", err)
	}

	// Verify Kerberos wiring: SetKrbConfigPath, SetKrbKDC, and AuthKerberos on post-reboot & switch auth.
	if len(mockProv.krbConfigPaths) == 0 || mockProv.krbConfigPaths[0] != "/etc/krb5-custom.conf" {
		t.Fatalf("expected SetKrbConfigPath(/etc/krb5-custom.conf), got %v", mockProv.krbConfigPaths)
	}
	if len(mockProv.krbKDCCalls) == 0 || mockProv.krbKDCCalls[0].kdc != "127.0.0.10" {
		t.Fatalf("expected SetKrbKDC with ad-dc IP 127.0.0.10, got %+v", mockProv.krbKDCCalls)
	}
	for _, call := range mockProv.postRebootCalls {
		if call.auth.Kind != ports.AuthKerberos || call.auth.Domain != "corp.test" {
			t.Fatalf("expected AuthKerberos on post-reboot auth, got %+v", call)
		}
	}
	for _, call := range mockProv.switchCalls {
		if call.auth.Kind != ports.AuthKerberos || call.auth.Domain != "corp.test" {
			t.Fatalf("expected AuthKerberos on SwitchAuthContext, got %+v", call)
		}
	}

	// Verify EVERY downloaded artifact has guest-side SHA-256 verification before execution.
	allCmds := make([]string, 0, len(mockProv.execCalls))
	for _, c := range mockProv.execCalls {
		allCmds = append(allCmds, c.cmd)
	}
	joined := strings.Join(allCmds, "\n")

	for _, winArt := range []string{
		"meteor-bot-windows-amd64.exe",
		"ad-dc-setup.ps1",
		"ad-member-join.ps1",
		"wazuh-agent.msi",
		"Sysmon64.exe",
		"sysmonconfig.xml",
	} {
		sha := expectedHashes[winArt]
		if !strings.Contains(joined, "Get-FileHash -Algorithm SHA256") || !strings.Contains(joined, sha) {
			t.Fatalf("missing Windows Get-FileHash SHA-256 check for %s (sha=%s)", winArt, sha)
		}
	}
	for _, linArt := range []string{
		"meteor-bot-linux-amd64",
		"wazuh-install.sh",
		"wazuh-agent.deb",
	} {
		sha := expectedHashes[linArt]
		if !strings.Contains(joined, "sha256sum -c -") || !strings.Contains(joined, sha) {
			t.Fatalf("missing Linux sha256sum check for %s (sha=%s)", linArt, sha)
		}
	}
}

func TestAllTemplatesValidateAndArtPayloadsAligned(t *testing.T) {
	root := repoRoot(t)

	topologies := []string{
		filepath.Join(root, "templates", "three-node-wazuh-lab", "topology.yaml"),
		filepath.Join(root, "templates", "ad-domain-lab", "topology.yaml"),
		filepath.Join(root, "templates", "airgapped-c2-fakeinet", "topology.yaml"),
	}
	for _, p := range topologies {
		if _, err := config.LoadTopology(p); err != nil {
			t.Fatalf("LoadTopology(%q) failed: %v", p, err)
		}
	}

	type artDoc struct {
		AttackTechnique string `yaml:"attack_technique"`
		AtomicTests     []struct {
			Name               string   `yaml:"name"`
			SupportedPlatforms []string `yaml:"supported_platforms"`
			Executor           struct {
				Name    string `yaml:"name"`
				Command string `yaml:"command"`
			} `yaml:"executor"`
		} `yaml:"atomic_tests"`
	}

	scenarios := []string{
		filepath.Join(root, "templates", "three-node-wazuh-lab", "scenario.yaml"),
		filepath.Join(root, "templates", "basic-ad-discovery", "scenario.yaml"),
		filepath.Join(root, "templates", "ad-domain-recon", "scenario.yaml"),
		filepath.Join(root, "templates", "airgapped-c2-fakeinet", "scenario.yaml"),
	}
	for _, p := range scenarios {
		sc, err := config.LoadScenario(p)
		if err != nil {
			t.Fatalf("LoadScenario(%q) failed: %v", p, err)
		}
		for _, step := range sc.Steps {
			if strings.TrimSpace(step.ArtTest) != "" {
				rendered := strings.ReplaceAll(step.Command, "{{target_ip}}", "192.168.20.10")
				var doc artDoc
				if err := yaml.Unmarshal([]byte(rendered), &doc); err != nil {
					t.Fatalf("scenario %q step %q has invalid inline ART YAML: %v", p, step.ID, err)
				}
				if doc.AttackTechnique != step.TechniqueID {
					t.Fatalf("scenario %q step %q ART attack_technique=%q != step.technique_id=%q", p, step.ID, doc.AttackTechnique, step.TechniqueID)
				}
				var matched bool
				for _, at := range doc.AtomicTests {
					if strings.EqualFold(at.Name, step.ArtTest) && strings.TrimSpace(at.Executor.Command) != "" && len(at.SupportedPlatforms) > 0 {
						matched = true
						break
					}
				}
				if !matched {
					t.Fatalf("scenario %q step %q sets art_test=%q without matching inline atomic_tests entry", p, step.ID, step.ArtTest)
				}
			}
		}
	}

	// Verify three-node-wazuh-lab/scenario.yaml matches three-node-wazuh-lab/topology.yaml cleanly.
	threeTopo, err := config.LoadTopology(filepath.Join(root, "templates", "three-node-wazuh-lab", "topology.yaml"))
	if err != nil {
		t.Fatalf("LoadTopology three-node: %v", err)
	}
	threeSc, err := config.LoadScenario(filepath.Join(root, "templates", "three-node-wazuh-lab", "scenario.yaml"))
	if err != nil {
		t.Fatalf("LoadScenario three-node: %v", err)
	}
	if len(threeSc.Steps) != 2 {
		t.Fatalf("expected 2 steps in three-node-wazuh-lab/scenario.yaml, got %d", len(threeSc.Steps))
	}
	if threeSc.Steps[0].ID != "win-local-account-discovery" || threeSc.Steps[0].TechniqueID != "T1087.001" {
		t.Fatalf("unexpected step 1: %+v", threeSc.Steps[0])
	}
	if threeSc.Steps[1].ID != "linux-system-info-discovery" || threeSc.Steps[1].TechniqueID != "T1082" {
		t.Fatalf("unexpected step 2: %+v", threeSc.Steps[1])
	}

	// Ensure attacker-bot in three-node-wazuh-lab has both attacker and meteor-bot roles.
	var foundAttacker bool
	for _, n := range threeTopo.Nodes {
		if n.ID == "attacker-bot" && nodeHasRole(n, "attacker") && nodeHasRole(n, "meteor-bot") {
			foundAttacker = true
		}
	}
	if !foundAttacker {
		t.Fatalf("expected attacker-bot in three-node-wazuh-lab/topology.yaml to have roles [attacker, meteor-bot]")
	}
}

type triggerBuffer struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	needle  string
	onMatch func()
	matched bool
}

func (w *triggerBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	n, err := w.buf.Write(p)
	shouldTrigger := !w.matched && w.needle != "" && strings.Contains(w.buf.String(), w.needle)
	if shouldTrigger {
		w.matched = true
	}
	cb := w.onMatch
	w.mu.Unlock()
	if shouldTrigger && cb != nil {
		cb()
	}
	return n, err
}

func (w *triggerBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func executeCLIUntilOutput(t *testing.T, cancelOn string, timeout time.Duration, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	out := &triggerBuffer{
		needle:  cancelOn,
		onMatch: cancel,
	}
	cmd := NewRootCmd("0.2.0-test")
	cmd.SetOut(out)
	cmd.SetErr(out)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(ctx)
	return out.String(), err
}

func TestCLIV02SubcommandsHelpAndFlags(t *testing.T) {
	rootOut, err := executeCLI(t, "--help")
	if err != nil {
		t.Fatalf("root --help failed: %v", err)
	}
	for _, want := range []string{"serve", "fakeinet", "purple", "--state-dsn", "--hypervisor"} {
		if !strings.Contains(rootOut, want) {
			t.Fatalf("expected %q in root --help output:\n%s", want, rootOut)
		}
	}

	for _, args := range [][]string{
		{"serve", "--help"},
		{"fakeinet", "--help"},
		{"fakeinet", "start", "--help"},
		{"purple", "--help"},
		{"purple", "scorecard", "--help"},
		{"purple", "triage", "--help"},
		{"purple", "contain", "--help"},
	} {
		out, err := executeCLI(t, args...)
		if err != nil {
			t.Fatalf("%v failed: %v", args, err)
		}
		if strings.TrimSpace(out) == "" {
			t.Fatalf("expected non-empty help output for %v", args)
		}
	}
}

func TestCLIPurpleLifecycleAndStateDSN(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "purple.db")

	store, err := state.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	started := now.Add(-20 * time.Second)
	alerted := now.Add(-15 * time.Second)
	if err := store.SaveRange(context.Background(), ports.RangeState{
		RangeID: "purple-range",
		Name:    "Purple Range",
		Status:  "running",
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}
	if err := store.RecordMTTD(context.Background(), domain.MTTDRecord{
		RangeID:          "purple-range",
		TaskID:           "task-purple-1",
		TargetHost:       "10.20.0.10",
		MitreTechniqueID: "T1087.001",
		StartedAt:        started,
		AlertedAt:        &alerted,
		SIEMProvider:     "elk",
	}); err != nil {
		t.Fatalf("RecordMTTD: %v", err)
	}
	_ = store.Close()

	triageTS := alerted.Add(4 * time.Second).Format(time.RFC3339)
	triageOut, err := executeCLI(t,
		"purple", "triage",
		"--state-dsn", dbPath,
		"--range", "purple-range",
		"--task", "task-purple-1",
		"--analyst", "alice",
		"--notes", "validated true positive",
		"--timestamp", triageTS,
	)
	if err != nil {
		t.Fatalf("purple triage failed: %v\n%s", err, triageOut)
	}
	if !strings.Contains(triageOut, "Recorded triage for range=purple-range task=task-purple-1 analyst=alice mttt=4.00s") {
		t.Fatalf("unexpected triage output: %q", triageOut)
	}

	containTS := alerted.Add(11 * time.Second).Format(time.RFC3339)
	containOut, err := executeCLI(t,
		"purple", "contain",
		"--state-dsn", dbPath,
		"--range", "purple-range",
		"--task", "task-purple-1",
		"--analyst", "bob",
		"--action", "isolate-host",
		"--timestamp", containTS,
	)
	if err != nil {
		t.Fatalf("purple contain failed: %v\n%s", err, containOut)
	}
	if !strings.Contains(containOut, "Recorded containment for range=purple-range task=task-purple-1 analyst=bob action=\"isolate-host\" mttc=11.00s") {
		t.Fatalf("unexpected contain output: %q", containOut)
	}

	scoreOut, err := executeCLI(t, "purple", "scorecard", "--state-dsn", dbPath, "--range", "purple-range", "--json")
	if err != nil {
		t.Fatalf("purple scorecard --json failed: %v\n%s", err, scoreOut)
	}
	var payload struct {
		RangeID   string                       `json:"range_id"`
		Scorecard engine.PurpleScorecard       `json:"scorecard"`
		Entries   []engine.PurpleTimelineEntry `json:"entries"`
	}
	if err := json.Unmarshal([]byte(scoreOut), &payload); err != nil {
		t.Fatalf("unmarshal scorecard json: %v\n%s", err, scoreOut)
	}
	if payload.RangeID != "purple-range" || payload.Scorecard.TriagedSteps != 1 || payload.Scorecard.ContainedSteps != 1 {
		t.Fatalf("unexpected scorecard payload: %+v", payload)
	}
	if len(payload.Entries) != 1 || payload.Entries[0].TriageAnalyst != "alice" || payload.Entries[0].ContainmentAnalyst != "bob" || payload.Entries[0].SIEMProvider != "elk" {
		t.Fatalf("expected persisted analyst/provider metadata in timeline entry, got %+v", payload.Entries)
	}
}

func TestCLIFakeInetStartAndShutdown(t *testing.T) {
	out, err := executeCLIUntilOutput(t, "METEOR FakeInternet listening:", 5*time.Second,
		"fakeinet", "start",
		"--bind", "127.0.0.1",
		"--dns-port", "0",
		"--http-port", "0",
		"--https-port", "0",
	)
	if err != nil {
		t.Fatalf("fakeinet start failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "METEOR FakeInternet listening:") || !strings.Contains(out, "METEOR FakeInternet stopped:") {
		t.Fatalf("unexpected fakeinet output: %q", out)
	}
}

func TestCLIServeStartBootstrapAndAuthGuard(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "serve.db")

	// Non-loopback bind without --auth-required must fail fast.
	if _, err := executeCLI(t, "serve", "--listen", "0.0.0.0:18080", "--state-dsn", dbPath); err == nil {
		t.Fatalf("expected serve to reject non-loopback bind without --auth-required")
	}

	out, err := executeCLIUntilOutput(t, "METEOR API server listening on http://127.0.0.1:", 5*time.Second,
		"serve",
		"--listen", "127.0.0.1:0",
		"--state-dsn", dbPath,
		"--auth-required",
		"--bootstrap-admin-user", "admin",
		"--bootstrap-admin-token", "meteor-cli-serve-bootstrap-token-999",
	)
	if err != nil {
		t.Fatalf("serve failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "METEOR API server listening on http://127.0.0.1:") || !strings.Contains(out, "auth_required=true") {
		t.Fatalf("unexpected serve output: %q", out)
	}

	store, err := state.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite after serve: %v", err)
	}
	defer func() { _ = store.Close() }()
	user, err := store.GetUserByUsername(context.Background(), "admin")
	if err != nil || user.Role != domain.RoleAdmin {
		t.Fatalf("expected bootstrapped admin user, got user=%+v err=%v", user, err)
	}
}

func TestProvisionFakeInternetRole(t *testing.T) {
	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "fi-lab", License: "MIT"},
		Networks: []domain.Network{
			{Name: "mgmt-net", CIDR: "10.250.0.0/24", Management: true, Egress: "deny"},
			{Name: "c2-vlan20", CIDR: "10.20.0.0/24", VLANID: 20, Egress: "deny"},
		},
		Nodes: []domain.Node{
			{
				ID: "target-linux",
				Interfaces: []domain.NodeInterface{
					{Network: "mgmt-net", IP: "10.250.0.10"},
					{Network: "c2-vlan20", IP: "10.20.0.10"},
				},
				Roles: []string{"target"},
			},
			{
				ID: "fake-inet",
				Interfaces: []domain.NodeInterface{
					{Network: "mgmt-net", IP: "10.250.0.2"},
					{Network: "c2-vlan20", IP: "10.20.0.2"},
				},
				Roles: []string{"fake-internet"},
			},
			{
				ID: "siem-wazuh",
				Interfaces: []domain.NodeInterface{
					{Network: "mgmt-net", IP: "10.250.0.20"},
				},
				Roles: []string{"siem-wazuh"},
			},
		},
	}

	ordered := orderNodesForProvisioning(topo.Nodes)
	if len(ordered) != 3 || ordered[0].ID != "siem-wazuh" || ordered[1].ID != "fake-inet" || ordered[2].ID != "target-linux" {
		t.Fatalf("expected siem-wazuh -> fake-inet -> target-linux ordering, got %+v", ordered)
	}

	// Without staged meteor-linux-amd64, provisionFakeInternet warns cleanly and skips.
	emptySrv, err := staging.StartEphemeralServer("127.0.0.1", nil)
	if err != nil {
		t.Fatalf("StartEphemeralServer empty: %v", err)
	}
	defer func() { _ = emptySrv.Close(context.Background()) }()

	prov := &mockProvisioner{}
	var warnings []string
	err = provisionNodeRoles(
		context.Background(),
		prov,
		ports.Target{NodeID: "fake-inet", Host: "10.250.0.2", OS: "linux"},
		topo.Nodes[1],
		topo,
		emptySrv,
		"10.250.0.1",
		"tok",
		false,
		ports.AuthNTLM,
		time.Second,
		nil,
		func(format string, args ...any) { warnings = append(warnings, format) },
	)
	if err != nil {
		t.Fatalf("provisionNodeRoles unstaged fake-internet returned error: %v", err)
	}
	if len(warnings) == 0 || len(prov.execCalls) != 0 {
		t.Fatalf("expected skip warning and 0 execs when meteor-linux-amd64 is unstaged, got warnings=%v execs=%d", warnings, len(prov.execCalls))
	}

	// With staged meteor-linux-amd64, stages binary with SHA-256 verification and binds data IP 10.20.0.2.
	cache := staging.NewArtifactCache(t.TempDir())
	binPath := filepath.Join(t.TempDir(), "meteor-linux-amd64")
	if err := os.WriteFile(binPath, []byte("METEOR-FAKE-BINARY"), 0o600); err != nil {
		t.Fatalf("write fake meteor binary: %v", err)
	}
	if _, err := cache.Put(context.Background(), "meteor-linux-amd64", binPath, ""); err != nil {
		t.Fatalf("cache.Put: %v", err)
	}
	arts, err := cache.List()
	if err != nil {
		t.Fatalf("cache.List: %v", err)
	}
	stagedSrv, err := staging.StartEphemeralServer("127.0.0.1", arts)
	if err != nil {
		t.Fatalf("StartEphemeralServer staged: %v", err)
	}
	defer func() { _ = stagedSrv.Close(context.Background()) }()

	err = provisionNodeRoles(
		context.Background(),
		prov,
		ports.Target{NodeID: "fake-inet", Host: "10.250.0.2", OS: "linux"},
		topo.Nodes[1],
		topo,
		stagedSrv,
		"10.250.0.1",
		"tok",
		false,
		ports.AuthNTLM,
		time.Second,
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("provisionNodeRoles staged fake-internet failed: %v", err)
	}
	if len(prov.execCalls) != 1 || !strings.Contains(prov.execCalls[0].cmd, "sha256sum -c -") || !strings.Contains(prov.execCalls[0].cmd, "10.20.0.2") || !strings.Contains(prov.execCalls[0].cmd, "fakeinet start") {
		t.Fatalf("unexpected fake-internet provisioning command: %+v", prov.execCalls)
	}
}

func TestRunPurpleWebhookBridgePersistsTriageAndContain(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	store, err := state.OpenSQLite(filepath.Join(t.TempDir(), "bridge.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "purple-bridge-lab", License: "MIT"},
		Nodes: []domain.Node{
			{
				ID: "target-linux",
				Interfaces: []domain.NodeInterface{
					{Network: "c2-vlan20", IP: "10.20.0.10"},
				},
			},
		},
	}
	const (
		rangeID = "purple-bridge-lab"
		taskID  = "task-elk-1"
		token   = "secret-webhook-token"
	)
	started := time.Now().UTC().Add(-15 * time.Second).Truncate(time.Second)
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:  rangeID,
		Name:     rangeID,
		Status:   "running",
		Topology: topo,
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}
	if err := store.RecordMTTD(ctx, domain.MTTDRecord{
		RangeID:          rangeID,
		TaskID:           taskID,
		TargetHost:       "10.20.0.10",
		MitreTechniqueID: "T1071.001",
		StartedAt:        started,
	}); err != nil {
		t.Fatalf("RecordMTTD: %v", err)
	}

	// Verify MTTDCorrelator persists SIEMProvider from alert into MTTDRecord.
	alertedAt := started.Add(3 * time.Second)
	correlator := engine.NewMTTDCorrelator(store, topo, domain.Expectations{
		MTTDWindowSec: 120,
		MatchKeys:     []string{"target_ip", "mitre_technique_id", "time_window"},
	})
	rec, matched, err := correlator.CorrelateAlert(ctx, rangeID, domain.AlertEvent{
		Provider:  "elk",
		Timestamp: alertedAt,
		SourceIP:  "10.20.0.10",
		MitreIDs:  []string{"T1071.001"},
	})
	if err != nil || !matched || rec.SIEMProvider != "elk" {
		t.Fatalf("expected correlated record with SIEMProvider=elk, got matched=%v rec=%+v err=%v", matched, rec, err)
	}

	wh := telemetry.NewWebhookListener()
	wh.SetBearerToken(token)
	wh.SetRequireAuth(true)
	go func() {
		_ = wh.StartListener(ctx, "127.0.0.1:0")
	}()
	addr, err := wh.Addr(ctx)
	if err != nil {
		t.Fatalf("WebhookListener.Addr: %v", err)
	}

	purpleCh, cancelPurple := wh.SubscribePurpleEvents(ctx)
	defer cancelPurple()

	tracker := engine.NewPurpleTracker(engine.WithTopologyHosts(topo))
	tracker.IngestMTTDRecord(rec)

	updates := make(chan engine.PurpleTimelineEntry, 4)
	go func() {
		_ = runPurpleWebhookBridge(ctx, rangeID, store, tracker, purpleCh, func(entry engine.PurpleTimelineEntry) {
			updates <- entry
		}, nil)
	}()

	postWebhook := func(path, body string) {
		t.Helper()
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+path, strings.NewReader(body))
		if reqErr != nil {
			t.Fatalf("NewRequest: %v", reqErr)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			t.Fatalf("POST %s: %v", path, doErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
			t.Fatalf("POST %s unexpected status %d", path, resp.StatusCode)
		}
	}

	postWebhook("/api/v1/webhooks/elk/triage", `{"range_id":"purple-bridge-lab","task_id":"task-elk-1","analyst":"soc-tier1","notes":"alert acknowledged","timestamp":"`+alertedAt.Add(5*time.Second).Format(time.RFC3339)+`"}`)
	select {
	case u := <-updates:
		if !u.Triaged || u.MTTTSec != 5 {
			t.Fatalf("unexpected triage update: %+v", u)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for triage webhook update")
	}

	postWebhook("/api/v1/webhooks/elk/contain", `{"range_id":"purple-bridge-lab","task_id":"task-elk-1","analyst":"ir-lead","action":"network-quarantine","timestamp":"`+alertedAt.Add(12*time.Second).Format(time.RFC3339)+`"}`)
	select {
	case u := <-updates:
		if !u.Contained || u.MTTCSec != 12 {
			t.Fatalf("unexpected containment update: %+v", u)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for containment webhook update")
	}

	persisted, err := store.ListMTTD(ctx, rangeID)
	if err != nil || len(persisted) != 1 {
		t.Fatalf("ListMTTD after bridge: len=%d err=%v", len(persisted), err)
	}
	if persisted[0].SIEMProvider != "elk" || persisted[0].TriageAnalyst != "soc-tier1" || persisted[0].ContainmentAnalyst != "ir-lead" || persisted[0].ContainmentAction != "network-quarantine" {
		t.Fatalf("unexpected persisted purple fields: %+v", persisted[0])
	}
}

func TestCLIHypervisorFlagAndConfig(t *testing.T) {
	v := viper.New()
	v.Set("hypervisor.type", "proxmox")
	v.Set("hypervisor.proxmox.endpoint", "https://pve.lab:8006")
	v.Set("hypervisor.proxmox.node", "pve1")
	v.Set("hypervisor.proxmox.user", "meteor@pve")
	v.Set("hypervisor.proxmox.token_id", "api")
	v.Set("hypervisor.proxmox.token_secret", "secret-val")
	v.Set("hypervisor.proxmox.template_vmids", map[string]any{"ubuntu-24.04-base": 9000})

	cfg := buildHypervisorConfig(v, t.TempDir(), []int{50051, 8443})
	if cfg.Type != hypervisor.ProviderProxmox || cfg.Proxmox.Endpoint != "https://pve.lab:8006" || cfg.Proxmox.TemplateVMIDs["ubuntu-24.04-base"] != 9000 {
		t.Fatalf("unexpected proxmox config: %+v", cfg)
	}

	// Unsupported --hypervisor value must fail clearly via hypervisor.NewHypervisor.
	dbPath := filepath.Join(t.TempDir(), "hv.db")
	if _, err := executeCLI(t, "stop", "--range", "missing", "--state-dsn", dbPath, "--hypervisor", "unsupported-hv"); err == nil || !strings.Contains(err.Error(), "unsupported provider type") {
		t.Fatalf("expected unsupported hypervisor error, got: %v", err)
	}

	// METEOR_HYPERVISOR env var must also be honored.
	t.Setenv("METEOR_HYPERVISOR", "unsupported-env-hv")
	if _, err := executeCLI(t, "stop", "--range", "missing", "--state-dsn", dbPath); err == nil || !strings.Contains(err.Error(), "unsupported provider type") {
		t.Fatalf("expected unsupported METEOR_HYPERVISOR env error, got: %v", err)
	}
}

func TestLoadFakeInetDefaultHTTPSPortDoesNotCollideWithWebhook(t *testing.T) {
	loadOut, err := executeCLI(t, "load", "--help")
	if err != nil {
		t.Fatalf("load --help failed: %v", err)
	}
	if !strings.Contains(loadOut, "--fake-internet-https-port int") || !strings.Contains(loadOut, "(default 8444)") {
		t.Fatalf("expected --fake-internet-https-port default 8444 in load --help:\n%s", loadOut)
	}

	// Default 8444 does not collide with default webhook 8443.
	if got := resolveLoadFakeInetHTTPSPort("10.250.0.1:8443", "10.250.0.1", 8444, false); got != 8444 {
		t.Fatalf("expected 8444 when webhook is on 8443, got %d", got)
	}
	// If a topology sets webhook_port: 8444 and flag is implicit, auto-shift to 8445.
	if got := resolveLoadFakeInetHTTPSPort("10.250.0.1:8444", "10.250.0.1", 8444, false); got != 8445 {
		t.Fatalf("expected implicit collision on 8444 to shift to 8445, got %d", got)
	}
	// Explicit user flag is preserved as-is.
	if got := resolveLoadFakeInetHTTPSPort("10.250.0.1:8444", "10.250.0.1", 8444, true); got != 8444 {
		t.Fatalf("expected explicit --fake-internet-https-port 8444 to be preserved, got %d", got)
	}
}

type stubSecretsState struct {
	ports.StatePort
	secrets domain.RangeSecrets
	err     error
}

func (s stubSecretsState) GetRangeSecrets(_ context.Context, _ string) (domain.RangeSecrets, error) {
	return s.secrets, s.err
}

func TestLoadRangePKIErrorMessages(t *testing.T) {
	const rangeID = "lab-a"
	destroyHint := "meteor destroy --range " + rangeID

	t.Run("not found advises destroy with range flag", func(t *testing.T) {
		store := stubSecretsState{err: errors.Join(ports.ErrNotFound, errors.New("secrets missing"))}
		_, _, err := loadRangePKI(context.Background(), store, rangeID)
		if !errors.Is(err, ports.ErrNotFound) {
			t.Fatalf("expected wrapped ports.ErrNotFound, got %v", err)
		}
		if !strings.Contains(err.Error(), destroyHint) || !strings.Contains(err.Error(), "meteor apply") {
			t.Fatalf("expected destroy+apply guidance with --range, got %v", err)
		}
	})

	t.Run("non-not-found error does not advise destroy", func(t *testing.T) {
		decryptErr := errors.New("state: decrypt ca_key_pem: cipher: message authentication failed")
		store := stubSecretsState{err: decryptErr}
		_, _, err := loadRangePKI(context.Background(), store, rangeID)
		if !errors.Is(err, decryptErr) {
			t.Fatalf("expected wrapped decrypt error, got %v", err)
		}
		if strings.Contains(err.Error(), "meteor destroy") || strings.Contains(err.Error(), "meteor apply") {
			t.Fatalf("must not advise destroy/apply on non-not-found error, got %v", err)
		}
	})

	t.Run("missing CA cert PEM advises destroy with range flag", func(t *testing.T) {
		store := stubSecretsState{secrets: domain.RangeSecrets{CAKeyPEM: []byte("key")}}
		_, _, err := loadRangePKI(context.Background(), store, rangeID)
		if err == nil || !strings.Contains(err.Error(), destroyHint) || !strings.Contains(err.Error(), "meteor apply") {
			t.Fatalf("expected missing cert error with destroy --range hint, got %v", err)
		}
	})

	t.Run("missing CA key PEM advises destroy with range flag", func(t *testing.T) {
		store := stubSecretsState{secrets: domain.RangeSecrets{CACertPEM: []byte("cert")}}
		_, _, err := loadRangePKI(context.Background(), store, rangeID)
		if err == nil || !strings.Contains(err.Error(), destroyHint) || !strings.Contains(err.Error(), "meteor apply") {
			t.Fatalf("expected missing key error with destroy --range hint, got %v", err)
		}
	})
}

func TestFormatApplyError(t *testing.T) {
	existsErr := errors.Join(engine.ErrRangeExists, errors.New(`"three-node-lab"`))
	got := formatApplyError("three-node-lab", existsErr)
	if !errors.Is(got, engine.ErrRangeExists) {
		t.Fatalf("expected wrapped ErrRangeExists, got %v", got)
	}
	if !strings.Contains(got.Error(), "meteor destroy --range three-node-lab") {
		t.Fatalf("expected exact destroy command with --range, got %v", got)
	}

	otherErr := errors.New("hypervisor unreachable")
	if gotOther := formatApplyError("three-node-lab", otherErr); !errors.Is(gotOther, otherErr) || strings.Contains(gotOther.Error(), "meteor destroy") {
		t.Fatalf("expected unrelated error unchanged, got %v", gotOther)
	}
}
