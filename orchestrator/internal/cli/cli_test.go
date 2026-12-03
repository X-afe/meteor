// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kdomanski/iso9660"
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
}
