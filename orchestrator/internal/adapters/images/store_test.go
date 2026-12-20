// SPDX-License-Identifier: MPL-2.0

package images

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreImportListResolveAndOverlay(t *testing.T) {
	homeDir := filepath.Join(t.TempDir(), "meteor-home")
	store := NewStore(homeDir)

	srcDir := t.TempDir()
	baseQCOW2 := filepath.Join(srcDir, "source.qcow2")
	createCmd := exec.Command("qemu-img", "create", "-f", "qcow2", baseQCOW2, "1M")
	if out, err := createCmd.CombinedOutput(); err != nil {
		t.Fatalf("qemu-img create failed: %v: %s", err, string(out))
	}

	rawBytes, err := os.ReadFile(baseQCOW2)
	if err != nil {
		t.Fatalf("read source qcow2: %v", err)
	}
	sum := sha256.Sum256(rawBytes)
	goodSHA := hex.EncodeToString(sum[:])

	ctx := context.Background()

	// Verify SHA-256 mismatch is rejected and leaves no golden file behind.
	if _, err := store.Import(ctx, ImportOptions{
		Name:           "ubuntu-24.04-base",
		OS:             "linux",
		Source:         baseQCOW2,
		ExpectedSHA256: strings.Repeat("0", 64),
	}); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch error, got %v", err)
	}

	imported, err := store.Import(ctx, ImportOptions{
		Name:           "ubuntu-24.04-base",
		OS:             "linux",
		Source:         baseQCOW2,
		ExpectedSHA256: goodSHA,
	})
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if imported.SHA256 != goodSHA || imported.OS != "linux" {
		t.Fatalf("unexpected imported metadata: %+v", imported)
	}

	info, err := os.Stat(imported.Path)
	if err != nil {
		t.Fatalf("stat imported image: %v", err)
	}
	if info.Mode().Perm() != 0o444 {
		t.Fatalf("expected immutable 0444 permissions, got %o", info.Mode().Perm())
	}

	listed, err := store.List()
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(listed) != 1 || listed[0].Name != "ubuntu-24.04-base" {
		t.Fatalf("unexpected List result: %+v", listed)
	}

	resolved, err := store.Resolve("ubuntu-24.04-base")
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	if resolved.Path != imported.Path {
		t.Fatalf("resolved path=%q, want %q", resolved.Path, imported.Path)
	}

	overlayPath, err := store.CreateOverlay(ctx, "lab-1", "attacker-bot", resolved.Path)
	if err != nil {
		t.Fatalf("CreateOverlay failed: %v", err)
	}
	if _, err := os.Stat(overlayPath); err != nil {
		t.Fatalf("expected overlay file at %q: %v", overlayPath, err)
	}

	infoOut, err := exec.Command("qemu-img", "info", overlayPath).CombinedOutput()
	if err != nil {
		t.Fatalf("qemu-img info failed: %v: %s", err, string(infoOut))
	}
	if !strings.Contains(string(infoOut), resolved.Path) {
		t.Fatalf("expected backing file %q in qemu-img info:\n%s", resolved.Path, string(infoOut))
	}

	if err := store.RemoveRangeArtifacts("lab-1"); err != nil {
		t.Fatalf("RemoveRangeArtifacts failed: %v", err)
	}
	if _, err := os.Stat(store.OverlaysDir("lab-1")); !os.IsNotExist(err) {
		t.Fatalf("expected overlay dir to be removed, got err=%v", err)
	}

	// Verify virtio-win.iso import and SHA-256 verification.
	virtioSrc := filepath.Join(srcDir, "virtio-win.iso")
	virtioBytes := []byte("ISO-VIRTIO-TEST")
	if err := os.WriteFile(virtioSrc, virtioBytes, 0o600); err != nil {
		t.Fatalf("write virtioSrc: %v", err)
	}
	vSum := sha256.Sum256(virtioBytes)
	vSHA := hex.EncodeToString(vSum[:])

	if _, err := store.ImportVirtIOWinISO(ctx, virtioSrc, strings.Repeat("b", 64)); err == nil {
		t.Fatalf("expected virtio-win.iso sha256 mismatch error")
	}
	vPath, err := store.ImportVirtIOWinISO(ctx, virtioSrc, vSHA)
	if err != nil {
		t.Fatalf("ImportVirtIOWinISO failed: %v", err)
	}
	if got := store.ResolveVirtIOWinISO(); got != vPath {
		t.Fatalf("ResolveVirtIOWinISO = %q, want %q", got, vPath)
	}
}

func TestStoreEnsuresTraversePermissionsForLibvirtQEMU(t *testing.T) {
	homeDir := filepath.Join(t.TempDir(), "restricted-home")
	if err := os.MkdirAll(homeDir, 0o750); err != nil {
		t.Fatalf("mkdir restricted home: %v", err)
	}
	if err := os.Chmod(homeDir, 0o750); err != nil {
		t.Fatalf("chmod 0750: %v", err)
	}

	srcQCOW2 := filepath.Join(t.TempDir(), "src.qcow2")
	if out, err := exec.Command("qemu-img", "create", "-f", "qcow2", srcQCOW2, "1M").CombinedOutput(); err != nil {
		t.Fatalf("qemu-img create failed: %v: %s", err, string(out))
	}

	store := NewStore(homeDir)
	ctx := context.Background()
	golden, err := store.Import(ctx, ImportOptions{
		Name:   "ubuntu-24.04-base",
		OS:     "linux",
		Source: srcQCOW2,
	})
	if err != nil {
		t.Fatalf("Import failed: %v", err)
	}
	if _, err := store.CreateOverlay(ctx, "perm-range", "node-1", golden.Path); err != nil {
		t.Fatalf("CreateOverlay failed: %v", err)
	}

	for _, dir := range []string{
		homeDir,
		store.ImagesDir(),
		filepath.Dir(store.OverlaysDir("perm-range")),
		store.OverlaysDir("perm-range"),
	} {
		info, statErr := os.Stat(dir)
		if statErr != nil {
			t.Fatalf("stat %q: %v", dir, statErr)
		}
		if info.Mode().Perm()&0o001 == 0 {
			t.Fatalf("expected world traverse (+x) on %q, got mode %o", dir, info.Mode().Perm())
		}
	}
}
