// SPDX-License-Identifier: MPL-2.0

package images

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kdomanski/iso9660"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
)

func readISOEntries(t *testing.T, isoPath string) (string, map[string]string) {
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
	label, err := img.Label()
	if err != nil {
		t.Fatalf("Label(%q): %v", isoPath, err)
	}
	root, err := img.RootDir()
	if err != nil {
		t.Fatalf("RootDir(%q): %v", isoPath, err)
	}
	children, err := root.GetChildren()
	if err != nil {
		t.Fatalf("GetChildren(%q): %v", isoPath, err)
	}

	files := make(map[string]string, len(children))
	for _, child := range children {
		if child.IsDir() {
			continue
		}
		raw, err := io.ReadAll(child.Reader())
		if err != nil {
			t.Fatalf("read ISO child %q: %v", child.Name(), err)
		}
		files[strings.ToLower(child.Name())] = string(raw)
	}
	return strings.TrimSpace(label), files
}

func TestBuildLinuxCloudInitISO(t *testing.T) {
	networks := map[string]domain.Network{
		"mgmt-net":    {Name: "mgmt-net", CIDR: "10.250.0.0/24", Management: true, Egress: "deny"},
		"corp-vlan10": {Name: "corp-vlan10", CIDR: "192.168.10.0/24", VLANID: 10, Egress: "deny"},
	}
	node := domain.Node{
		ID:    "attacker-bot",
		Image: "ubuntu-24.04-base",
		VCPU:  1,
		RAMMB: 1024,
		Interfaces: []domain.NodeInterface{
			{Network: "mgmt-net", IP: "10.250.0.30"},
			{Network: "corp-vlan10", IP: "192.168.10.30"},
		},
		Roles: []string{"meteor-bot"},
	}

	outPath := filepath.Join(t.TempDir(), "attacker-bot-cidata.iso")
	if err := BuildLinuxCloudInitISO(outPath, node, networks, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest"); err != nil {
		t.Fatalf("BuildLinuxCloudInitISO failed: %v", err)
	}

	label, files := readISOEntries(t, outPath)
	if label != "CIDATA" {
		t.Fatalf("expected volume label CIDATA, got %q", label)
	}

	if !strings.Contains(files["meta-data"], "local-hostname: attacker-bot") {
		t.Fatalf("unexpected meta-data: %s", files["meta-data"])
	}
	if !strings.Contains(files["user-data"], "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest") {
		t.Fatalf("expected ssh key in user-data: %s", files["user-data"])
	}
	if strings.Contains(files["user-data"], "packages:") {
		t.Fatalf("air-gapped user-data must not declare cloud-init packages block: %s", files["user-data"])
	}
	if !strings.Contains(files["user-data"], "command -v qemu-ga >/dev/null 2>&1 && systemctl enable --now qemu-guest-agent || true") {
		t.Fatalf("expected guarded qemu-guest-agent runcmd in user-data: %s", files["user-data"])
	}
	if !strings.Contains(files["user-data"], "install -d -o meteor -g meteor -m 0750 /etc/meteor/certs") {
		t.Fatalf("expected /etc/meteor/certs pre-creation in user-data: %s", files["user-data"])
	}
	if !strings.Contains(files["network-config"], "10.250.0.30/24") || !strings.Contains(files["network-config"], "192.168.10.30/24") {
		t.Fatalf("expected static IPs in network-config: %s", files["network-config"])
	}
	if strings.Contains(files["network-config"], "gateway4") || strings.Contains(files["network-config"], "0.0.0.0/0") {
		t.Fatalf("default-deny network must not configure a default gateway: %s", files["network-config"])
	}

	macISO := filepath.Join(t.TempDir(), "attacker-bot-mac.iso")
	if err := BuildLinuxCloudInitISOForRange(macISO, "lab-1", node, networks, "ssh-ed25519 AAAA"); err != nil {
		t.Fatalf("BuildLinuxCloudInitISOForRange failed: %v", err)
	}
	_, macFiles := readISOEntries(t, macISO)
	wantMAC := domain.DeterministicMAC("lab-1", "attacker-bot", 0)
	if !strings.Contains(macFiles["network-config"], wantMAC) || !strings.Contains(macFiles["network-config"], "set-name: eth0") {
		t.Fatalf("expected deterministic MAC %q in netplan:\n%s", wantMAC, macFiles["network-config"])
	}
}

func TestBuildWindowsUnattendISO(t *testing.T) {
	networks := map[string]domain.Network{
		"mgmt-net": {Name: "mgmt-net", CIDR: "10.250.0.0/24", Management: true, Egress: "deny"},
	}
	node := domain.Node{
		ID:    "target-win01",
		Image: "win2022-base",
		VCPU:  2,
		RAMMB: 4096,
		Interfaces: []domain.NodeInterface{
			{Network: "mgmt-net", IP: "10.250.0.10"},
		},
		Roles: []string{"target"},
	}

	outPath := filepath.Join(t.TempDir(), "target-win01-unattend.iso")
	if err := BuildWindowsUnattendISO(outPath, node, networks, ""); err != nil {
		t.Fatalf("BuildWindowsUnattendISO failed: %v", err)
	}

	label, files := readISOEntries(t, outPath)
	if label != "OEMDRV" {
		t.Fatalf("expected volume label OEMDRV, got %q", label)
	}

	xml := files["autounattend.xml"]
	if files["unattend.xml"] != xml {
		t.Fatalf("expected unattend.xml on OEMDRV ISO to match autounattend.xml for post-sysprep OOBE")
	}
	if !strings.Contains(xml, "2k22\\amd64") {
		t.Fatalf("expected Windows Server 2022 VirtIO driver path in autounattend.xml: %s", xml)
	}
	if !strings.Contains(xml, "10.250.0.10") || !strings.Contains(xml, "-SkipNetworkProfileCheck") || !strings.Contains(xml, "-Transport HTTPS") {
		t.Fatalf("expected static IP, -SkipNetworkProfileCheck, and HTTPS WinRM in autounattend.xml: %s", xml)
	}
	if strings.Contains(xml, "AllowUnencrypted") {
		t.Fatalf("autounattend.xml must not enable AllowUnencrypted WinRM: %s", xml)
	}
	for _, want := range []string{
		"<DiskConfiguration>",
		"<Type>EFI</Type>",
		"<ImageInstall>",
		"<AcceptEula>true</AcceptEula>",
		"<OOBE>",
		"<HideEULAPage>true</HideEULAPage>",
	} {
		if !strings.Contains(xml, want) {
			t.Fatalf("expected %q in autounattend.xml:\n%s", want, xml)
		}
	}

	if strings.Contains(xml, "sysprep.exe") {
		t.Fatalf("per-node autounattend.xml must not invoke sysprep when ShutdownOnComplete is false:\n%s", xml)
	}

	buildISO := filepath.Join(t.TempDir(), "win2022-build.iso")
	if err := BuildWindowsUnattendISOWithOptions(buildISO, node, networks, WindowsUnattendOptions{
		ShutdownOnComplete: true,
	}); err != nil {
		t.Fatalf("BuildWindowsUnattendISOWithOptions failed: %v", err)
	}
	_, buildFiles := readISOEntries(t, buildISO)
	wantSysprep := `C:\Windows\System32\Sysprep\sysprep.exe /generalize /oobe /shutdown /quiet`
	if !strings.Contains(buildFiles["autounattend.xml"], wantSysprep) {
		t.Fatalf("expected sysprep command %q in build autounattend.xml:\n%s", wantSysprep, buildFiles["autounattend.xml"])
	}
	if strings.Contains(buildFiles["autounattend.xml"], "shutdown /s /t 5") {
		t.Fatalf("build autounattend.xml must use sysprep instead of plain shutdown:\n%s", buildFiles["autounattend.xml"])
	}

	winMACISO := filepath.Join(t.TempDir(), "target-win01-mac.iso")
	if err := BuildWindowsUnattendISOForRange(winMACISO, "lab-1", node, networks, ""); err != nil {
		t.Fatalf("BuildWindowsUnattendISOForRange failed: %v", err)
	}
	_, winMACFiles := readISOEntries(t, winMACISO)
	wantWinMAC := domain.DeterministicMAC("lab-1", "target-win01", 0)
	if !strings.Contains(winMACFiles["autounattend.xml"], wantWinMAC) || !strings.Contains(winMACFiles["autounattend.xml"], "-Dhcp Disabled") {
		t.Fatalf("expected MAC match %q and Dhcp Disabled in autounattend.xml:\n%s", wantWinMAC, winMACFiles["autounattend.xml"])
	}
}
