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
	if !strings.Contains(files["network-config"], "10.250.0.30/24") || !strings.Contains(files["network-config"], "192.168.10.30/24") {
		t.Fatalf("expected static IPs in network-config: %s", files["network-config"])
	}
	if strings.Contains(files["network-config"], "gateway4") || strings.Contains(files["network-config"], "0.0.0.0/0") {
		t.Fatalf("default-deny network must not configure a default gateway: %s", files["network-config"])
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
	if !strings.Contains(xml, "2k22\\amd64") {
		t.Fatalf("expected Windows Server 2022 VirtIO driver path in autounattend.xml: %s", xml)
	}
	if !strings.Contains(xml, "10.250.0.10") || !strings.Contains(xml, "winrm quickconfig") {
		t.Fatalf("expected static IP and WinRM config in autounattend.xml: %s", xml)
	}
}
