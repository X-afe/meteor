// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
)

func TestVethPairNamesDeterministicAndWithinIFNAMSIZ(t *testing.T) {
	h1, p1 := VethPairNames("lab-01", "corp-vlan10")
	h2, p2 := VethPairNames("lab-01", "corp-vlan10")
	if h1 != h2 || p1 != p2 {
		t.Fatalf("VethPairNames not deterministic: (%q,%q) vs (%q,%q)", h1, p1, h2, p2)
	}
	if h1 == p1 {
		t.Fatalf("veth host and peer names must differ: %q", h1)
	}
	if len(h1) > 15 || len(p1) > 15 {
		t.Fatalf("veth names exceed 15-char IFNAMSIZ limit: %q, %q", h1, p1)
	}
	if !strings.HasPrefix(h1, "mv-") || !strings.HasSuffix(h1, "a") || !strings.HasSuffix(p1, "b") {
		t.Fatalf("unexpected veth naming format: %q, %q", h1, p1)
	}
}

func TestLinuxLinkManagerConfigureAndTeardownBridgeVLAN(t *testing.T) {
	var calls []string
	lm := &LinuxLinkManager{
		runCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return nil, nil
		},
	}

	ctx := context.Background()
	if err := lm.ConfigureBridgeVLAN(ctx, "mbr-12345678", "mv-12345678a", "mv-12345678b", 10); err != nil {
		t.Fatalf("ConfigureBridgeVLAN failed: %v", err)
	}

	wantConfigure := []string{
		"ip link set dev mbr-12345678 type bridge vlan_filtering 1 vlan_default_pvid 10",
		"bridge vlan add vid 10 dev mbr-12345678 self pvid untagged",
		"ip link add mv-12345678a type veth peer name mv-12345678b",
		"ip link set dev mv-12345678a master mbr-12345678",
		"bridge vlan add vid 10 dev mv-12345678a pvid untagged",
		"ip link set dev mv-12345678a up",
		"ip link set dev mv-12345678b up",
	}
	if len(calls) != len(wantConfigure) {
		t.Fatalf("ConfigureBridgeVLAN call count = %d, want %d\ngot: %#v", len(calls), len(wantConfigure), calls)
	}
	for i, want := range wantConfigure {
		if calls[i] != want {
			t.Fatalf("call[%d] = %q, want %q", i, calls[i], want)
		}
	}

	calls = nil
	if err := lm.TeardownBridgeVLAN(ctx, "mbr-12345678", "mv-12345678a", 10); err != nil {
		t.Fatalf("TeardownBridgeVLAN failed: %v", err)
	}
	wantTeardown := []string{
		"bridge vlan del vid 10 dev mv-12345678a",
		"ip link del dev mv-12345678a",
		"bridge vlan del vid 10 dev mbr-12345678 self",
	}
	if len(calls) != len(wantTeardown) {
		t.Fatalf("TeardownBridgeVLAN call count = %d, want %d\ngot: %#v", len(calls), len(wantTeardown), calls)
	}
	for i, want := range wantTeardown {
		if calls[i] != want {
			t.Fatalf("teardown call[%d] = %q, want %q", i, calls[i], want)
		}
	}
}

func TestLinuxLinkManagerRecreateExistingVethRollbackAndIdempotentTeardown(t *testing.T) {
	ctx := context.Background()

	// Existing veth should be deleted and recreated cleanly.
	addAttempts := 0
	var calls []string
	lm := &LinuxLinkManager{
		runCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmd := name + " " + strings.Join(args, " ")
			calls = append(calls, cmd)
			if strings.HasPrefix(cmd, "ip link add ") {
				addAttempts++
				if addAttempts == 1 {
					return []byte("RTNETLINK answers: File exists"), errors.New("exit status 2")
				}
			}
			return nil, nil
		},
	}
	if err := lm.ConfigureBridgeVLAN(ctx, "mbr-aabbccdd", "mv-aabbccdda", "mv-aabbccddb", 20); err != nil {
		t.Fatalf("ConfigureBridgeVLAN with existing veth failed: %v", err)
	}
	if addAttempts != 2 {
		t.Fatalf("expected 2 ip link add attempts, got %d", addAttempts)
	}

	// Failure after creating veth rolls back the created veth pair.
	var rbCalls []string
	lmFail := &LinuxLinkManager{
		runCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmd := name + " " + strings.Join(args, " ")
			rbCalls = append(rbCalls, cmd)
			if strings.HasPrefix(cmd, "bridge vlan add vid 30 dev mv-") {
				return []byte("RTNETLINK answers: Operation not permitted"), errors.New("exit status 1")
			}
			return nil, nil
		},
	}
	if err := lmFail.ConfigureBridgeVLAN(ctx, "mbr-11223344", "mv-11223344a", "mv-11223344b", 30); err == nil {
		t.Fatalf("expected error from failing bridge vlan add")
	}
	if rbCalls[len(rbCalls)-1] != "ip link del dev mv-11223344a" {
		t.Fatalf("expected veth rollback delete on failure, got calls: %#v", rbCalls)
	}

	// Teardown ignores missing devices idempotently.
	lmAbsent := &LinuxLinkManager{
		runCmd: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte("Cannot find device \"mv-11223344a\""), errors.New("exit status 1")
		},
	}
	if err := lmAbsent.TeardownBridgeVLAN(ctx, "mbr-11223344", "mv-11223344a", 30); err != nil {
		t.Fatalf("expected idempotent teardown for absent links, got %v", err)
	}

	// Validation errors.
	if err := lm.ConfigureBridgeVLAN(ctx, "mbr-11223344", "mv-11223344a", "mv-11223344b", 0); err == nil {
		t.Fatalf("expected error for VLAN ID 0")
	}
	if err := lm.ConfigureBridgeVLAN(ctx, "mbr-11223344", "mv-11223344a", "mv-11223344b", 4095); err == nil {
		t.Fatalf("expected error for VLAN ID 4095")
	}
	if err := lm.ConfigureBridgeVLAN(ctx, "bridge-name-too-long-16", "mv-11223344a", "mv-11223344b", 10); err == nil {
		t.Fatalf("expected error for bridge name exceeding IFNAMSIZ")
	}
}

func TestParseNetworkBridgeMetadata(t *testing.T) {
	xmlStr, err := BuildNetworkXML("range-01", domain.Network{
		Name:   "corp-vlan10",
		CIDR:   "192.168.10.0/24",
		VLANID: 10,
		Egress: "deny",
	})
	if err != nil {
		t.Fatalf("BuildNetworkXML: %v", err)
	}
	br, vethHost, vlanID := parseNetworkBridgeMetadata(xmlStr)
	wantVethHost, _ := VethPairNames("range-01", "corp-vlan10")
	if br != BridgeName("range-01", "corp-vlan10") || vethHost != wantVethHost || vlanID != 10 {
		t.Fatalf("parseNetworkBridgeMetadata = (%q, %q, %d), want (%q, %q, 10)", br, vethHost, vlanID, BridgeName("range-01", "corp-vlan10"), wantVethHost)
	}
}
