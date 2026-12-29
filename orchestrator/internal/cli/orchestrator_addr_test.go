// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/staging"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

func TestResolveOrchestratorEndpoint(t *testing.T) {
	t.Run("default local management bridge uses plain HTTP", func(t *testing.T) {
		ep, err := resolveOrchestratorEndpoint("10.250.0.1", "", "", false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ep.AdvertiseAddr != "10.250.0.1" || ep.BindIP != "10.250.0.1" || ep.UseTLS {
			t.Fatalf("unexpected endpoint: %+v", ep)
		}
	})

	t.Run("forced staging TLS on local bridge", func(t *testing.T) {
		ep, err := resolveOrchestratorEndpoint("10.250.0.1", "", "", true)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !ep.UseTLS {
			t.Fatalf("expected UseTLS=true")
		}
	})

	t.Run("explicit remote IP enables TLS and sets bind", func(t *testing.T) {
		ep, err := resolveOrchestratorEndpoint("10.250.0.1", "10.10.0.5", "", false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ep.AdvertiseAddr != "10.10.0.5" || ep.BindIP != "10.10.0.5" || !ep.UseTLS {
			t.Fatalf("unexpected endpoint: %+v", ep)
		}
	})

	t.Run("hostname without bind fails", func(t *testing.T) {
		if _, err := resolveOrchestratorEndpoint("10.250.0.1", "orchestrator.lab.internal", "", false); err == nil {
			t.Fatalf("expected error when hostname lacks --orchestrator-bind")
		}
	})

	t.Run("hostname with bind succeeds and enables TLS", func(t *testing.T) {
		ep, err := resolveOrchestratorEndpoint("10.250.0.1", "orchestrator.lab.internal", "127.0.0.1", false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ep.AdvertiseAddr != "orchestrator.lab.internal" || ep.BindIP != "127.0.0.1" || !ep.UseTLS {
			t.Fatalf("unexpected endpoint: %+v", ep)
		}
	})

	t.Run("wildcard bind rejected", func(t *testing.T) {
		if _, err := resolveOrchestratorEndpoint("10.250.0.1", "10.10.0.5", "0.0.0.0", false); err == nil {
			t.Fatalf("expected wildcard bind to be rejected")
		}
	})

	t.Run("invalid hostnames rejected", func(t *testing.T) {
		for _, bad := range []string{"10.10.0.5:50051", "user@orch.lab.internal", "[::1]"} {
			if _, err := resolveOrchestratorEndpoint("10.250.0.1", bad, "127.0.0.1", false); err == nil {
				t.Fatalf("expected invalid --orchestrator-addr %q to be rejected", bad)
			}
		}
	})

	t.Run("valid IPv6 literal accepted", func(t *testing.T) {
		ep, err := resolveOrchestratorEndpoint("10.250.0.1", "fd00::1", "", false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ep.AdvertiseAddr != "fd00::1" || ep.BindIP != "fd00::1" || !ep.UseTLS {
			t.Fatalf("unexpected IPv6 endpoint: %+v", ep)
		}
	})
}

func TestApplyProvisionerNonLocalBindAndTLSStaging(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "meteor-home")
	dbPath := filepath.Join(tmp, "meteor.db")
	store, err := state.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	cache := staging.NewArtifactCache(homeDir)
	linuxBot := filepath.Join(tmp, "meteor-bot-linux-amd64")
	winBot := filepath.Join(tmp, "meteor-bot-windows-amd64.exe")
	_ = os.WriteFile(linuxBot, []byte("ELF-BOT"), 0o755)
	_ = os.WriteFile(winBot, []byte("PE-BOT"), 0o755)
	if _, err := cache.Put(context.Background(), "meteor-bot-linux-amd64", linuxBot, ""); err != nil {
		t.Fatalf("Put linuxBot: %v", err)
	}
	if _, err := cache.Put(context.Background(), "meteor-bot-windows-amd64.exe", winBot, ""); err != nil {
		t.Fatalf("Put winBot: %v", err)
	}

	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "remote-lab", License: "MIT"},
		Networks: []domain.Network{{Name: "mgmt-net", CIDR: "198.51.100.0/24", Management: true, Egress: "deny"}},
		Nodes: []domain.Node{
			{
				ID:         "attacker-bot",
				Image:      "ubuntu-24.04-base",
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "198.51.100.10"}},
				Roles:      []string{"meteor-bot"},
			},
			{
				ID:         "win-target",
				Image:      "win2022-base",
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "198.51.100.11"}},
				Roles:      []string{"meteor-bot"},
			},
			{
				ID:         "siem-wazuh",
				Image:      "ubuntu-24.04-base",
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "198.51.100.20"}},
				Roles:      []string{"siem-wazuh"},
			},
		},
		Telemetry: domain.TelemetrySpec{Provider: "wazuh", WebhookPort: 8443},
	}

	rs := ports.RangeState{RangeID: "remote-lab", Name: "remote-lab", Status: "provisioning", Topology: topo}
	if err := store.SaveRange(context.Background(), rs); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	priv, pub, _ := generateEphemeralSSHKeypair()

	// 1. Non-local management bridge IP without --orchestrator-addr fails with ErrNonLocalBindIP.
	badProv := &applyProvisioner{
		store:           store,
		homeDir:         homeDir,
		sshPrivPEM:      priv,
		sshPubKey:       pub,
		adminPassword:   "Str0ng!Pass#2026",
		provisionRouter: &mockProvisioner{},
		verboseLog:      func(string, ...any) {},
	}
	err = badProv.ProvisionRange(context.Background(), rs)
	if !errors.Is(err, staging.ErrNonLocalBindIP) || !strings.Contains(err.Error(), "--orchestrator-addr") {
		t.Fatalf("expected ErrNonLocalBindIP with --orchestrator-addr guidance, got: %v", err)
	}

	// 2. Explicit --orchestrator-addr + --orchestrator-bind enables HTTPS TLS 1.3 staging
	// and propagates the advertised host to meteor-bot and Wazuh webhook URLs.
	mockProv := &mockProvisioner{}
	goodProv := &applyProvisioner{
		store:            store,
		homeDir:          homeDir,
		sshPrivPEM:       priv,
		sshPubKey:        pub,
		adminPassword:    "Str0ng!Pass#2026",
		orchestratorAddr: "orch.lab.internal",
		orchestratorBind: "127.0.0.1",
		provisionRouter:  mockProv,
		verboseLog:       func(string, ...any) {},
	}
	if err := goodProv.ProvisionRange(context.Background(), rs); err != nil {
		t.Fatalf("ProvisionRange with orchestrator addr: %v", err)
	}

	var sawLinuxTLS, sawWinTLS, sawWazuhHost bool
	for _, c := range mockProv.execCalls {
		if c.nodeID == "attacker-bot" &&
			strings.Contains(c.cmd, "https://orch.lab.internal:") &&
			strings.Contains(c.cmd, "--cacert /etc/meteor/certs/ca.crt") &&
			strings.Contains(c.cmd, "https://orch.lab.internal:50051") {
			sawLinuxTLS = true
		}
		if c.nodeID == "win-target" &&
			strings.Contains(c.cmd, "Import-Certificate") &&
			strings.Contains(c.cmd, "-ErrorAction Stop") &&
			strings.Contains(c.cmd, "TLS 1.3 is required") &&
			!strings.Contains(c.cmd, "Tls12") &&
			strings.Contains(c.cmd, "https://orch.lab.internal:") &&
			strings.Contains(c.cmd, "https://orch.lab.internal:50051") {
			sawWinTLS = true
		}
		if c.nodeID == "siem-wazuh" &&
			strings.Contains(c.cmd, "https://orch.lab.internal:8443/api/v1/webhooks/wazuh") {
			sawWazuhHost = true
		}
	}
	if !sawLinuxTLS {
		t.Fatalf("expected Linux agent staging command to use HTTPS + --cacert + orch.lab.internal:50051")
	}
	if !sawWinTLS {
		t.Fatalf("expected Windows agent staging command to use Import-Certificate + HTTPS + orch.lab.internal:50051")
	}
	if !sawWazuhHost {
		t.Fatalf("expected Wazuh integration to target orch.lab.internal:8443")
	}
}

func TestResolveLoadBindHost(t *testing.T) {
	topo := domain.Topology{
		Networks: []domain.Network{{Name: "mgmt", CIDR: "10.250.0.0/24", Management: true}},
	}
	if got := resolveLoadBindHost(ports.RangeState{Topology: topo}); got != "10.250.0.1" {
		t.Fatalf("got %q, want 10.250.0.1", got)
	}
	if got := resolveLoadBindHost(ports.RangeState{Topology: topo, OrchestratorAddr: "10.10.0.5"}); got != "10.10.0.5" {
		t.Fatalf("got %q, want 10.10.0.5", got)
	}
	if got := resolveLoadBindHost(ports.RangeState{Topology: topo, OrchestratorAddr: "orch.lab.internal", OrchestratorBind: "127.0.0.1"}); got != "127.0.0.1" {
		t.Fatalf("got %q, want 127.0.0.1", got)
	}
}

func TestApplyCmdPreFlightRejectsNonLocalRemoteHypervisor(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "meteor-home")
	dbPath := filepath.Join(tmp, "meteor.db")
	topoPath := filepath.Join(tmp, "topology.yaml")
	topoYAML := `apiVersion: meteor.x-afe.org/v1alpha1
kind: Topology
metadata:
  name: remote-preflight
  license: MIT
networks:
  - name: mgmt
    cidr: 198.51.100.0/24
    management: true
    egress: deny
nodes:
  - id: node1
    image: ubuntu-24.04-base
    vcpu: 2
    ram_mb: 2048
    interfaces:
      - network: mgmt
        ip: 198.51.100.10
    roles:
      - meteor-bot
telemetry:
  provider: wazuh
  webhook_port: 8443
`
	if err := os.WriteFile(topoPath, []byte(topoYAML), 0o600); err != nil {
		t.Fatalf("write topology: %v", err)
	}

	_, err := executeCLI(t, "apply", "-t", topoPath, "--hypervisor", "proxmox", "--home-dir", homeDir, "--state-db", dbPath)
	if !errors.Is(err, staging.ErrNonLocalBindIP) || !strings.Contains(err.Error(), "--orchestrator-addr") {
		t.Fatalf("expected ErrNonLocalBindIP with --orchestrator-addr guidance, got: %v", err)
	}
}
