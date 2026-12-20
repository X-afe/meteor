// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"context"
	"strings"
	"testing"

	"github.com/X-afe/meteor/orchestrator/internal/core/engine"
)

func TestNewHypervisorFactory(t *testing.T) {
	ctx := context.Background()

	// 1. Proxmox provider
	_, pveSrv, pveCA := newFakeProxmoxServer("pve1", "PVEAPIToken=root@pam!tok=sec")
	defer pveSrv.Close()

	pveHV, err := NewHypervisor(ctx, ProviderConfig{
		Type: ProviderProxmox,
		Proxmox: ProxmoxConfig{
			Endpoint:    pveSrv.URL,
			Node:        "pve1",
			TokenID:     "root@pam!tok",
			TokenSecret: "sec",
			CACertPEM:   pveCA,
		},
	})
	if err != nil {
		t.Fatalf("NewHypervisor(proxmox): %v", err)
	}
	if _, ok := pveHV.(*ProxmoxAdapter); !ok {
		t.Fatalf("expected *ProxmoxAdapter, got %T", pveHV)
	}
	if _, ok := pveHV.(engine.HypervisorInspector); !ok {
		t.Fatal("ProxmoxAdapter must implement engine.HypervisorInspector")
	}

	// 2. VMware provider
	_, vmwSrv, vmwCA := newFakeVMwareServer("admin", "pass")
	defer vmwSrv.Close()

	vmwHV, err := NewHypervisor(ctx, ProviderConfig{
		Type: ProviderVMware,
		VMware: VMwareConfig{
			Endpoint:  vmwSrv.URL,
			Username:  "admin",
			Password:  "pass",
			CACertPEM: vmwCA,
		},
	})
	if err != nil {
		t.Fatalf("NewHypervisor(vmware): %v", err)
	}
	if _, ok := vmwHV.(*VMwareAdapter); !ok {
		t.Fatalf("expected *VMwareAdapter, got %T", vmwHV)
	}
	if _, ok := vmwHV.(engine.HypervisorInspector); !ok {
		t.Fatal("VMwareAdapter must implement engine.HypervisorInspector")
	}

	// 3. OpenTofu provider (and terraform alias)
	for _, typ := range []string{ProviderOpenTofu, "terraform"} {
		tofuHV, err := NewHypervisor(ctx, ProviderConfig{
			Type: typ,
			OpenTofu: OpenTofuConfig{
				CloudProvider: CloudProviderAWS,
				WorkDir:       t.TempDir(),
				Runner:        newFakeCommandRunner(),
			},
		})
		if err != nil {
			t.Fatalf("NewHypervisor(%s): %v", typ, err)
		}
		if _, ok := tofuHV.(*OpenTofuAdapter); !ok {
			t.Fatalf("expected *OpenTofuAdapter for %q, got %T", typ, tofuHV)
		}
		if _, ok := tofuHV.(engine.HypervisorInspector); !ok {
			t.Fatal("OpenTofuAdapter must implement engine.HypervisorInspector")
		}
	}

	// 4. Libvirt provider error path on nonexistent socket
	if _, err := NewHypervisor(ctx, ProviderConfig{
		Type: ProviderLibvirt,
		Libvirt: LibvirtConfig{
			SocketPath: "/nonexistent/meteor-test-libvirt.sock",
		},
	}); err == nil {
		t.Fatal("expected error connecting to nonexistent libvirt socket")
	}

	// 5. Unsupported provider
	if _, err := NewHypervisor(ctx, ProviderConfig{Type: "hyperv"}); err == nil || !strings.Contains(err.Error(), "unsupported provider type") {
		t.Fatalf("expected unsupported provider error, got %v", err)
	}

	// 6. Canceled context
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := NewHypervisor(canceledCtx, ProviderConfig{Type: ProviderOpenTofu}); err == nil {
		t.Fatal("expected context canceled error")
	}

	// 7. Nil context guard (must not panic)
	var nilCtx context.Context
	nilHV, err := NewHypervisor(nilCtx, ProviderConfig{
		Type: ProviderOpenTofu,
		OpenTofu: OpenTofuConfig{
			CloudProvider: CloudProviderAWS,
			WorkDir:       t.TempDir(),
			Runner:        newFakeCommandRunner(),
		},
	})
	if err != nil || nilHV == nil {
		t.Fatalf("expected NewHypervisor(nil, ...) to succeed without panic, got hv=%v err=%v", nilHV, err)
	}
}
