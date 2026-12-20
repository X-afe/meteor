// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"

	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

const (
	// ProviderLibvirt selects the local/remote KVM/QEMU libvirt hypervisor adapter.
	ProviderLibvirt = "libvirt"
	// ProviderProxmox selects the Proxmox VE REST API hypervisor adapter.
	ProviderProxmox = "proxmox"
	// ProviderVMware selects the VMware vSphere/ESXi Automation REST API adapter.
	ProviderVMware = "vmware"
	// ProviderOpenTofu selects the OpenTofu/Terraform cloud provider adapter.
	ProviderOpenTofu = "opentofu"
)

// LibvirtConfig configures the libvirt KVM/QEMU hypervisor adapter.
type LibvirtConfig struct {
	SocketPath     string `yaml:"socket_path" json:"socket_path"`
	VirtIOISOPath  string `yaml:"virtio_iso_path" json:"virtio_iso_path"`
	HostAllowPorts []int  `yaml:"host_allow_ports" json:"host_allow_ports"`
}

// ProviderConfig selects and configures a HypervisorPort backend without altering core domain code.
type ProviderConfig struct {
	Type     string         `yaml:"type" json:"type"`
	Libvirt  LibvirtConfig  `yaml:"libvirt" json:"libvirt"`
	Proxmox  ProxmoxConfig  `yaml:"proxmox" json:"proxmox"`
	VMware   VMwareConfig   `yaml:"vmware" json:"vmware"`
	OpenTofu OpenTofuConfig `yaml:"opentofu" json:"opentofu"`
}

// NewHypervisor constructs a HypervisorPort implementation from ProviderConfig.
// Supported provider types are "libvirt", "proxmox", "vmware", and "opentofu" (alias "terraform").
func NewHypervisor(ctx context.Context, cfg ProviderConfig) (ports.HypervisorPort, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	provider := strings.ToLower(strings.TrimSpace(cfg.Type))
	if provider == "" {
		provider = ProviderLibvirt
	}

	switch provider {
	case ProviderLibvirt:
		adapter, err := ConnectLibvirt(cfg.Libvirt.SocketPath)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(cfg.Libvirt.VirtIOISOPath) != "" {
			adapter.SetVirtIOISOPath(cfg.Libvirt.VirtIOISOPath)
		}
		if len(cfg.Libvirt.HostAllowPorts) > 0 {
			adapter.SetHostAllowPorts(cfg.Libvirt.HostAllowPorts)
		}
		return adapter, nil

	case ProviderProxmox:
		return NewProxmoxAdapter(cfg.Proxmox)

	case ProviderVMware:
		return NewVMwareAdapter(cfg.VMware)

	case ProviderOpenTofu, "terraform":
		return NewOpenTofuAdapter(cfg.OpenTofu)

	default:
		return nil, fmt.Errorf("hypervisor: unsupported provider type %q (expected one of: libvirt, proxmox, vmware, opentofu)", cfg.Type)
	}
}

// buildTLSConfig constructs a TLS 1.2+ client configuration with optional custom CA certificates.
func buildTLSConfig(caPEM []byte, caCertPath string, insecureSkipVerify bool) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // Explicit opt-in for lab/self-signed hypervisor endpoints.
	}

	var pemBlocks []byte
	if len(caPEM) > 0 {
		pemBlocks = append(pemBlocks, caPEM...)
		pemBlocks = append(pemBlocks, '\n')
	}
	if trimmed := strings.TrimSpace(caCertPath); trimmed != "" {
		raw, err := os.ReadFile(trimmed)
		if err != nil {
			return nil, fmt.Errorf("hypervisor: read CA certificate %q: %w", trimmed, err)
		}
		pemBlocks = append(pemBlocks, raw...)
	}

	if len(pemBlocks) > 0 {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBlocks) {
			return nil, fmt.Errorf("hypervisor: failed to parse custom CA certificate PEM")
		}
		tlsCfg.RootCAs = pool
	}

	return tlsCfg, nil
}
