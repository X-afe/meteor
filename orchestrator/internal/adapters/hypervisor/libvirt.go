// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/digitalocean/go-libvirt"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

const (
	monolithicLibvirtSock = "/var/run/libvirt/libvirt-sock"
	modularQEMUSock       = "/run/libvirt/virtqemud-sock"
	modularNetworkSock    = "/run/libvirt/virtnetworkd-sock"
)

var _ ports.HypervisorPort = (*LibvirtAdapter)(nil)

type libvirtClient interface {
	NetworkLookupByName(Name string) (libvirt.Network, error)
	NetworkDefineXML(XML string) (libvirt.Network, error)
	NetworkCreate(Net libvirt.Network) error
	NetworkDestroy(Net libvirt.Network) error
	NetworkUndefine(Net libvirt.Network) error
	NetworkIsActive(Net libvirt.Network) (int32, error)
	DomainLookupByName(Name string) (libvirt.Domain, error)
	DomainLookupByUUID(UUID libvirt.UUID) (libvirt.Domain, error)
	DomainDefineXML(XML string) (libvirt.Domain, error)
	DomainCreate(Dom libvirt.Domain) error
	DomainShutdown(Dom libvirt.Domain) error
	DomainDestroy(Dom libvirt.Domain) error
	DomainUndefineFlags(Dom libvirt.Domain, Flags libvirt.DomainUndefineFlagsValues) error
	DomainIsActive(Dom libvirt.Domain) (int32, error)
	DomainSnapshotCreateXML(Dom libvirt.Domain, XMLDesc string, Flags uint32) (libvirt.DomainSnapshot, error)
	DomainSnapshotLookupByName(Dom libvirt.Domain, Name string, Flags uint32) (libvirt.DomainSnapshot, error)
	DomainRevertToSnapshot(Snap libvirt.DomainSnapshot, Flags uint32) error
	DomainGetInfo(Dom libvirt.Domain) (uint8, uint64, uint64, uint16, uint64, error)
	Disconnect() error
}

// LibvirtAdapter implements ports.HypervisorPort over pure-Go libvirt RPC.
type LibvirtAdapter struct {
	domClient     libvirtClient
	netClient     libvirtClient
	virtioISOPath string
}

type unixDialer struct {
	path string
}

func (d unixDialer) Dial() (net.Conn, error) {
	return net.DialTimeout("unix", d.path, 5*time.Second)
}

// NewLibvirtAdapter constructs a LibvirtAdapter from explicit domain and network clients.
func NewLibvirtAdapter(domClient, netClient libvirtClient, virtioISOPath string) *LibvirtAdapter {
	return &LibvirtAdapter{
		domClient:     domClient,
		netClient:     netClient,
		virtioISOPath: virtioISOPath,
	}
}

// SetVirtIOISOPath configures an optional virtio-win.iso path attached to Windows VMs.
func (a *LibvirtAdapter) SetVirtIOISOPath(path string) {
	a.virtioISOPath = path
}

// ConnectLibvirt connects to libvirt via socketPath, or auto-detects monolithic
// (/var/run/libvirt/libvirt-sock) or modular (/run/libvirt/virtqemud-sock + virtnetworkd-sock) sockets.
func ConnectLibvirt(socketPath string) (*LibvirtAdapter, error) {
	if strings.TrimSpace(socketPath) != "" {
		client, err := dialAndConnect(socketPath)
		if err != nil {
			return nil, fmt.Errorf("hypervisor: connect libvirt socket %q: %w", socketPath, err)
		}
		return &LibvirtAdapter{domClient: client, netClient: client}, nil
	}

	if _, err := os.Stat(monolithicLibvirtSock); err == nil {
		client, err := dialAndConnect(monolithicLibvirtSock)
		if err != nil {
			return nil, fmt.Errorf("hypervisor: connect %q: %w", monolithicLibvirtSock, err)
		}
		return &LibvirtAdapter{domClient: client, netClient: client}, nil
	}

	domClient, err := dialAndConnect(modularQEMUSock)
	if err != nil {
		return nil, fmt.Errorf("hypervisor: connect modular domain socket %q: %w", modularQEMUSock, err)
	}

	netClient, err := dialAndConnect(modularNetworkSock)
	if err != nil {
		_ = domClient.Disconnect()
		return nil, fmt.Errorf("hypervisor: connect modular network socket %q: %w", modularNetworkSock, err)
	}

	return &LibvirtAdapter{domClient: domClient, netClient: netClient}, nil
}

func dialAndConnect(socketPath string) (*libvirt.Libvirt, error) {
	client := libvirt.NewWithDialer(unixDialer{path: socketPath})
	if err := client.Connect(); err != nil {
		return nil, err
	}
	return client, nil
}

// Close disconnects the underlying libvirt RPC clients.
func (a *LibvirtAdapter) Close() error {
	if a == nil {
		return nil
	}
	var errs []error
	if a.domClient != nil {
		if err := a.domClient.Disconnect(); err != nil {
			errs = append(errs, err)
		}
	}
	if a.netClient != nil && a.netClient != a.domClient {
		if err := a.netClient.Disconnect(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// CreateNetwork defines and activates an isolated libvirt network for a range.
func (a *LibvirtAdapter) CreateNetwork(ctx context.Context, rangeID string, net domain.Network) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	xmlDesc, err := BuildNetworkXML(rangeID, net)
	if err != nil {
		return err
	}

	lvNet, err := a.netClient.NetworkDefineXML(xmlDesc)
	if err != nil {
		return fmt.Errorf("hypervisor: define network %q: %w", NetworkName(rangeID, net.Name), err)
	}

	active, err := a.netClient.NetworkIsActive(lvNet)
	if err != nil {
		return fmt.Errorf("hypervisor: check network active state %q: %w", lvNet.Name, err)
	}
	if active == 0 {
		if err := a.netClient.NetworkCreate(lvNet); err != nil {
			return fmt.Errorf("hypervisor: start network %q: %w", lvNet.Name, err)
		}
	}
	return nil
}

// DestroyNetwork stops and undefines a range's libvirt network.
func (a *LibvirtAdapter) DestroyNetwork(ctx context.Context, rangeID string, networkName string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	fullName := NetworkName(rangeID, networkName)
	lvNet, err := a.netClient.NetworkLookupByName(fullName)
	if err != nil {
		return fmt.Errorf("hypervisor: lookup network %q: %w", fullName, err)
	}

	active, err := a.netClient.NetworkIsActive(lvNet)
	if err == nil && active != 0 {
		if err := a.netClient.NetworkDestroy(lvNet); err != nil {
			return fmt.Errorf("hypervisor: destroy network %q: %w", fullName, err)
		}
	}
	if err := a.netClient.NetworkUndefine(lvNet); err != nil {
		return fmt.Errorf("hypervisor: undefine network %q: %w", fullName, err)
	}
	return nil
}

// CreateVM defines a libvirt KVM domain from spec without starting it.
func (a *LibvirtAdapter) CreateVM(ctx context.Context, spec ports.VMSpec) (domain.VMHandle, error) {
	if err := ctx.Err(); err != nil {
		return domain.VMHandle{}, err
	}

	virtioISO := ""
	if strings.Contains(strings.ToLower(spec.Node.Image), "win") {
		virtioISO = a.virtioISOPath
	}

	xmlDesc, err := BuildDomainXML(spec, virtioISO)
	if err != nil {
		return domain.VMHandle{}, err
	}

	dom, err := a.domClient.DomainDefineXML(xmlDesc)
	if err != nil {
		return domain.VMHandle{}, fmt.Errorf("hypervisor: define domain %q: %w", DomainName(spec.RangeID, spec.Node.ID), err)
	}

	return domain.VMHandle{
		ID:     hex.EncodeToString(dom.UUID[:]),
		Name:   dom.Name,
		NodeID: spec.Node.ID,
	}, nil
}

// StartVM boots a defined domain if it is not already active.
func (a *LibvirtAdapter) StartVM(ctx context.Context, vmID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dom, err := a.lookupDomain(vmID)
	if err != nil {
		return err
	}

	active, err := a.domClient.DomainIsActive(dom)
	if err != nil {
		return fmt.Errorf("hypervisor: check domain active state %q: %w", dom.Name, err)
	}
	if active == 0 {
		if err := a.domClient.DomainCreate(dom); err != nil {
			return fmt.Errorf("hypervisor: start domain %q: %w", dom.Name, err)
		}
	}
	return nil
}

// StopVM sends an ACPI shutdown signal to a running domain.
func (a *LibvirtAdapter) StopVM(ctx context.Context, vmID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dom, err := a.lookupDomain(vmID)
	if err != nil {
		return err
	}

	active, err := a.domClient.DomainIsActive(dom)
	if err != nil {
		return fmt.Errorf("hypervisor: check domain active state %q: %w", dom.Name, err)
	}
	if active != 0 {
		if err := a.domClient.DomainShutdown(dom); err != nil {
			return fmt.Errorf("hypervisor: shutdown domain %q: %w", dom.Name, err)
		}
	}
	return nil
}

// DestroyVM forcefully stops and undefines a domain and its snapshot metadata.
func (a *LibvirtAdapter) DestroyVM(ctx context.Context, vmID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dom, err := a.lookupDomain(vmID)
	if err != nil {
		return err
	}

	active, err := a.domClient.DomainIsActive(dom)
	if err == nil && active != 0 {
		if err := a.domClient.DomainDestroy(dom); err != nil {
			return fmt.Errorf("hypervisor: destroy domain %q: %w", dom.Name, err)
		}
	}
	if err := a.domClient.DomainUndefineFlags(dom, libvirt.DomainUndefineSnapshotsMetadata); err != nil {
		return fmt.Errorf("hypervisor: undefine domain %q: %w", dom.Name, err)
	}
	return nil
}

// SnapshotCreate takes a named libvirt domain snapshot.
func (a *LibvirtAdapter) SnapshotCreate(ctx context.Context, vmID string, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("hypervisor: snapshot name must not be empty")
	}
	dom, err := a.lookupDomain(vmID)
	if err != nil {
		return err
	}

	snapXML := fmt.Sprintf("<domainsnapshot>\n  <name>%s</name>\n</domainsnapshot>\n", xmlEscape(name))
	if _, err := a.domClient.DomainSnapshotCreateXML(dom, snapXML, 0); err != nil {
		return fmt.Errorf("hypervisor: create snapshot %q for %q: %w", name, dom.Name, err)
	}
	return nil
}

// SnapshotRevert reverts a domain to a previously created snapshot.
func (a *LibvirtAdapter) SnapshotRevert(ctx context.Context, vmID string, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dom, err := a.lookupDomain(vmID)
	if err != nil {
		return err
	}
	snap, err := a.domClient.DomainSnapshotLookupByName(dom, name, 0)
	if err != nil {
		return fmt.Errorf("hypervisor: lookup snapshot %q for %q: %w", name, dom.Name, err)
	}
	if err := a.domClient.DomainRevertToSnapshot(snap, 0); err != nil {
		return fmt.Errorf("hypervisor: revert snapshot %q for %q: %w", name, dom.Name, err)
	}
	return nil
}

// GetMetrics queries libvirt runtime state and memory telemetry for vmID.
func (a *LibvirtAdapter) GetMetrics(ctx context.Context, vmID string) (domain.VMMetrics, error) {
	if err := ctx.Err(); err != nil {
		return domain.VMMetrics{}, err
	}
	dom, err := a.lookupDomain(vmID)
	if err != nil {
		return domain.VMMetrics{}, err
	}

	rawState, _, memKiB, _, _, err := a.domClient.DomainGetInfo(dom)
	if err != nil {
		return domain.VMMetrics{}, fmt.Errorf("hypervisor: get domain info %q: %w", dom.Name, err)
	}

	return domain.VMMetrics{
		VMID:     hex.EncodeToString(dom.UUID[:]),
		State:    mapDomainState(libvirt.DomainState(rawState)),
		MemoryMB: memKiB / 1024,
	}, nil
}

func (a *LibvirtAdapter) lookupDomain(vmID string) (libvirt.Domain, error) {
	cleaned := strings.ReplaceAll(strings.TrimSpace(vmID), "-", "")
	if len(cleaned) == 32 {
		if raw, err := hex.DecodeString(cleaned); err == nil && len(raw) == 16 {
			var uuid libvirt.UUID
			copy(uuid[:], raw)
			if dom, err := a.domClient.DomainLookupByUUID(uuid); err == nil {
				return dom, nil
			}
		}
	}
	dom, err := a.domClient.DomainLookupByName(vmID)
	if err != nil {
		return libvirt.Domain{}, fmt.Errorf("hypervisor: lookup domain %q: %w", vmID, err)
	}
	return dom, nil
}

func mapDomainState(s libvirt.DomainState) string {
	switch s {
	case libvirt.DomainRunning:
		return "running"
	case libvirt.DomainPaused:
		return "paused"
	case libvirt.DomainShutdown, libvirt.DomainShutoff:
		return "stopped"
	case libvirt.DomainCrashed:
		return "crashed"
	case libvirt.DomainBlocked:
		return "blocked"
	case libvirt.DomainPmsuspended:
		return "suspended"
	default:
		return "unknown"
	}
}
