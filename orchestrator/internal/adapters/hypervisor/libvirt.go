// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/digitalocean/go-libvirt"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

const (
	monolithicLibvirtSock = "/var/run/libvirt/libvirt-sock"
	modularQEMUSock       = "/run/libvirt/virtqemud-sock"
	modularNetworkSock    = "/run/libvirt/virtnetworkd-sock"
	modularNwfilterSock   = "/run/libvirt/virtnwfilterd-sock"

	uriQEMU     libvirt.ConnectURI = "qemu:///system"
	uriNetwork  libvirt.ConnectURI = "network:///system"
	uriNWFilter libvirt.ConnectURI = "nwfilter:///system"
)

var _ ports.HypervisorPort = (*LibvirtAdapter)(nil)

type libvirtClient interface {
	ConnectListAllDomains(NeedResults int32, Flags libvirt.ConnectListAllDomainsFlags) ([]libvirt.Domain, uint32, error)
	ConnectListAllNetworks(NeedResults int32, Flags libvirt.ConnectListAllNetworksFlags) ([]libvirt.Network, uint32, error)
	NetworkLookupByName(Name string) (libvirt.Network, error)
	NetworkDefineXML(XML string) (libvirt.Network, error)
	NetworkCreate(Net libvirt.Network) error
	NetworkDestroy(Net libvirt.Network) error
	NetworkUndefine(Net libvirt.Network) error
	NetworkIsActive(Net libvirt.Network) (int32, error)
	NwfilterDefineXML(XML string) (libvirt.Nwfilter, error)
	NwfilterLookupByName(Name string) (libvirt.Nwfilter, error)
	NwfilterUndefine(OptNwfilter libvirt.Nwfilter) error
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

type cpuSample struct {
	cpuTimeNS uint64
	sampledAt time.Time
	firstSeen time.Time
}

// LibvirtAdapter implements ports.HypervisorPort over pure-Go libvirt RPC.
type LibvirtAdapter struct {
	domClient      libvirtClient
	netClient      libvirtClient
	nwfilterClient libvirtClient
	virtioISOPath  string
	hostAllowPorts []int

	mu         sync.Mutex
	cpuSamples map[string]cpuSample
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
		cpuSamples:    make(map[string]cpuSample),
	}
}

// SetNWFilterClient configures an optional libvirt nwfilter client (virtnwfilterd on modular hosts).
func (a *LibvirtAdapter) SetNWFilterClient(client libvirtClient) {
	a.nwfilterClient = client
}

// SetVirtIOISOPath configures an optional virtio-win.iso path attached to Windows VMs.
func (a *LibvirtAdapter) SetVirtIOISOPath(path string) {
	a.virtioISOPath = path
}

// SetHostAllowPorts configures management host bridge TCP ports allowed from management-segment VMs.
func (a *LibvirtAdapter) SetHostAllowPorts(ports []int) {
	a.mu.Lock()
	a.hostAllowPorts = append([]int(nil), ports...)
	a.mu.Unlock()
}

// ConnectLibvirt connects to libvirt via socketPath, or auto-detects monolithic
// (/var/run/libvirt/libvirt-sock) or modular (/run/libvirt/virtqemud-sock + virtnetworkd-sock + virtnwfilterd-sock) sockets.
func ConnectLibvirt(socketPath string) (*LibvirtAdapter, error) {
	if trimmed := strings.TrimSpace(socketPath); trimmed != "" {
		if info, err := os.Stat(trimmed); err == nil && info.IsDir() {
			mono := filepath.Join(trimmed, "libvirt-sock")
			if fileExists(mono) {
				return connectMonolithicSocket(mono)
			}
			return connectModularSockets(
				filepath.Join(trimmed, "virtqemud-sock"),
				filepath.Join(trimmed, "virtnetworkd-sock"),
				filepath.Join(trimmed, "virtnwfilterd-sock"),
			)
		}

		uri := inferLibvirtURI(trimmed)
		if uri == uriQEMU {
			dir := filepath.Dir(trimmed)
			netSock := filepath.Join(dir, "virtnetworkd-sock")
			if strings.Contains(strings.ToLower(trimmed), "virtqemud") || fileExists(netSock) {
				return connectModularSockets(
					trimmed,
					netSock,
					filepath.Join(dir, "virtnwfilterd-sock"),
				)
			}
		}
		client, err := dialAndConnect(trimmed, uri)
		if err != nil {
			return nil, fmt.Errorf("hypervisor: connect libvirt socket %q (%s): %w", trimmed, uri, err)
		}
		var nwClient libvirtClient
		if uri == uriQEMU || uri == uriNWFilter {
			nwClient = client
		}
		return &LibvirtAdapter{
			domClient:      client,
			netClient:      client,
			nwfilterClient: nwClient,
			cpuSamples:     make(map[string]cpuSample),
		}, nil
	}

	if fileExists(monolithicLibvirtSock) {
		return connectMonolithicSocket(monolithicLibvirtSock)
	}

	return connectModularSockets(modularQEMUSock, modularNetworkSock, modularNwfilterSock)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func connectMonolithicSocket(sock string) (*LibvirtAdapter, error) {
	client, err := dialAndConnect(sock, uriQEMU)
	if err != nil {
		return nil, fmt.Errorf("hypervisor: connect %q: %w", sock, err)
	}
	return &LibvirtAdapter{
		domClient:      client,
		netClient:      client,
		nwfilterClient: client,
		cpuSamples:     make(map[string]cpuSample),
	}, nil
}

func connectModularSockets(qemuSock, networkSock, nwfilterSock string) (*LibvirtAdapter, error) {
	domClient, err := dialAndConnect(qemuSock, uriQEMU)
	if err != nil {
		return nil, fmt.Errorf("hypervisor: connect modular domain socket %q: %w", qemuSock, err)
	}

	netClient, err := dialAndConnect(networkSock, uriNetwork)
	if err != nil {
		_ = domClient.Disconnect()
		return nil, fmt.Errorf("hypervisor: connect modular network socket %q: %w", networkSock, err)
	}

	nwfilterClient, err := dialAndConnect(nwfilterSock, uriNWFilter)
	if err != nil {
		_ = netClient.Disconnect()
		_ = domClient.Disconnect()
		return nil, fmt.Errorf("hypervisor: connect modular nwfilter socket %q: %w", nwfilterSock, err)
	}

	return &LibvirtAdapter{
		domClient:      domClient,
		netClient:      netClient,
		nwfilterClient: nwfilterClient,
		cpuSamples:     make(map[string]cpuSample),
	}, nil
}

func inferLibvirtURI(socketPath string) libvirt.ConnectURI {
	base := strings.ToLower(socketPath)
	switch {
	case strings.Contains(base, "virtnetworkd"):
		return uriNetwork
	case strings.Contains(base, "virtnwfilterd"):
		return uriNWFilter
	default:
		return uriQEMU
	}
}

func dialAndConnect(socketPath string, uri libvirt.ConnectURI) (*libvirt.Libvirt, error) {
	client := libvirt.NewWithDialer(unixDialer{path: socketPath})
	if err := client.ConnectToURI(uri); err != nil {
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
	if a.nwfilterClient != nil && a.nwfilterClient != a.domClient && a.nwfilterClient != a.netClient {
		if err := a.nwfilterClient.Disconnect(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// CreateNetwork defines and activates an isolated libvirt network and its SDN nwfilter for a range.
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

	if a.nwfilterClient != nil {
		a.mu.Lock()
		allowPorts := append([]int(nil), a.hostAllowPorts...)
		a.mu.Unlock()
		filterName := NWFilterName(rangeID, net.Name)
		filterXML, err := BuildNWFilterXML(rangeID, net, allowPorts)
		if err != nil {
			return err
		}
		if err := a.defineOrUpdateNWFilter(filterName, filterXML); err != nil {
			return fmt.Errorf("hypervisor: define nwfilter %q: %w", filterName, err)
		}
	}
	return nil
}

// UpdateManagementNWFilter updates the libvirt nwfilter for a range network with allowHostPorts.
func (a *LibvirtAdapter) UpdateManagementNWFilter(ctx context.Context, rangeID string, net domain.Network, allowHostPorts []int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if a.nwfilterClient == nil {
		return nil
	}
	filterName := NWFilterName(rangeID, net.Name)
	filterXML, err := BuildNWFilterXML(rangeID, net, allowHostPorts)
	if err != nil {
		return err
	}
	if err := a.defineOrUpdateNWFilter(filterName, filterXML); err != nil {
		return fmt.Errorf("hypervisor: update nwfilter %q: %w", filterName, err)
	}
	return nil
}

func (a *LibvirtAdapter) defineOrUpdateNWFilter(filterName, filterXML string) error {
	if existing, err := a.nwfilterClient.NwfilterLookupByName(filterName); err == nil {
		filterXML = injectNWFilterUUID(filterXML, formatLibvirtUUID(existing.UUID))
	}
	_, err := a.nwfilterClient.NwfilterDefineXML(filterXML)
	return err
}

func formatLibvirtUUID(u libvirt.UUID) string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

func injectNWFilterUUID(filterXML, uuidStr string) string {
	if strings.TrimSpace(uuidStr) == "" || strings.Contains(filterXML, "<uuid>") {
		return filterXML
	}
	idx := strings.Index(filterXML, ">\n")
	if idx < 0 {
		return filterXML
	}
	return filterXML[:idx+2] + "  <uuid>" + uuidStr + "</uuid>\n" + filterXML[idx+2:]
}

// DestroyNetwork stops and undefines a range's libvirt network and its associated SDN nwfilter.
func (a *LibvirtAdapter) DestroyNetwork(ctx context.Context, rangeID string, networkName string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	fullName := NetworkName(rangeID, networkName)
	var errs []error
	if err := a.DestroyNetworkByName(ctx, fullName); err != nil {
		errs = append(errs, err)
	}

	if a.nwfilterClient != nil {
		filterName := NWFilterName(rangeID, networkName)
		if nwf, err := a.nwfilterClient.NwfilterLookupByName(filterName); err == nil {
			if err := a.nwfilterClient.NwfilterUndefine(nwf); err != nil {
				errs = append(errs, fmt.Errorf("hypervisor: undefine nwfilter %q: %w", filterName, err))
			}
		}
	}
	return errors.Join(errs...)
}

// DestroyNetworkByName stops and undefines a libvirt network by its full libvirt name.
func (a *LibvirtAdapter) DestroyNetworkByName(ctx context.Context, fullName string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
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
	if a.nwfilterClient != nil && strings.HasPrefix(fullName, "meteor-") {
		filterName := "meteor-fw-" + strings.TrimPrefix(fullName, "meteor-")
		if nwf, lookupErr := a.nwfilterClient.NwfilterLookupByName(filterName); lookupErr == nil {
			if undefErr := a.nwfilterClient.NwfilterUndefine(nwf); undefErr != nil {
				return fmt.Errorf("hypervisor: undefine nwfilter %q: %w", filterName, undefErr)
			}
		}
	}
	return nil
}

// CreateVM defines a libvirt KVM domain from spec without starting it.
func (a *LibvirtAdapter) CreateVM(ctx context.Context, spec ports.VMSpec) (domain.VMHandle, error) {
	if err := ctx.Err(); err != nil {
		return domain.VMHandle{}, err
	}

	virtioISO := ""
	if isWindowsSpec(spec) {
		virtioISO = spec.VirtIOISOPath
		if virtioISO == "" {
			virtioISO = a.virtioISOPath
		}
	}
	if a.nwfilterClient != nil {
		spec.EnforceNWFilter = true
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
	a.mu.Lock()
	delete(a.cpuSamples, hex.EncodeToString(dom.UUID[:]))
	a.mu.Unlock()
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

// GetMetrics queries libvirt runtime state, CPU utilization delta, memory, and uptime for vmID.
func (a *LibvirtAdapter) GetMetrics(ctx context.Context, vmID string) (domain.VMMetrics, error) {
	if err := ctx.Err(); err != nil {
		return domain.VMMetrics{}, err
	}
	dom, err := a.lookupDomain(vmID)
	if err != nil {
		return domain.VMMetrics{}, err
	}

	rawState, _, memKiB, nrVirtCPU, cpuTimeNS, err := a.domClient.DomainGetInfo(dom)
	if err != nil {
		return domain.VMMetrics{}, fmt.Errorf("hypervisor: get domain info %q: %w", dom.Name, err)
	}

	idHex := hex.EncodeToString(dom.UUID[:])
	state := mapDomainState(libvirt.DomainState(rawState))
	now := time.Now().UTC()
	var cpuPct float64
	var uptimeSec uint64

	a.mu.Lock()
	if a.cpuSamples == nil {
		a.cpuSamples = make(map[string]cpuSample)
	}
	if state == "running" {
		prev, ok := a.cpuSamples[idHex]
		if !ok {
			// Estimate minimal initial uptime if CPU time has already accumulated, and backdate
			// firstSeen so subsequent polls remain monotonic.
			if nrVirtCPU > 0 && cpuTimeNS > 0 {
				uptimeSec = max(1, (cpuTimeNS/uint64(nrVirtCPU))/1_000_000_000)
			}
			a.cpuSamples[idHex] = cpuSample{
				cpuTimeNS: cpuTimeNS,
				sampledAt: now,
				firstSeen: now.Add(-time.Duration(uptimeSec) * time.Second),
			}
		} else {
			wallNS := now.Sub(prev.sampledAt).Nanoseconds()
			if wallNS > 0 && cpuTimeNS >= prev.cpuTimeNS && nrVirtCPU > 0 {
				deltaCPU := float64(cpuTimeNS - prev.cpuTimeNS)
				cpuPct = (deltaCPU / (float64(wallNS) * float64(nrVirtCPU))) * 100.0
				if cpuPct > 100.0 {
					cpuPct = 100.0
				}
			}
			uptimeSec = uint64(now.Sub(prev.firstSeen).Seconds())
			if uptimeSec == 0 && cpuTimeNS > 0 {
				uptimeSec = 1
			}
			a.cpuSamples[idHex] = cpuSample{
				cpuTimeNS: cpuTimeNS,
				sampledAt: now,
				firstSeen: prev.firstSeen,
			}
		}
	} else {
		delete(a.cpuSamples, idHex)
	}
	a.mu.Unlock()

	return domain.VMMetrics{
		VMID:      idHex,
		State:     state,
		CPUPct:    cpuPct,
		MemoryMB:  memKiB / 1024,
		UptimeSec: uptimeSec,
	}, nil
}

// ListManagedDomains returns all libvirt domains with the "meteor-" naming prefix.
func (a *LibvirtAdapter) ListManagedDomains(ctx context.Context) ([]domain.VMHandle, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	doms, _, err := a.domClient.ConnectListAllDomains(1, 0)
	if err != nil {
		return nil, fmt.Errorf("hypervisor: list domains: %w", err)
	}
	out := make([]domain.VMHandle, 0)
	for _, d := range doms {
		if strings.HasPrefix(d.Name, "meteor-") {
			out = append(out, domain.VMHandle{
				ID:   hex.EncodeToString(d.UUID[:]),
				Name: d.Name,
			})
		}
	}
	return out, nil
}

// ListManagedNetworks returns all libvirt networks with the "meteor-" naming prefix.
func (a *LibvirtAdapter) ListManagedNetworks(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	nets, _, err := a.netClient.ConnectListAllNetworks(1, 0)
	if err != nil {
		return nil, fmt.Errorf("hypervisor: list networks: %w", err)
	}
	out := make([]string, 0)
	for _, n := range nets {
		if strings.HasPrefix(n.Name, "meteor-") {
			out = append(out, n.Name)
		}
	}
	return out, nil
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
