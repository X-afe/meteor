// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"context"
	"encoding/hex"
	"encoding/xml"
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

	defaultStopPollInterval = 250 * time.Millisecond
	defaultStopTimeout      = 60 * time.Second
)

var _ ports.HypervisorPort = (*LibvirtAdapter)(nil)

type libvirtClient interface {
	ConnectListAllDomains(NeedResults int32, Flags libvirt.ConnectListAllDomainsFlags) ([]libvirt.Domain, uint32, error)
	ConnectListAllNetworks(NeedResults int32, Flags libvirt.ConnectListAllNetworksFlags) ([]libvirt.Network, uint32, error)
	NetworkLookupByName(Name string) (libvirt.Network, error)
	NetworkGetXMLDesc(Net libvirt.Network, Flags uint32) (string, error)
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
	DomainGetXMLDesc(Dom libvirt.Domain, Flags libvirt.DomainXMLFlags) (string, error)
	DomainDefineXML(XML string) (libvirt.Domain, error)
	DomainCreate(Dom libvirt.Domain) error
	DomainShutdown(Dom libvirt.Domain) error
	DomainDestroy(Dom libvirt.Domain) error
	DomainUndefineFlags(Dom libvirt.Domain, Flags libvirt.DomainUndefineFlagsValues) error
	DomainIsActive(Dom libvirt.Domain) (int32, error)
	DomainGetState(Dom libvirt.Domain, Flags uint32) (int32, int32, error)
	DomainSnapshotCreateXML(Dom libvirt.Domain, XMLDesc string, Flags uint32) (libvirt.DomainSnapshot, error)
	DomainSnapshotLookupByName(Dom libvirt.Domain, Name string, Flags uint32) (libvirt.DomainSnapshot, error)
	DomainSnapshotGetXMLDesc(Snap libvirt.DomainSnapshot, Flags uint32) (string, error)
	DomainSnapshotDelete(Snap libvirt.DomainSnapshot, Flags libvirt.DomainSnapshotDeleteFlags) error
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
	domClient        libvirtClient
	netClient        libvirtClient
	nwfilterClient   libvirtClient
	linkManager      LinkManager
	virtioISOPath    string
	hostAllowPorts   []int
	stopPollInterval time.Duration
	stopTimeout      time.Duration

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
		linkManager:   NewLinuxLinkManager(),
		virtioISOPath: virtioISOPath,
		cpuSamples:    make(map[string]cpuSample),
	}
}

// SetLinkManager configures the Linux bridge 802.1Q VLAN and vEth LinkManager.
func (a *LibvirtAdapter) SetLinkManager(lm LinkManager) {
	a.linkManager = lm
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
			linkManager:    NewLinuxLinkManager(),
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
		linkManager:    NewLinuxLinkManager(),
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
		linkManager:    NewLinuxLinkManager(),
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

// CreateNetwork defines and activates an isolated libvirt network, its 802.1Q VLAN/vEth
// bridge links (when VLANID > 0), and its SDN nwfilter for a range.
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
			_ = a.netClient.NetworkUndefine(lvNet)
			return fmt.Errorf("hypervisor: start network %q: %w", lvNet.Name, err)
		}
	}

	rollbackNetwork := func() {
		if act, actErr := a.netClient.NetworkIsActive(lvNet); actErr == nil && act != 0 {
			_ = a.netClient.NetworkDestroy(lvNet)
		}
		_ = a.netClient.NetworkUndefine(lvNet)
	}

	bridgeName := BridgeName(rangeID, net.Name)
	vethHost, vethPeer := VethPairNames(rangeID, net.Name)
	vlanConfigured := false
	if net.VLANID > 0 {
		if a.linkManager == nil {
			rollbackNetwork()
			return fmt.Errorf("hypervisor: VLAN %d requested for network %q but link manager is not configured", net.VLANID, net.Name)
		}
		if err := a.linkManager.ConfigureBridgeVLAN(ctx, bridgeName, vethHost, vethPeer, net.VLANID); err != nil {
			rollbackNetwork()
			return fmt.Errorf("hypervisor: configure VLAN %d on bridge %q: %w", net.VLANID, bridgeName, err)
		}
		vlanConfigured = true
	}

	egressDeny := net.Egress == "" || strings.EqualFold(strings.TrimSpace(net.Egress), "deny")
	if egressDeny && a.nwfilterClient == nil {
		if vlanConfigured {
			_ = a.linkManager.TeardownBridgeVLAN(ctx, bridgeName, vethHost, net.VLANID)
		}
		rollbackNetwork()
		return fmt.Errorf("hypervisor: nwfilter enforcement required for default-deny network %q but nwfilter client is not configured", net.Name)
	}

	if a.nwfilterClient != nil {
		a.mu.Lock()
		allowPorts := append([]int(nil), a.hostAllowPorts...)
		a.mu.Unlock()
		filterName := NWFilterName(rangeID, net.Name)
		filterXML, err := BuildNWFilterXML(rangeID, net, allowPorts)
		if err != nil {
			if vlanConfigured {
				_ = a.linkManager.TeardownBridgeVLAN(ctx, bridgeName, vethHost, net.VLANID)
			}
			rollbackNetwork()
			return err
		}
		if err := a.defineOrUpdateNWFilter(filterName, filterXML); err != nil {
			if vlanConfigured {
				_ = a.linkManager.TeardownBridgeVLAN(ctx, bridgeName, vethHost, net.VLANID)
			}
			rollbackNetwork()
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

// DestroyNetworkByName stops and undefines a libvirt network by its full libvirt name,
// cleaning up any associated 802.1Q VLAN/vEth links and SDN nwfilter.
func (a *LibvirtAdapter) DestroyNetworkByName(ctx context.Context, fullName string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	lvNet, err := a.netClient.NetworkLookupByName(fullName)
	if err != nil {
		return fmt.Errorf("hypervisor: lookup network %q: %w", fullName, err)
	}

	var errs []error
	if netXML, xmlErr := a.netClient.NetworkGetXMLDesc(lvNet, 0); xmlErr == nil {
		bridgeName, vethHost, vlanID := parseNetworkBridgeMetadata(netXML)
		if vlanID > 0 {
			if a.linkManager == nil {
				errs = append(errs, fmt.Errorf("hypervisor: teardown VLAN %d for %q: link manager is not configured", vlanID, fullName))
			} else if tdErr := a.linkManager.TeardownBridgeVLAN(ctx, bridgeName, vethHost, vlanID); tdErr != nil {
				errs = append(errs, fmt.Errorf("hypervisor: teardown VLAN %d on bridge %q: %w", vlanID, bridgeName, tdErr))
			}
		}
	}

	active, err := a.netClient.NetworkIsActive(lvNet)
	if err == nil && active != 0 {
		if err := a.netClient.NetworkDestroy(lvNet); err != nil {
			errs = append(errs, fmt.Errorf("hypervisor: destroy network %q: %w", fullName, err))
			return errors.Join(errs...)
		}
	}
	if err := a.netClient.NetworkUndefine(lvNet); err != nil {
		errs = append(errs, fmt.Errorf("hypervisor: undefine network %q: %w", fullName, err))
		return errors.Join(errs...)
	}
	if a.nwfilterClient != nil && strings.HasPrefix(fullName, "meteor-") {
		filterName := "meteor-fw-" + strings.TrimPrefix(fullName, "meteor-")
		if nwf, lookupErr := a.nwfilterClient.NwfilterLookupByName(filterName); lookupErr == nil {
			if undefErr := a.nwfilterClient.NwfilterUndefine(nwf); undefErr != nil {
				errs = append(errs, fmt.Errorf("hypervisor: undefine nwfilter %q: %w", filterName, undefErr))
			}
		}
	}
	return errors.Join(errs...)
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
	if spec.EnforceNWFilter && a.nwfilterClient == nil {
		return domain.VMHandle{}, fmt.Errorf("hypervisor: nwfilter enforcement required for domain %q but nwfilter client is not configured", DomainName(spec.RangeID, spec.Node.ID))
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

// StopVM sends an ACPI shutdown signal to a running domain and polls DomainGetState until
// the domain reaches DomainShutoff (or the context deadline expires).
func (a *LibvirtAdapter) StopVM(ctx context.Context, vmID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dom, err := a.lookupDomain(vmID)
	if err != nil {
		return err
	}

	rawState, _, err := a.domClient.DomainGetState(dom, 0)
	if err != nil {
		return fmt.Errorf("hypervisor: get domain state %q: %w", dom.Name, err)
	}
	lastState := libvirt.DomainState(rawState)
	if lastState == libvirt.DomainShutoff {
		return nil
	}

	if err := a.domClient.DomainShutdown(dom); err != nil {
		return fmt.Errorf("hypervisor: shutdown domain %q: %w", dom.Name, err)
	}

	waitCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		waitCtx, cancel = context.WithTimeout(ctx, a.shutdownTimeout())
		defer cancel()
	}

	pollInterval := a.shutdownPollInterval()
	for {
		st, _, stateErr := a.domClient.DomainGetState(dom, 0)
		if stateErr != nil {
			return fmt.Errorf("hypervisor: poll domain state %q: %w", dom.Name, stateErr)
		}
		lastState = libvirt.DomainState(st)
		if lastState == libvirt.DomainShutoff {
			return nil
		}

		timer := time.NewTimer(pollInterval)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return fmt.Errorf("hypervisor: timed out waiting for domain %q to reach shutoff (last state=%s): %w", dom.Name, mapDomainState(lastState), waitCtx.Err())
		case <-timer.C:
		}
	}
}

func (a *LibvirtAdapter) shutdownPollInterval() time.Duration {
	if a.stopPollInterval > 0 {
		return a.stopPollInterval
	}
	return defaultStopPollInterval
}

func (a *LibvirtAdapter) shutdownTimeout() time.Duration {
	if a.stopTimeout > 0 {
		return a.stopTimeout
	}
	return defaultStopTimeout
}

// DestroyVM forcefully stops and undefines a domain along with its snapshots, UEFI NVRAM, and TPM state.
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
	if err := a.undefineDomainCleanly(dom); err != nil {
		return fmt.Errorf("hypervisor: undefine domain %q: %w", dom.Name, err)
	}
	a.mu.Lock()
	delete(a.cpuSamples, hex.EncodeToString(dom.UUID[:]))
	a.mu.Unlock()
	return nil
}

func (a *LibvirtAdapter) undefineDomainCleanly(dom libvirt.Domain) error {
	flagLadder := []libvirt.DomainUndefineFlagsValues{
		libvirt.DomainUndefineSnapshotsMetadata | libvirt.DomainUndefineNvram | libvirt.DomainUndefineTpm,
		libvirt.DomainUndefineSnapshotsMetadata | libvirt.DomainUndefineNvram,
		libvirt.DomainUndefineSnapshotsMetadata,
	}
	var lastErr error
	for i, flags := range flagLadder {
		err := a.domClient.DomainUndefineFlags(dom, flags)
		if err == nil {
			return nil
		}
		lastErr = err
		if i < len(flagLadder)-1 && isUnsupportedUndefineFlagErr(err) {
			continue
		}
		return err
	}
	return lastErr
}

func isUnsupportedUndefineFlagErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "cannot delete inactive domain with nvram") ||
		strings.Contains(msg, "cannot delete inactive domain with tpm") {
		return false
	}
	var lvErr libvirt.Error
	if errors.As(err, &lvErr) {
		switch libvirt.ErrorNumber(lvErr.Code) {
		case libvirt.ErrNoSupport, libvirt.ErrInvalidArg, libvirt.ErrArgumentUnsupported, libvirt.ErrOperationUnsupported:
			return true
		}
	}
	for _, marker := range []string{
		"unsupported flags",
		"unknown flag",
		"invalid argument",
		"flag is not supported",
		"not supported",
		"unsupported",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

type domainSnapshotTargetDoc struct {
	XMLName xml.Name `xml:"domain"`
	OS      struct {
		Firmware string `xml:"firmware,attr"`
		Loader   struct {
			Type string `xml:"type,attr"`
		} `xml:"loader"`
		NVRAM *struct{} `xml:"nvram"`
	} `xml:"os"`
	Devices struct {
		Disks []struct {
			Device string `xml:"device,attr"`
			Driver struct {
				Type string `xml:"type,attr"`
			} `xml:"driver"`
			Source struct {
				File string `xml:"file,attr"`
			} `xml:"source"`
			Target struct {
				Dev string `xml:"dev,attr"`
			} `xml:"target"`
			ReadOnly *struct{} `xml:"readonly"`
		} `xml:"disk"`
	} `xml:"devices"`
}

func isUEFIPflashDomain(doc domainSnapshotTargetDoc) bool {
	return strings.EqualFold(strings.TrimSpace(doc.OS.Firmware), "efi") ||
		strings.EqualFold(strings.TrimSpace(doc.OS.Loader.Type), "pflash") ||
		doc.OS.NVRAM != nil
}

func buildExternalDiskSnapshotXML(name string, doc domainSnapshotTargetDoc) (string, error) {
	var disksXML strings.Builder
	writableCount := 0
	for _, d := range doc.Devices.Disks {
		dev := strings.TrimSpace(d.Target.Dev)
		if dev == "" {
			continue
		}
		if d.Device == "disk" && d.ReadOnly == nil && strings.TrimSpace(d.Source.File) != "" {
			extPath := externalSnapshotDiskPath(d.Source.File, name)
			fmt.Fprintf(
				&disksXML,
				"    <disk name='%s' snapshot='external'>\n      <driver type='qcow2'/>\n      <source file='%s'/>\n    </disk>\n",
				xmlEscape(dev),
				xmlEscape(extPath),
			)
			writableCount++
		} else {
			fmt.Fprintf(&disksXML, "    <disk name='%s' snapshot='no'/>\n", xmlEscape(dev))
		}
	}
	if writableCount == 0 {
		return "", fmt.Errorf("hypervisor: UEFI domain has no writable file disks for external snapshot %q", name)
	}
	return fmt.Sprintf(
		"<domainsnapshot>\n  <name>%s</name>\n  <memory snapshot='no'/>\n  <disks>\n%s  </disks>\n</domainsnapshot>\n",
		xmlEscape(name),
		disksXML.String(),
	), nil
}

func externalSnapshotDiskPath(sourceFile, snapName string) string {
	dir := filepath.Dir(sourceFile)
	base := filepath.Base(sourceFile)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if stem == "" {
		stem = base
	}
	return filepath.Join(dir, fmt.Sprintf("%s.snap-%s.qcow2", stem, sanitizeSnapshotToken(snapName)))
}

func sanitizeSnapshotToken(name string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(name) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._")
	if out == "" {
		return "snap"
	}
	return out
}

// SnapshotCreate takes a named libvirt domain snapshot. BIOS domains use internal snapshots;
// UEFI/pflash domains use disk-only external snapshots (DomainSnapshotCreateDiskOnly).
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

	domXML, err := a.domClient.DomainGetXMLDesc(dom, 0)
	if err != nil {
		return fmt.Errorf("hypervisor: inspect domain XML for snapshot %q on %q: %w", name, dom.Name, err)
	}

	var doc domainSnapshotTargetDoc
	if err := xml.Unmarshal([]byte(domXML), &doc); err != nil {
		return fmt.Errorf("hypervisor: parse domain XML for %q: %w", dom.Name, err)
	}

	if isUEFIPflashDomain(doc) {
		snapXML, err := buildExternalDiskSnapshotXML(name, doc)
		if err != nil {
			return err
		}
		flags := uint32(libvirt.DomainSnapshotCreateDiskOnly | libvirt.DomainSnapshotCreateAtomic)
		if _, err := a.domClient.DomainSnapshotCreateXML(dom, snapXML, flags); err != nil {
			if isUnsupportedUndefineFlagErr(err) {
				if _, retryErr := a.domClient.DomainSnapshotCreateXML(dom, snapXML, uint32(libvirt.DomainSnapshotCreateDiskOnly)); retryErr != nil {
					return fmt.Errorf("hypervisor: create UEFI disk-only snapshot %q for %q: %w", name, dom.Name, retryErr)
				}
				return nil
			}
			return fmt.Errorf("hypervisor: create UEFI disk-only snapshot %q for %q: %w", name, dom.Name, err)
		}
		return nil
	}

	snapXML := fmt.Sprintf("<domainsnapshot>\n  <name>%s</name>\n</domainsnapshot>\n", xmlEscape(name))
	if _, err := a.domClient.DomainSnapshotCreateXML(dom, snapXML, 0); err != nil {
		return fmt.Errorf("hypervisor: create snapshot %q for %q: %w", name, dom.Name, err)
	}
	return nil
}

type snapshotMetadataDoc struct {
	XMLName xml.Name `xml:"domainsnapshot"`
	Memory  struct {
		Snapshot string `xml:"snapshot,attr"`
	} `xml:"memory"`
	Disks struct {
		Disk []struct {
			Name     string `xml:"name,attr"`
			Snapshot string `xml:"snapshot,attr"`
			Source   struct {
				File string `xml:"file,attr"`
			} `xml:"source"`
		} `xml:"disk"`
	} `xml:"disks"`
}

func parseExternalSnapshotMetadata(snapXML string) (isExternal bool, overlayPaths []string) {
	var doc snapshotMetadataDoc
	if err := xml.Unmarshal([]byte(snapXML), &doc); err != nil {
		return false, nil
	}
	for _, d := range doc.Disks.Disk {
		if strings.EqualFold(d.Snapshot, "external") {
			isExternal = true
			if p := strings.TrimSpace(d.Source.File); p != "" {
				overlayPaths = append(overlayPaths, p)
			}
		}
	}
	if !isExternal && strings.EqualFold(doc.Memory.Snapshot, "no") && len(doc.Disks.Disk) > 0 {
		isExternal = true
	}
	return isExternal, overlayPaths
}

func extractEmbeddedDomainXML(snapXML string) string {
	start := strings.Index(snapXML, "<domain")
	if start < 0 {
		return ""
	}
	// Ensure we matched <domain ...> or <domain>, not <domainsnapshot>.
	rest := snapXML[start:]
	for len(rest) > 0 {
		if strings.HasPrefix(rest, "<domain ") || strings.HasPrefix(rest, "<domain>") {
			end := strings.Index(rest, "</domain>")
			if end < 0 {
				return ""
			}
			return rest[:end+len("</domain>")]
		}
		next := strings.Index(rest[1:], "<domain")
		if next < 0 {
			return ""
		}
		rest = rest[1+next:]
	}
	return ""
}

func isUnsupportedExternalRevertErr(err error) bool {
	if err == nil {
		return false
	}
	var lvErr libvirt.Error
	if errors.As(err, &lvErr) {
		switch libvirt.ErrorNumber(lvErr.Code) {
		case libvirt.ErrNoSupport, libvirt.ErrConfigUnsupported, libvirt.ErrOperationUnsupported, libvirt.ErrOperationInvalid:
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	for _, marker := range []string{
		"external snapshot",
		"not supported",
		"unsupported",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// SnapshotRevert reverts a domain to a previously created snapshot, including fallback
// metadata and domain-definition revert handling for UEFI disk-only external snapshots.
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
	revertErr := a.domClient.DomainRevertToSnapshot(snap, 0)
	if revertErr == nil {
		return nil
	}

	if !isUnsupportedExternalRevertErr(revertErr) {
		return fmt.Errorf("hypervisor: revert snapshot %q for %q: %w", name, dom.Name, revertErr)
	}

	snapXML, xmlErr := a.domClient.DomainSnapshotGetXMLDesc(snap, 0)
	if xmlErr != nil {
		return fmt.Errorf("hypervisor: revert snapshot %q for %q: %w", name, dom.Name, revertErr)
	}
	isExternal, overlayPaths := parseExternalSnapshotMetadata(snapXML)
	if !isExternal {
		return fmt.Errorf("hypervisor: revert snapshot %q for %q: %w", name, dom.Name, revertErr)
	}

	embeddedDomainXML := extractEmbeddedDomainXML(snapXML)
	if embeddedDomainXML == "" {
		return fmt.Errorf("hypervisor: external snapshot %q for %q lacks pre-snapshot <domain> XML (original error: %w)", name, dom.Name, revertErr)
	}

	wasActive := false
	if active, actErr := a.domClient.DomainIsActive(dom); actErr == nil && active != 0 {
		wasActive = true
		if err := a.domClient.DomainDestroy(dom); err != nil {
			return fmt.Errorf("hypervisor: stop domain %q before external snapshot revert: %w", dom.Name, err)
		}
	}

	redefined, err := a.domClient.DomainDefineXML(embeddedDomainXML)
	if err != nil {
		return fmt.Errorf("hypervisor: redefine domain %q from snapshot %q: %w", dom.Name, name, err)
	}

	if err := a.domClient.DomainSnapshotDelete(snap, libvirt.DomainSnapshotDeleteMetadataOnly); err != nil {
		return fmt.Errorf("hypervisor: delete external snapshot metadata %q for %q: %w", name, dom.Name, err)
	}

	for _, overlayPath := range overlayPaths {
		if rmErr := os.Remove(overlayPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("hypervisor: remove abandoned external snapshot overlay %q: %w", overlayPath, rmErr)
		}
	}

	if wasActive {
		if err := a.domClient.DomainCreate(redefined); err != nil {
			return fmt.Errorf("hypervisor: restart domain %q after external snapshot revert: %w", dom.Name, err)
		}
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
