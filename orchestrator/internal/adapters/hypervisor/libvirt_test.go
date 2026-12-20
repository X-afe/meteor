// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/digitalocean/go-libvirt"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type fakeLibvirtClient struct {
	networks         map[string]libvirt.Network
	netActive        map[string]bool
	netXMLs          map[string]string
	nwfilters        map[string]libvirt.Nwfilter
	nwfilterXMLs     map[string]string
	domains          map[string]libvirt.Domain
	domActive        map[string]bool
	domXMLs          map[string]string
	domStateSeq      map[string][]libvirt.DomainState
	shutdownCalls    []string
	undefineCalls    []libvirt.DomainUndefineFlagsValues
	undefineErrFn    func(dom libvirt.Domain, flags libvirt.DomainUndefineFlagsValues) error
	snapshots        map[string]map[string]libvirt.DomainSnapshot
	snapshotXMLs     map[string]map[string]string
	snapshotFlags    map[string]uint32
	deletedSnaps     []string
	deletedSnapFlags []libvirt.DomainSnapshotDeleteFlags
	revertOps        []string
	defineErr        error
	revertErr        error
	revertedSnaps    []string
	nextDomID        int32
	cpuTimeNS        uint64
}

func newFakeLibvirtClient() *fakeLibvirtClient {
	return &fakeLibvirtClient{
		networks:      make(map[string]libvirt.Network),
		netActive:     make(map[string]bool),
		netXMLs:       make(map[string]string),
		nwfilters:     make(map[string]libvirt.Nwfilter),
		nwfilterXMLs:  make(map[string]string),
		domains:       make(map[string]libvirt.Domain),
		domActive:     make(map[string]bool),
		domXMLs:       make(map[string]string),
		domStateSeq:   make(map[string][]libvirt.DomainState),
		snapshots:     make(map[string]map[string]libvirt.DomainSnapshot),
		snapshotXMLs:  make(map[string]map[string]string),
		snapshotFlags: make(map[string]uint32),
		nextDomID:     1,
		cpuTimeNS:     2_000_000_000,
	}
}

type fakeLinkManager struct {
	configured []string
	torndown   []string
	failConfig error
	failTear   error
}

func (f *fakeLinkManager) ConfigureBridgeVLAN(_ context.Context, bridgeName, vethHost, vethPeer string, vlanID int) error {
	f.configured = append(f.configured, fmt.Sprintf("%s:%s:%s:%d", bridgeName, vethHost, vethPeer, vlanID))
	return f.failConfig
}

func (f *fakeLinkManager) TeardownBridgeVLAN(_ context.Context, bridgeName, vethHost string, vlanID int) error {
	f.torndown = append(f.torndown, fmt.Sprintf("%s:%s:%d", bridgeName, vethHost, vlanID))
	return f.failTear
}

func extractXMLTag(xmlDesc, tag string) string {
	openTag := "<" + tag + ">"
	closeTag := "</" + tag + ">"
	start := strings.Index(xmlDesc, openTag)
	if start < 0 {
		return ""
	}
	rest := xmlDesc[start+len(openTag):]
	end := strings.Index(rest, closeTag)
	if end < 0 {
		return ""
	}
	return rest[:end]
}

func (f *fakeLibvirtClient) ConnectListAllNetworks(_ int32, _ libvirt.ConnectListAllNetworksFlags) ([]libvirt.Network, uint32, error) {
	out := make([]libvirt.Network, 0, len(f.networks))
	for _, n := range f.networks {
		out = append(out, n)
	}
	return out, uint32(len(out)), nil
}

func (f *fakeLibvirtClient) ConnectListAllDomains(_ int32, _ libvirt.ConnectListAllDomainsFlags) ([]libvirt.Domain, uint32, error) {
	out := make([]libvirt.Domain, 0, len(f.domains))
	for _, d := range f.domains {
		out = append(out, d)
	}
	return out, uint32(len(out)), nil
}

func (f *fakeLibvirtClient) NwfilterDefineXML(xmlDesc string) (libvirt.Nwfilter, error) {
	start := strings.Index(xmlDesc, "name='")
	if start < 0 {
		return libvirt.Nwfilter{}, errors.New("missing filter name")
	}
	rest := xmlDesc[start+len("name='"):]
	end := strings.IndexByte(rest, '\'')
	name := rest[:end]

	var uuid libvirt.UUID
	copy(uuid[:], fmt.Sprintf("%-16s", name))
	if existing, exists := f.nwfilters[name]; exists {
		wantUUID := formatLibvirtUUID(existing.UUID)
		if !strings.Contains(xmlDesc, "<uuid>"+wantUUID+"</uuid>") {
			return libvirt.Nwfilter{}, fmt.Errorf("operation failed: filter '%s' already exists with uuid %s", name, wantUUID)
		}
		uuid = existing.UUID
	}

	nwf := libvirt.Nwfilter{Name: name, UUID: uuid}
	f.nwfilters[name] = nwf
	f.nwfilterXMLs[name] = xmlDesc
	return nwf, nil
}

func (f *fakeLibvirtClient) NwfilterLookupByName(name string) (libvirt.Nwfilter, error) {
	nwf, ok := f.nwfilters[name]
	if !ok {
		return libvirt.Nwfilter{}, fmt.Errorf("nwfilter %q not found", name)
	}
	return nwf, nil
}

func (f *fakeLibvirtClient) NwfilterUndefine(nwf libvirt.Nwfilter) error {
	delete(f.nwfilters, nwf.Name)
	delete(f.nwfilterXMLs, nwf.Name)
	return nil
}

func (f *fakeLibvirtClient) NetworkLookupByName(name string) (libvirt.Network, error) {
	n, ok := f.networks[name]
	if !ok {
		return libvirt.Network{}, fmt.Errorf("network %q not found", name)
	}
	return n, nil
}

func (f *fakeLibvirtClient) NetworkGetXMLDesc(net libvirt.Network, _ uint32) (string, error) {
	xmlDesc, ok := f.netXMLs[net.Name]
	if !ok {
		return "", fmt.Errorf("network xml %q not found", net.Name)
	}
	return xmlDesc, nil
}

func (f *fakeLibvirtClient) NetworkDefineXML(xmlDesc string) (libvirt.Network, error) {
	name := extractXMLTag(xmlDesc, "name")
	n := libvirt.Network{Name: name}
	f.networks[name] = n
	f.netXMLs[name] = xmlDesc
	return n, nil
}

func (f *fakeLibvirtClient) NetworkCreate(net libvirt.Network) error {
	f.netActive[net.Name] = true
	return nil
}

func (f *fakeLibvirtClient) NetworkDestroy(net libvirt.Network) error {
	f.netActive[net.Name] = false
	return nil
}

func (f *fakeLibvirtClient) NetworkUndefine(net libvirt.Network) error {
	delete(f.networks, net.Name)
	delete(f.netActive, net.Name)
	delete(f.netXMLs, net.Name)
	return nil
}

func (f *fakeLibvirtClient) NetworkIsActive(net libvirt.Network) (int32, error) {
	if f.netActive[net.Name] {
		return 1, nil
	}
	return 0, nil
}

func (f *fakeLibvirtClient) DomainLookupByName(name string) (libvirt.Domain, error) {
	d, ok := f.domains[name]
	if !ok {
		return libvirt.Domain{}, fmt.Errorf("domain %q not found", name)
	}
	return d, nil
}

func (f *fakeLibvirtClient) DomainLookupByUUID(uuid libvirt.UUID) (libvirt.Domain, error) {
	for _, d := range f.domains {
		if d.UUID == uuid {
			return d, nil
		}
	}
	return libvirt.Domain{}, errors.New("domain uuid not found")
}

func (f *fakeLibvirtClient) DomainGetXMLDesc(dom libvirt.Domain, _ libvirt.DomainXMLFlags) (string, error) {
	xmlDesc, ok := f.domXMLs[dom.Name]
	if !ok {
		return "", fmt.Errorf("domain xml %q not found", dom.Name)
	}
	return xmlDesc, nil
}

func (f *fakeLibvirtClient) DomainDefineXML(xmlDesc string) (libvirt.Domain, error) {
	f.revertOps = append(f.revertOps, "define")
	if f.defineErr != nil {
		return libvirt.Domain{}, f.defineErr
	}
	name := extractXMLTag(xmlDesc, "name")
	var uuid libvirt.UUID
	copy(uuid[:], fmt.Sprintf("%-16s", name))
	d := libvirt.Domain{Name: name, UUID: uuid, ID: f.nextDomID}
	f.nextDomID++
	f.domains[name] = d
	f.domXMLs[name] = xmlDesc
	return d, nil
}

func (f *fakeLibvirtClient) DomainCreate(dom libvirt.Domain) error {
	f.domActive[dom.Name] = true
	return nil
}

func (f *fakeLibvirtClient) DomainShutdown(dom libvirt.Domain) error {
	f.shutdownCalls = append(f.shutdownCalls, dom.Name)
	if len(f.domStateSeq[dom.Name]) == 0 {
		f.domActive[dom.Name] = false
	}
	return nil
}

func (f *fakeLibvirtClient) DomainDestroy(dom libvirt.Domain) error {
	f.domActive[dom.Name] = false
	return nil
}

func (f *fakeLibvirtClient) DomainUndefineFlags(dom libvirt.Domain, flags libvirt.DomainUndefineFlagsValues) error {
	f.undefineCalls = append(f.undefineCalls, flags)
	if f.undefineErrFn != nil {
		if err := f.undefineErrFn(dom, flags); err != nil {
			return err
		}
	}
	if strings.Contains(f.domXMLs[dom.Name], "firmware='efi'") && flags&libvirt.DomainUndefineNvram == 0 {
		return libvirt.Error{
			Code:    uint32(libvirt.ErrOperationInvalid),
			Message: "Requested operation is not valid: cannot delete inactive domain with nvram",
		}
	}
	delete(f.domains, dom.Name)
	delete(f.domActive, dom.Name)
	delete(f.domXMLs, dom.Name)
	return nil
}

func (f *fakeLibvirtClient) DomainIsActive(dom libvirt.Domain) (int32, error) {
	if f.domActive[dom.Name] {
		return 1, nil
	}
	return 0, nil
}

func (f *fakeLibvirtClient) DomainGetState(dom libvirt.Domain, _ uint32) (int32, int32, error) {
	if seq := f.domStateSeq[dom.Name]; len(seq) > 0 {
		next := seq[0]
		if len(seq) > 1 {
			f.domStateSeq[dom.Name] = seq[1:]
		}
		if next == libvirt.DomainShutoff {
			f.domActive[dom.Name] = false
		}
		return int32(next), 0, nil
	}
	if f.domActive[dom.Name] {
		return int32(libvirt.DomainRunning), 0, nil
	}
	return int32(libvirt.DomainShutoff), 0, nil
}

func (f *fakeLibvirtClient) DomainSnapshotCreateXML(dom libvirt.Domain, xmlDesc string, flags uint32) (libvirt.DomainSnapshot, error) {
	if strings.Contains(f.domXMLs[dom.Name], "firmware='efi'") && flags&uint32(libvirt.DomainSnapshotCreateDiskOnly) == 0 {
		return libvirt.DomainSnapshot{}, libvirt.Error{
			Code:    uint32(libvirt.ErrOperationUnsupported),
			Message: "Operation not supported: internal snapshots of a VM with pflash based firmware are not supported",
		}
	}
	snapName := extractXMLTag(xmlDesc, "name")
	snap := libvirt.DomainSnapshot{Name: snapName, Dom: dom}
	if f.snapshots[dom.Name] == nil {
		f.snapshots[dom.Name] = make(map[string]libvirt.DomainSnapshot)
	}
	if f.snapshotXMLs[dom.Name] == nil {
		f.snapshotXMLs[dom.Name] = make(map[string]string)
	}
	// Mirror libvirt behavior by embedding the pre-snapshot <domain> XML inside <domainsnapshot>.
	storedXML := strings.Replace(xmlDesc, "</domainsnapshot>", f.domXMLs[dom.Name]+"\n</domainsnapshot>", 1)
	f.snapshots[dom.Name][snapName] = snap
	f.snapshotXMLs[dom.Name][snapName] = storedXML
	f.snapshotFlags[dom.Name+"/"+snapName] = flags
	return snap, nil
}

func (f *fakeLibvirtClient) DomainSnapshotLookupByName(dom libvirt.Domain, name string, _ uint32) (libvirt.DomainSnapshot, error) {
	snap, ok := f.snapshots[dom.Name][name]
	if !ok {
		return libvirt.DomainSnapshot{}, fmt.Errorf("snapshot %q not found", name)
	}
	return snap, nil
}

func (f *fakeLibvirtClient) DomainSnapshotGetXMLDesc(snap libvirt.DomainSnapshot, _ uint32) (string, error) {
	xmlDesc, ok := f.snapshotXMLs[snap.Dom.Name][snap.Name]
	if !ok {
		return "", fmt.Errorf("snapshot xml %q not found", snap.Name)
	}
	return xmlDesc, nil
}

func (f *fakeLibvirtClient) DomainSnapshotDelete(snap libvirt.DomainSnapshot, flags libvirt.DomainSnapshotDeleteFlags) error {
	f.revertOps = append(f.revertOps, "snapshot-delete")
	f.deletedSnaps = append(f.deletedSnaps, snap.Name)
	f.deletedSnapFlags = append(f.deletedSnapFlags, flags)
	delete(f.snapshots[snap.Dom.Name], snap.Name)
	delete(f.snapshotXMLs[snap.Dom.Name], snap.Name)
	return nil
}

func (f *fakeLibvirtClient) DomainRevertToSnapshot(snap libvirt.DomainSnapshot, _ uint32) error {
	if f.revertErr != nil {
		return f.revertErr
	}
	f.revertedSnaps = append(f.revertedSnaps, snap.Name)
	return nil
}

func (f *fakeLibvirtClient) DomainGetInfo(dom libvirt.Domain) (uint8, uint64, uint64, uint16, uint64, error) {
	state := uint8(libvirt.DomainShutoff)
	if f.domActive[dom.Name] {
		state = uint8(libvirt.DomainRunning)
	}
	f.cpuTimeNS += 50_000_000
	return state, 4096 * 1024, 2048 * 1024, 2, f.cpuTimeNS, nil
}

func (f *fakeLibvirtClient) Disconnect() error {
	return nil
}

func TestBuildNetworkXML(t *testing.T) {
	br := BridgeName("range-01", "corp-vlan10")
	if len(br) > 15 {
		t.Fatalf("bridge name %q exceeds 15-char IFNAMSIZ limit", br)
	}

	xmlStr, err := BuildNetworkXML("range-01", domain.Network{
		Name:   "corp-vlan10",
		CIDR:   "192.168.10.0/24",
		VLANID: 10,
		Egress: "deny",
	})
	if err != nil {
		t.Fatalf("BuildNetworkXML failed: %v", err)
	}
	if strings.Contains(xmlStr, "<forward") {
		t.Fatalf("default-deny network must not contain <forward>:\n%s", xmlStr)
	}
	if strings.Contains(xmlStr, "<portgroup") {
		t.Fatalf("standard linux bridge network must not contain invalid <portgroup><vlan>:\n%s", xmlStr)
	}
	if !strings.Contains(xmlStr, "<ip address='192.168.10.1' prefix='24'/>") {
		t.Fatalf("expected bridge gateway IP in XML:\n%s", xmlStr)
	}
	if !strings.Contains(xmlStr, "Project=Meteor range=range-01 segment=corp-vlan10 vlan=10") {
		t.Fatalf("expected Project=Meteor description with vlan metadata in XML:\n%s", xmlStr)
	}
	vethHost, vethPeer := VethPairNames("range-01", "corp-vlan10")
	for _, want := range []string{
		"<vlan><tag id='10'/></vlan>",
		fmt.Sprintf("<veth host='%s' peer='%s'/>", vethHost, vethPeer),
	} {
		if !strings.Contains(xmlStr, want) {
			t.Fatalf("expected %q in VLAN network XML:\n%s", want, xmlStr)
		}
	}

	noVLANXML, err := BuildNetworkXML("range-01", domain.Network{
		Name:   "mgmt-net",
		CIDR:   "10.250.0.0/24",
		Egress: "deny",
	})
	if err != nil {
		t.Fatalf("BuildNetworkXML(no vlan): %v", err)
	}
	if strings.Contains(noVLANXML, "<vlan>") {
		t.Fatalf("network with VLANID=0 must not emit <vlan> metadata:\n%s", noVLANXML)
	}

	filterXML, err := BuildNWFilterXML("range-01", domain.Network{
		Name:       "mgmt-net",
		CIDR:       "10.250.0.0/24",
		Management: true,
		Egress:     "deny",
	}, nil)
	if err != nil {
		t.Fatalf("BuildNWFilterXML failed: %v", err)
	}
	for _, want := range []string{
		"name='meteor-fw-range-01-mgmt-net'",
		"dstportstart='50051'",
		"dstportstart='8443'",
		"<rule action='accept' direction='inout' priority='300' statematch='false'>",
		"<rule action='drop' direction='inout' priority='900'>",
	} {
		if !strings.Contains(filterXML, want) {
			t.Fatalf("expected %q in nwfilter XML:\n%s", want, filterXML)
		}
	}

	if _, err := BuildNetworkXML("range-01", domain.Network{Name: "bad", CIDR: "not-a-cidr", Egress: "deny"}); err == nil {
		t.Fatalf("expected error for invalid CIDR")
	}

	if strings.Contains(filterXML, "32768") || strings.Contains(filterXML, "60999") {
		t.Fatalf("nwfilter must not expose TCP 32768-60999 broadly:\n%s", filterXML)
	}

	natFilter, err := BuildNWFilterXML("range-01", domain.Network{
		Name:       "nat-mgmt",
		CIDR:       "10.250.1.0/24",
		Management: true,
		Egress:     "nat",
	}, []int{50051, 9443, 41234})
	if err != nil {
		t.Fatalf("BuildNWFilterXML(nat): %v", err)
	}
	for _, want := range []string{"dstportstart='9443'", "dstportstart='41234'"} {
		if !strings.Contains(natFilter, want) {
			t.Fatalf("expected custom/staging port %q in nwfilter:\n%s", want, natFilter)
		}
	}
	if strings.Contains(natFilter, "priority='900'") {
		t.Fatalf("egress=nat nwfilter must not emit catch-all priority=900 drop:\n%s", natFilter)
	}
}

func TestInferLibvirtURI(t *testing.T) {
	if got := inferLibvirtURI("/run/libvirt/virtnetworkd-sock"); got != uriNetwork {
		t.Fatalf("got %q, want %q", got, uriNetwork)
	}
	if got := inferLibvirtURI("/run/libvirt/virtnwfilterd-sock"); got != uriNWFilter {
		t.Fatalf("got %q, want %q", got, uriNWFilter)
	}
	if got := inferLibvirtURI("/run/libvirt/virtqemud-sock"); got != uriQEMU {
		t.Fatalf("got %q, want %q", got, uriQEMU)
	}
}

func TestBuildDomainXML(t *testing.T) {
	spec := ports.VMSpec{
		RangeID:         "lab1",
		OverlayQCOW2:    "/tmp/lab1/win01.qcow2",
		SeedISOPath:     "/tmp/lab1/win01-unattend.iso",
		EnforceNWFilter: true,
		Node: domain.Node{
			ID:    "target-win01",
			Image: "win2022-base",
			VCPU:  2,
			RAMMB: 4096,
			Interfaces: []domain.NodeInterface{
				{Network: "mgmt-net", IP: "10.250.0.10"},
				{Network: "corp-vlan10", IP: "192.168.10.10"},
			},
			Roles: []string{"target"},
		},
	}

	xmlStr, err := BuildDomainXML(spec, "/home/user/.meteor/images/virtio-win.iso")
	if err != nil {
		t.Fatalf("BuildDomainXML failed: %v", err)
	}
	for _, want := range []string{
		"<name>meteor-lab1-target-win01</name>",
		"<description>Project=Meteor range=lab1 node=target-win01</description>",
		"<memory unit='MiB'>4096</memory>",
		"<vcpu placement='static'>2</vcpu>",
		"<os firmware='efi'>",
		"<hyperv mode='custom'>",
		"/tmp/lab1/win01.qcow2",
		"/tmp/lab1/win01-unattend.iso",
		"/home/user/.meteor/images/virtio-win.iso",
		domain.DeterministicMAC("lab1", "target-win01", 0),
		"<source network='meteor-lab1-mgmt-net'/>",
		"<filterref filter='meteor-fw-lab1-mgmt-net'/>",
		"<source network='meteor-lab1-corp-vlan10'/>",
		"<filterref filter='meteor-fw-lab1-corp-vlan10'/>",
	} {
		if !strings.Contains(xmlStr, want) {
			t.Fatalf("expected %q in domain XML:\n%s", want, xmlStr)
		}
	}

	// Linux VMs must never attach virtio-win.iso even if VirtIOISOPath is passed.
	linuxSpec := spec
	linuxSpec.Node.ID = "attacker-bot"
	linuxSpec.Node.Image = "ubuntu-24.04-base"
	linuxSpec.VirtIOISOPath = "/home/user/.meteor/images/virtio-win.iso"
	linuxXML, err := BuildDomainXML(linuxSpec, "/home/user/.meteor/images/virtio-win.iso")
	if err != nil {
		t.Fatalf("BuildDomainXML(linux): %v", err)
	}
	if strings.Contains(linuxXML, "virtio-win.iso") || strings.Contains(linuxXML, "dev='sdb'") || strings.Contains(linuxXML, "firmware='efi'") || strings.Contains(linuxXML, "bus='sata'") {
		t.Fatalf("Linux domain XML must not attach virtio-win.iso, Windows EFI, or SATA CDROM:\n%s", linuxXML)
	}
	for _, want := range []string{"<target dev='vdb' bus='virtio'/>", "<sysinfo type='smbios'>", "<entry name='serial'>ds=nocloud</entry>", "<smbios mode='sysinfo'/>"} {
		if !strings.Contains(linuxXML, want) {
			t.Fatalf("expected %q in Linux domain XML:\n%s", want, linuxXML)
		}
	}

	// Explicit OS="windows" must work even when Node.Image does not contain "win", and EnableTPM emits <tpm>.
	nonWinNameSpec := spec
	nonWinNameSpec.OS = "windows"
	nonWinNameSpec.EnableTPM = true
	nonWinNameSpec.Node.Image = "server2022-eval"
	nonWinNameXML, err := BuildDomainXML(nonWinNameSpec, "/home/user/.meteor/images/virtio-win.iso")
	if err != nil {
		t.Fatalf("BuildDomainXML(OS=windows, non-win image): %v", err)
	}
	for _, want := range []string{"<os firmware='efi'>", "<hyperv mode='custom'>", "virtio-win.iso", "<tpm model='tpm-crb'>", "<backend type='emulator' version='2.0'/>"} {
		if !strings.Contains(nonWinNameXML, want) {
			t.Fatalf("expected %q in domain XML for OS=windows + EnableTPM:\n%s", want, nonWinNameXML)
		}
	}
}

func TestLibvirtAdapterLifecycle(t *testing.T) {
	fake := newFakeLibvirtClient()
	hv := NewLibvirtAdapter(fake, fake, "/opt/virtio-win.iso")
	hv.SetNWFilterClient(fake)
	defer func() { _ = hv.Close() }()

	ctx := context.Background()
	netSpec := domain.Network{Name: "mgmt-net", CIDR: "10.250.0.0/24", Management: true, Egress: "deny"}

	if err := hv.CreateNetwork(ctx, "lab1", netSpec); err != nil {
		t.Fatalf("CreateNetwork failed: %v", err)
	}
	if !fake.netActive["meteor-lab1-mgmt-net"] {
		t.Fatalf("expected network to be active")
	}
	if _, ok := fake.nwfilters["meteor-fw-lab1-mgmt-net"]; !ok {
		t.Fatalf("expected nwfilter to be defined")
	}
	if err := hv.UpdateManagementNWFilter(ctx, "lab1", netSpec, []int{50051, 8443, 41745}); err != nil {
		t.Fatalf("UpdateManagementNWFilter failed: %v", err)
	}
	if !strings.Contains(fake.nwfilterXMLs["meteor-fw-lab1-mgmt-net"], "dstportstart='41745'") || !strings.Contains(fake.nwfilterXMLs["meteor-fw-lab1-mgmt-net"], "<uuid>") {
		t.Fatalf("expected updated staging port and preserved UUID in nwfilter XML:\n%s", fake.nwfilterXMLs["meteor-fw-lab1-mgmt-net"])
	}

	handle, err := hv.CreateVM(ctx, ports.VMSpec{
		RangeID:      "lab1",
		OverlayQCOW2: "/var/lib/meteor/win01.qcow2",
		SeedISOPath:  "/var/lib/meteor/win01.iso",
		Node: domain.Node{
			ID:    "target-win01",
			Image: "win2022-base",
			VCPU:  2,
			RAMMB: 4096,
			Interfaces: []domain.NodeInterface{
				{Network: "mgmt-net", IP: "10.250.0.10"},
			},
			Roles: []string{"target"},
		},
	})
	if err != nil {
		t.Fatalf("CreateVM failed: %v", err)
	}
	if handle.Name != "meteor-lab1-target-win01" || len(handle.ID) != 32 {
		t.Fatalf("unexpected VMHandle: %+v", handle)
	}
	if !strings.Contains(fake.domXMLs[handle.Name], "/opt/virtio-win.iso") {
		t.Fatalf("expected virtio-win.iso attached for Windows image")
	}

	if err := hv.StartVM(ctx, handle.ID); err != nil {
		t.Fatalf("StartVM failed: %v", err)
	}
	// Simulate an already-running VM with accumulated CPU time (e.g., 10s across 2 vCPUs = 5s uptime).
	fake.cpuTimeNS = 10_000_000_000
	firstMetrics, err := hv.GetMetrics(ctx, handle.ID)
	if err != nil {
		t.Fatalf("first GetMetrics failed: %v", err)
	}
	time.Sleep(15 * time.Millisecond)
	metrics, err := hv.GetMetrics(ctx, handle.ID)
	if err != nil {
		t.Fatalf("GetMetrics failed: %v", err)
	}
	if metrics.UptimeSec < firstMetrics.UptimeSec {
		t.Fatalf("expected monotonic UptimeSec across polls: poll1=%d poll2=%d", firstMetrics.UptimeSec, metrics.UptimeSec)
	}
	if metrics.State != "running" || metrics.MemoryMB != 2048 || metrics.CPUPct <= 0 || metrics.UptimeSec == 0 {
		t.Fatalf("unexpected metrics: %+v", metrics)
	}

	doms, err := hv.ListManagedDomains(ctx)
	if err != nil || len(doms) != 1 {
		t.Fatalf("ListManagedDomains failed: doms=%+v err=%v", doms, err)
	}
	nets, err := hv.ListManagedNetworks(ctx)
	if err != nil || len(nets) != 1 {
		t.Fatalf("ListManagedNetworks failed: nets=%+v err=%v", nets, err)
	}

	if err := hv.SnapshotCreate(ctx, handle.ID, "clean-baseline"); err != nil {
		t.Fatalf("SnapshotCreate failed: %v", err)
	}
	if err := hv.SnapshotRevert(ctx, handle.ID, "clean-baseline"); err != nil {
		t.Fatalf("SnapshotRevert failed: %v", err)
	}
	if len(fake.revertedSnaps) != 1 || fake.revertedSnaps[0] != "clean-baseline" {
		t.Fatalf("unexpected reverted snapshots: %+v", fake.revertedSnaps)
	}

	if err := hv.StopVM(ctx, handle.ID); err != nil {
		t.Fatalf("StopVM failed: %v", err)
	}
	stoppedMetrics, err := hv.GetMetrics(ctx, handle.ID)
	if err != nil {
		t.Fatalf("GetMetrics after stop failed: %v", err)
	}
	if stoppedMetrics.State != "stopped" {
		t.Fatalf("expected stopped state, got %q", stoppedMetrics.State)
	}

	// Re-seed cpuSamples via GetMetrics and confirm DestroyVM clears it.
	if err := hv.StartVM(ctx, handle.ID); err != nil {
		t.Fatalf("restart VM: %v", err)
	}
	if _, err := hv.GetMetrics(ctx, handle.ID); err != nil {
		t.Fatalf("GetMetrics before DestroyVM: %v", err)
	}
	if err := hv.DestroyVM(ctx, handle.ID); err != nil {
		t.Fatalf("DestroyVM failed: %v", err)
	}
	hv.mu.Lock()
	_, sampleStillPresent := hv.cpuSamples[handle.ID]
	hv.mu.Unlock()
	if sampleStillPresent {
		t.Fatalf("expected DestroyVM to delete cpuSamples entry for %q", handle.ID)
	}
	if _, err := hex.DecodeString(handle.ID); err != nil {
		t.Fatalf("expected hex UUID handle ID, got %q", handle.ID)
	}
	if _, exists := fake.domains[handle.Name]; exists {
		t.Fatalf("expected domain to be undefined after DestroyVM")
	}

	if err := hv.DestroyNetworkByName(ctx, "meteor-lab1-mgmt-net"); err != nil {
		t.Fatalf("DestroyNetworkByName failed: %v", err)
	}
	if _, exists := fake.networks["meteor-lab1-mgmt-net"]; exists {
		t.Fatalf("expected network to be undefined after DestroyNetworkByName")
	}
	if _, exists := fake.nwfilters["meteor-fw-lab1-mgmt-net"]; exists {
		t.Fatalf("expected nwfilter to be undefined after DestroyNetworkByName")
	}
	wantFlags := libvirt.DomainUndefineSnapshotsMetadata | libvirt.DomainUndefineNvram | libvirt.DomainUndefineTpm
	if len(fake.undefineCalls) == 0 || fake.undefineCalls[0] != wantFlags {
		t.Fatalf("expected DestroyVM undefine flags %v, got %v", wantFlags, fake.undefineCalls)
	}
}

func TestDestroyVMUndefineFlagsAndFallback(t *testing.T) {
	ctx := context.Background()

	// 1. UEFI domain with unsupported TPM flag falls back to SnapshotsMetadata | Nvram and succeeds.
	fake := newFakeLibvirtClient()
	fake.undefineErrFn = func(_ libvirt.Domain, flags libvirt.DomainUndefineFlagsValues) error {
		if flags&libvirt.DomainUndefineTpm != 0 {
			return libvirt.Error{
				Code:    uint32(libvirt.ErrInvalidArg),
				Message: "unsupported flags (0x20) in function qemuDomainUndefineFlags",
			}
		}
		return nil
	}
	hv := NewLibvirtAdapter(fake, fake, "")
	hv.SetNWFilterClient(fake)

	handle, err := hv.CreateVM(ctx, ports.VMSpec{
		RangeID:      "lab1",
		OverlayQCOW2: "/tmp/win.qcow2",
		Node:         domain.Node{ID: "win01", Image: "win2022-base", VCPU: 2, RAMMB: 4096},
	})
	if err != nil {
		t.Fatalf("CreateVM(win01): %v", err)
	}
	if err := hv.DestroyVM(ctx, handle.ID); err != nil {
		t.Fatalf("DestroyVM(win01) with TPM flag fallback failed: %v", err)
	}
	if len(fake.undefineCalls) != 2 ||
		fake.undefineCalls[0] != (libvirt.DomainUndefineSnapshotsMetadata|libvirt.DomainUndefineNvram|libvirt.DomainUndefineTpm) ||
		fake.undefineCalls[1] != (libvirt.DomainUndefineSnapshotsMetadata|libvirt.DomainUndefineNvram) {
		t.Fatalf("unexpected undefine fallback sequence: %v", fake.undefineCalls)
	}

	// 2. BIOS domain where both TPM and NVRAM flags are unsupported falls back to SnapshotsMetadata.
	fakeBIOS := newFakeLibvirtClient()
	fakeBIOS.undefineErrFn = func(_ libvirt.Domain, flags libvirt.DomainUndefineFlagsValues) error {
		if flags&(libvirt.DomainUndefineTpm|libvirt.DomainUndefineNvram) != 0 {
			return errors.New("unsupported flags")
		}
		return nil
	}
	hvBIOS := NewLibvirtAdapter(fakeBIOS, fakeBIOS, "")
	hvBIOS.SetNWFilterClient(fakeBIOS)
	linuxHandle, err := hvBIOS.CreateVM(ctx, ports.VMSpec{
		RangeID:      "lab1",
		OverlayQCOW2: "/tmp/linux.qcow2",
		Node:         domain.Node{ID: "lin01", Image: "ubuntu-24.04-base", VCPU: 1, RAMMB: 1024},
	})
	if err != nil {
		t.Fatalf("CreateVM(lin01): %v", err)
	}
	if err := hvBIOS.DestroyVM(ctx, linuxHandle.ID); err != nil {
		t.Fatalf("DestroyVM(lin01) fallback failed: %v", err)
	}
	if len(fakeBIOS.undefineCalls) != 3 || fakeBIOS.undefineCalls[2] != libvirt.DomainUndefineSnapshotsMetadata {
		t.Fatalf("unexpected BIOS undefine fallback sequence: %v", fakeBIOS.undefineCalls)
	}
}

func TestSnapshotCreateAndRevertBIOSAndUEFI(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	// 1. BIOS Linux VM uses internal snapshot (flags == 0).
	fake := newFakeLibvirtClient()
	hv := NewLibvirtAdapter(fake, fake, "/opt/virtio-win.iso")
	hv.SetNWFilterClient(fake)

	linuxHandle, err := hv.CreateVM(ctx, ports.VMSpec{
		RangeID:      "lab1",
		OverlayQCOW2: filepath.Join(tmpDir, "linux.qcow2"),
		SeedISOPath:  filepath.Join(tmpDir, "linux-seed.iso"),
		Node:         domain.Node{ID: "attacker", Image: "ubuntu-24.04-base", VCPU: 1, RAMMB: 1024},
	})
	if err != nil {
		t.Fatalf("CreateVM(linux): %v", err)
	}
	if err := hv.SnapshotCreate(ctx, linuxHandle.ID, "pre-attack"); err != nil {
		t.Fatalf("BIOS SnapshotCreate failed: %v", err)
	}
	if gotFlags := fake.snapshotFlags[linuxHandle.Name+"/pre-attack"]; gotFlags != 0 {
		t.Fatalf("expected BIOS internal snapshot flags=0, got %d", gotFlags)
	}
	if err := hv.SnapshotRevert(ctx, linuxHandle.ID, "pre-attack"); err != nil {
		t.Fatalf("BIOS SnapshotRevert failed: %v", err)
	}

	// 2. UEFI Windows VM uses disk-only external snapshot + fallback revert cleanup.
	winOverlay := filepath.Join(tmpDir, "win01.qcow2")
	winHandle, err := hv.CreateVM(ctx, ports.VMSpec{
		RangeID:      "lab1",
		OverlayQCOW2: winOverlay,
		SeedISOPath:  filepath.Join(tmpDir, "win01-seed.iso"),
		Node:         domain.Node{ID: "target-win01", Image: "win2022-base", VCPU: 2, RAMMB: 4096},
	})
	if err != nil {
		t.Fatalf("CreateVM(win): %v", err)
	}
	if err := hv.StartVM(ctx, winHandle.ID); err != nil {
		t.Fatalf("StartVM(win): %v", err)
	}
	if err := hv.SnapshotCreate(ctx, winHandle.ID, "clean-win"); err != nil {
		t.Fatalf("UEFI SnapshotCreate failed: %v", err)
	}

	wantFlags := uint32(libvirt.DomainSnapshotCreateDiskOnly | libvirt.DomainSnapshotCreateAtomic)
	if gotFlags := fake.snapshotFlags[winHandle.Name+"/clean-win"]; gotFlags != wantFlags {
		t.Fatalf("expected UEFI snapshot flags=%d, got %d", wantFlags, gotFlags)
	}
	snapXML := fake.snapshotXMLs[winHandle.Name]["clean-win"]
	expectedExtPath := filepath.Join(tmpDir, "win01.snap-clean-win.qcow2")
	for _, want := range []string{
		"<memory snapshot='no'/>",
		"<disk name='vda' snapshot='external'>",
		expectedExtPath,
		"<disk name='sda' snapshot='no'/>",
		"<disk name='sdb' snapshot='no'/>",
	} {
		if !strings.Contains(snapXML, want) {
			t.Fatalf("expected %q in UEFI external snapshot XML:\n%s", want, snapXML)
		}
	}

	// Simulate QEMU creating the external snapshot overlay file and libvirt rejecting direct external revert.
	if err := os.WriteFile(expectedExtPath, []byte("delta-qcow2"), 0o600); err != nil {
		t.Fatalf("write simulated external overlay: %v", err)
	}
	fake.revertErr = libvirt.Error{
		Code:    uint32(libvirt.ErrOperationUnsupported),
		Message: "Operation not supported: revert to external snapshot is not supported",
	}

	fake.revertOps = nil
	if err := hv.SnapshotRevert(ctx, winHandle.ID, "clean-win"); err != nil {
		t.Fatalf("UEFI external SnapshotRevert fallback failed: %v", err)
	}
	if len(fake.revertOps) != 2 || fake.revertOps[0] != "define" || fake.revertOps[1] != "snapshot-delete" {
		t.Fatalf("expected DomainDefineXML before DomainSnapshotDelete during external revert, got order: %v", fake.revertOps)
	}
	if len(fake.deletedSnaps) != 1 || fake.deletedSnaps[0] != "clean-win" || fake.deletedSnapFlags[0] != libvirt.DomainSnapshotDeleteMetadataOnly {
		t.Fatalf("expected metadata-only delete of clean-win, got snaps=%v flags=%v", fake.deletedSnaps, fake.deletedSnapFlags)
	}
	if _, statErr := os.Stat(expectedExtPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected abandoned external snapshot overlay %q to be removed, statErr=%v", expectedExtPath, statErr)
	}
	if !fake.domActive[winHandle.Name] {
		t.Fatalf("expected previously running UEFI domain to be restarted after external snapshot revert")
	}
	if !strings.Contains(fake.domXMLs[winHandle.Name], winOverlay) {
		t.Fatalf("expected redefined domain XML to point back to pre-snapshot disk %q", winOverlay)
	}

	// Verify failure safety: if DomainDefineXML fails, snapshot metadata and overlay file are preserved.
	if err := hv.SnapshotCreate(ctx, winHandle.ID, "safe-snap"); err != nil {
		t.Fatalf("UEFI SnapshotCreate(safe-snap) failed: %v", err)
	}
	safeExtPath := filepath.Join(tmpDir, "win01.snap-safe-snap.qcow2")
	if err := os.WriteFile(safeExtPath, []byte("delta-safe"), 0o600); err != nil {
		t.Fatalf("write safe external overlay: %v", err)
	}
	fake.defineErr = errors.New("simulated DomainDefineXML failure")
	fake.deletedSnaps = nil
	if err := hv.SnapshotRevert(ctx, winHandle.ID, "safe-snap"); err == nil || !strings.Contains(err.Error(), "simulated DomainDefineXML failure") {
		t.Fatalf("expected DomainDefineXML error on revert, got %v", err)
	}
	if len(fake.deletedSnaps) != 0 {
		t.Fatalf("snapshot metadata must not be deleted when DomainDefineXML fails, deleted=%v", fake.deletedSnaps)
	}
	if _, ok := fake.snapshots[winHandle.Name]["safe-snap"]; !ok {
		t.Fatalf("expected safe-snap metadata preserved after DomainDefineXML failure")
	}
	if _, statErr := os.Stat(safeExtPath); statErr != nil {
		t.Fatalf("expected external overlay %q preserved after DomainDefineXML failure: %v", safeExtPath, statErr)
	}
}

func TestStopVMPollsUntilShutoffAndTimesOut(t *testing.T) {
	ctx := context.Background()
	fake := newFakeLibvirtClient()
	hv := NewLibvirtAdapter(fake, fake, "")
	hv.SetNWFilterClient(fake)
	hv.stopPollInterval = 5 * time.Millisecond

	handle, err := hv.CreateVM(ctx, ports.VMSpec{
		RangeID:      "lab1",
		OverlayQCOW2: "/tmp/node.qcow2",
		Node:         domain.Node{ID: "node1", Image: "ubuntu-24.04-base", VCPU: 1, RAMMB: 1024},
	})
	if err != nil {
		t.Fatalf("CreateVM: %v", err)
	}

	// Already shutoff VM does not call DomainShutdown.
	if err := hv.StopVM(ctx, handle.ID); err != nil {
		t.Fatalf("StopVM(already shutoff): %v", err)
	}
	if len(fake.shutdownCalls) != 0 {
		t.Fatalf("expected 0 DomainShutdown calls for already-shutoff VM, got %d", len(fake.shutdownCalls))
	}

	// Running VM transitions Running -> Shutdown -> Shutoff across polls.
	if err := hv.StartVM(ctx, handle.ID); err != nil {
		t.Fatalf("StartVM: %v", err)
	}
	fake.domStateSeq[handle.Name] = []libvirt.DomainState{
		libvirt.DomainRunning,  // initial check before DomainShutdown
		libvirt.DomainRunning,  // poll 1
		libvirt.DomainShutdown, // poll 2
		libvirt.DomainShutoff,  // poll 3
	}
	if err := hv.StopVM(ctx, handle.ID); err != nil {
		t.Fatalf("StopVM(delayed shutoff): %v", err)
	}
	if len(fake.shutdownCalls) != 1 {
		t.Fatalf("expected 1 DomainShutdown call, got %d", len(fake.shutdownCalls))
	}
	if fake.domActive[handle.Name] {
		t.Fatalf("expected domain to be inactive after StopVM returned")
	}

	// Stuck VM times out cleanly with context deadline exceeded.
	if err := hv.StartVM(ctx, handle.ID); err != nil {
		t.Fatalf("StartVM(2): %v", err)
	}
	fake.domStateSeq[handle.Name] = []libvirt.DomainState{libvirt.DomainRunning}
	timeoutCtx, cancel := context.WithTimeout(ctx, 25*time.Millisecond)
	defer cancel()
	err = hv.StopVM(timeoutCtx, handle.ID)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded when VM never shuts off, got %v", err)
	}
}

func TestCreateVMFailsClosedWhenEnforceNWFilterWithoutClient(t *testing.T) {
	fake := newFakeLibvirtClient()
	hv := NewLibvirtAdapter(fake, fake, "")
	// Explicitly leave nwfilterClient nil.

	_, err := hv.CreateVM(context.Background(), ports.VMSpec{
		RangeID:         "lab1",
		OverlayQCOW2:    "/tmp/node.qcow2",
		EnforceNWFilter: true,
		Node:            domain.Node{ID: "node1", Image: "ubuntu-24.04-base", VCPU: 1, RAMMB: 1024},
	})
	if err == nil || !strings.Contains(err.Error(), "nwfilter client is not configured") {
		t.Fatalf("expected explicit nwfilter enforcement error, got %v", err)
	}

	// CreateNetwork must also fail closed for egress=deny networks when nwfilterClient is nil,
	// rolling back both the VLAN/vEth links and the libvirt network.
	lm := &fakeLinkManager{}
	hv.SetLinkManager(lm)
	denyNet := domain.Network{Name: "isolated-vlan20", CIDR: "192.168.20.0/24", VLANID: 20, Egress: "deny"}
	err = hv.CreateNetwork(context.Background(), "lab1", denyNet)
	if err == nil || !strings.Contains(err.Error(), "nwfilter client is not configured") {
		t.Fatalf("expected CreateNetwork fail-closed nwfilter error for egress=deny, got %v", err)
	}
	if _, exists := fake.networks["meteor-lab1-isolated-vlan20"]; exists {
		t.Fatalf("expected libvirt network rolled back when nwfilter client is missing")
	}
	if len(lm.torndown) != 1 {
		t.Fatalf("expected VLAN/vEth rolled back when nwfilter client is missing, got torndown=%v", lm.torndown)
	}
}

func TestLibvirtAdapterVLANAndVethWiring(t *testing.T) {
	ctx := context.Background()
	fake := newFakeLibvirtClient()
	lm := &fakeLinkManager{}
	hv := NewLibvirtAdapter(fake, fake, "")
	hv.SetNWFilterClient(fake)
	hv.SetLinkManager(lm)

	vlanNet := domain.Network{Name: "corp-vlan10", CIDR: "192.168.10.0/24", VLANID: 10, Egress: "deny"}
	if err := hv.CreateNetwork(ctx, "lab1", vlanNet); err != nil {
		t.Fatalf("CreateNetwork(vlan10): %v", err)
	}

	br := BridgeName("lab1", "corp-vlan10")
	vh, vp := VethPairNames("lab1", "corp-vlan10")
	wantCfg := fmt.Sprintf("%s:%s:%s:10", br, vh, vp)
	if len(lm.configured) != 1 || lm.configured[0] != wantCfg {
		t.Fatalf("expected LinkManager.ConfigureBridgeVLAN %q, got %v", wantCfg, lm.configured)
	}

	if err := hv.DestroyNetwork(ctx, "lab1", "corp-vlan10"); err != nil {
		t.Fatalf("DestroyNetwork(vlan10): %v", err)
	}
	wantTear := fmt.Sprintf("%s:%s:10", br, vh)
	if len(lm.torndown) != 1 || lm.torndown[0] != wantTear {
		t.Fatalf("expected LinkManager.TeardownBridgeVLAN %q, got %v", wantTear, lm.torndown)
	}

	// Failing LinkManager rolls back the libvirt network (fail-closed).
	lmFail := &fakeLinkManager{failConfig: errors.New("ip link failed")}
	hv.SetLinkManager(lmFail)
	if err := hv.CreateNetwork(ctx, "lab1", vlanNet); err == nil {
		t.Fatalf("expected CreateNetwork error when LinkManager fails")
	}
	if _, exists := fake.networks["meteor-lab1-corp-vlan10"]; exists {
		t.Fatalf("expected libvirt network rolled back when VLAN configuration fails")
	}

	// Nil LinkManager fails closed when VLANID > 0.
	hv.SetLinkManager(nil)
	if err := hv.CreateNetwork(ctx, "lab1", vlanNet); err == nil || !strings.Contains(err.Error(), "link manager is not configured") {
		t.Fatalf("expected fail-closed error when LinkManager is nil, got %v", err)
	}
}
