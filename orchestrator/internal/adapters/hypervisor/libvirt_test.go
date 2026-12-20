// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/digitalocean/go-libvirt"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type fakeLibvirtClient struct {
	networks      map[string]libvirt.Network
	netActive     map[string]bool
	netXMLs       map[string]string
	nwfilters     map[string]libvirt.Nwfilter
	nwfilterXMLs  map[string]string
	domains       map[string]libvirt.Domain
	domActive     map[string]bool
	domXMLs       map[string]string
	snapshots     map[string]map[string]libvirt.DomainSnapshot
	revertedSnaps []string
	nextDomID     int32
	cpuTimeNS     uint64
}

func newFakeLibvirtClient() *fakeLibvirtClient {
	return &fakeLibvirtClient{
		networks:     make(map[string]libvirt.Network),
		netActive:    make(map[string]bool),
		netXMLs:      make(map[string]string),
		nwfilters:    make(map[string]libvirt.Nwfilter),
		nwfilterXMLs: make(map[string]string),
		domains:      make(map[string]libvirt.Domain),
		domActive:    make(map[string]bool),
		domXMLs:      make(map[string]string),
		snapshots:    make(map[string]map[string]libvirt.DomainSnapshot),
		nextDomID:    1,
		cpuTimeNS:    2_000_000_000,
	}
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

func (f *fakeLibvirtClient) DomainDefineXML(xmlDesc string) (libvirt.Domain, error) {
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
	f.domActive[dom.Name] = false
	return nil
}

func (f *fakeLibvirtClient) DomainDestroy(dom libvirt.Domain) error {
	f.domActive[dom.Name] = false
	return nil
}

func (f *fakeLibvirtClient) DomainUndefineFlags(dom libvirt.Domain, _ libvirt.DomainUndefineFlagsValues) error {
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

func (f *fakeLibvirtClient) DomainSnapshotCreateXML(dom libvirt.Domain, xmlDesc string, _ uint32) (libvirt.DomainSnapshot, error) {
	snapName := extractXMLTag(xmlDesc, "name")
	snap := libvirt.DomainSnapshot{Name: snapName, Dom: dom}
	if f.snapshots[dom.Name] == nil {
		f.snapshots[dom.Name] = make(map[string]libvirt.DomainSnapshot)
	}
	f.snapshots[dom.Name][snapName] = snap
	return snap, nil
}

func (f *fakeLibvirtClient) DomainSnapshotLookupByName(dom libvirt.Domain, name string, _ uint32) (libvirt.DomainSnapshot, error) {
	snap, ok := f.snapshots[dom.Name][name]
	if !ok {
		return libvirt.DomainSnapshot{}, fmt.Errorf("snapshot %q not found", name)
	}
	return snap, nil
}

func (f *fakeLibvirtClient) DomainRevertToSnapshot(snap libvirt.DomainSnapshot, _ uint32) error {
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
}
