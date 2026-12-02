// SPDX-License-Identifier: MPL-2.0

package hypervisor

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/digitalocean/go-libvirt"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type fakeLibvirtClient struct {
	networks      map[string]libvirt.Network
	netActive     map[string]bool
	netXMLs       map[string]string
	domains       map[string]libvirt.Domain
	domActive     map[string]bool
	domXMLs       map[string]string
	snapshots     map[string]map[string]libvirt.DomainSnapshot
	revertedSnaps []string
	nextDomID     int32
}

func newFakeLibvirtClient() *fakeLibvirtClient {
	return &fakeLibvirtClient{
		networks:  make(map[string]libvirt.Network),
		netActive: make(map[string]bool),
		netXMLs:   make(map[string]string),
		domains:   make(map[string]libvirt.Domain),
		domActive: make(map[string]bool),
		domXMLs:   make(map[string]string),
		snapshots: make(map[string]map[string]libvirt.DomainSnapshot),
		nextDomID: 1,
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
	return state, 4096 * 1024, 2048 * 1024, 2, 12345, nil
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
	if !strings.Contains(xmlStr, "<ip address='192.168.10.1' prefix='24'/>") {
		t.Fatalf("expected bridge gateway IP in XML:\n%s", xmlStr)
	}
	if !strings.Contains(xmlStr, "<tag id='10'/>") {
		t.Fatalf("expected VLAN tag 10 in XML:\n%s", xmlStr)
	}

	if _, err := BuildNetworkXML("range-01", domain.Network{Name: "bad", CIDR: "not-a-cidr", Egress: "deny"}); err == nil {
		t.Fatalf("expected error for invalid CIDR")
	}
}

func TestBuildDomainXML(t *testing.T) {
	spec := ports.VMSpec{
		RangeID:      "lab1",
		OverlayQCOW2: "/tmp/lab1/win01.qcow2",
		SeedISOPath:  "/tmp/lab1/win01-unattend.iso",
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
		"<memory unit='MiB'>4096</memory>",
		"<vcpu placement='static'>2</vcpu>",
		"/tmp/lab1/win01.qcow2",
		"/tmp/lab1/win01-unattend.iso",
		"/home/user/.meteor/images/virtio-win.iso",
		"<source network='meteor-lab1-mgmt-net'/>",
		"<source network='meteor-lab1-corp-vlan10'/>",
	} {
		if !strings.Contains(xmlStr, want) {
			t.Fatalf("expected %q in domain XML:\n%s", want, xmlStr)
		}
	}
}

func TestLibvirtAdapterLifecycle(t *testing.T) {
	fake := newFakeLibvirtClient()
	hv := NewLibvirtAdapter(fake, fake, "/opt/virtio-win.iso")
	defer func() { _ = hv.Close() }()

	ctx := context.Background()
	netSpec := domain.Network{Name: "mgmt-net", CIDR: "10.250.0.0/24", Management: true, Egress: "deny"}

	if err := hv.CreateNetwork(ctx, "lab1", netSpec); err != nil {
		t.Fatalf("CreateNetwork failed: %v", err)
	}
	if !fake.netActive["meteor-lab1-mgmt-net"] {
		t.Fatalf("expected network to be active")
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
	metrics, err := hv.GetMetrics(ctx, handle.ID)
	if err != nil {
		t.Fatalf("GetMetrics failed: %v", err)
	}
	if metrics.State != "running" || metrics.MemoryMB != 2048 {
		t.Fatalf("unexpected metrics: %+v", metrics)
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

	if err := hv.DestroyVM(ctx, handle.ID); err != nil {
		t.Fatalf("DestroyVM failed: %v", err)
	}
	if _, err := hex.DecodeString(handle.ID); err != nil {
		t.Fatalf("expected hex UUID handle ID, got %q", handle.ID)
	}
	if _, exists := fake.domains[handle.Name]; exists {
		t.Fatalf("expected domain to be undefined after DestroyVM")
	}

	if err := hv.DestroyNetwork(ctx, "lab1", "mgmt-net"); err != nil {
		t.Fatalf("DestroyNetwork failed: %v", err)
	}
	if _, exists := fake.networks["meteor-lab1-mgmt-net"]; exists {
		t.Fatalf("expected network to be undefined after DestroyNetwork")
	}
}
