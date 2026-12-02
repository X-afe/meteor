// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type fakeHypervisor struct {
	networks         map[string]domain.Network
	vms              map[string]ports.VMSpec
	started          map[string]bool
	stopped          map[string]bool
	destroyedVMs     []string
	destroyedNets    []string
	failCreateVMNode string
}

func newFakeHypervisor() *fakeHypervisor {
	return &fakeHypervisor{
		networks: make(map[string]domain.Network),
		vms:      make(map[string]ports.VMSpec),
		started:  make(map[string]bool),
		stopped:  make(map[string]bool),
	}
}

func (f *fakeHypervisor) CreateNetwork(_ context.Context, rangeID string, net domain.Network) error {
	f.networks[rangeID+"/"+net.Name] = net
	return nil
}

func (f *fakeHypervisor) DestroyNetwork(_ context.Context, rangeID string, networkName string) error {
	key := rangeID + "/" + networkName
	delete(f.networks, key)
	f.destroyedNets = append(f.destroyedNets, key)
	return nil
}

func (f *fakeHypervisor) CreateVM(_ context.Context, spec ports.VMSpec) (domain.VMHandle, error) {
	if spec.Node.ID == f.failCreateVMNode {
		return domain.VMHandle{}, fmt.Errorf("simulated CreateVM failure for %s", spec.Node.ID)
	}
	id := "vm-" + spec.RangeID + "-" + spec.Node.ID
	f.vms[id] = spec
	return domain.VMHandle{ID: id, Name: "meteor-" + spec.RangeID + "-" + spec.Node.ID, NodeID: spec.Node.ID}, nil
}

func (f *fakeHypervisor) StartVM(_ context.Context, vmID string) error {
	f.started[vmID] = true
	return nil
}

func (f *fakeHypervisor) StopVM(_ context.Context, vmID string) error {
	f.stopped[vmID] = true
	f.started[vmID] = false
	return nil
}

func (f *fakeHypervisor) DestroyVM(_ context.Context, vmID string) error {
	delete(f.vms, vmID)
	f.destroyedVMs = append(f.destroyedVMs, vmID)
	return nil
}

func (f *fakeHypervisor) SnapshotCreate(_ context.Context, _ string, _ string) error {
	return nil
}

func (f *fakeHypervisor) SnapshotRevert(_ context.Context, _ string, _ string) error {
	return nil
}

func (f *fakeHypervisor) GetMetrics(_ context.Context, vmID string) (domain.VMMetrics, error) {
	return domain.VMMetrics{VMID: vmID, State: "running"}, nil
}

type fakeState struct {
	ranges map[string]ports.RangeState
}

func newFakeState() *fakeState {
	return &fakeState{ranges: make(map[string]ports.RangeState)}
}

func (s *fakeState) SaveRange(_ context.Context, st ports.RangeState) error {
	s.ranges[st.RangeID] = st
	return nil
}

func (s *fakeState) GetRange(_ context.Context, rangeID string) (ports.RangeState, error) {
	st, ok := s.ranges[rangeID]
	if !ok {
		return ports.RangeState{}, ports.ErrNotFound
	}
	return st, nil
}

func (s *fakeState) ListRanges(_ context.Context) ([]ports.RangeState, error) {
	out := make([]ports.RangeState, 0, len(s.ranges))
	for _, r := range s.ranges {
		out = append(out, r)
	}
	return out, nil
}

func (s *fakeState) DeleteRange(_ context.Context, rangeID string) error {
	if _, ok := s.ranges[rangeID]; !ok {
		return ports.ErrNotFound
	}
	delete(s.ranges, rangeID)
	return nil
}

func (s *fakeState) RecordMTTD(_ context.Context, _ domain.MTTDRecord) error {
	return nil
}

func (s *fakeState) ListMTTD(_ context.Context, _ string) ([]domain.MTTDRecord, error) {
	return nil, nil
}

type fakeAssets struct {
	prepared []string
	cleaned  []string
}

func (a *fakeAssets) PrepareNodeAssets(_ context.Context, rangeID string, node domain.Node, _ map[string]domain.Network) (NodeAssets, error) {
	a.prepared = append(a.prepared, rangeID+"/"+node.ID)
	return NodeAssets{
		OverlayQCOW2: "/tmp/overlays/" + rangeID + "/" + node.ID + ".qcow2",
		SeedISOPath:  "/tmp/seeds/" + rangeID + "/" + node.ID + ".iso",
	}, nil
}

func (a *fakeAssets) CleanupRangeAssets(rangeID string) error {
	a.cleaned = append(a.cleaned, rangeID)
	return nil
}

func sampleTopology() domain.Topology {
	return domain.Topology{
		APIVersion: "meteor.x-afe.org/v1alpha1",
		Kind:       "Topology",
		Metadata: domain.Metadata{
			Name:    "Three Node Lab",
			License: "MIT",
		},
		Networks: []domain.Network{
			{Name: "mgmt-net", CIDR: "10.250.0.0/24", Management: true, Egress: "deny"},
		},
		Nodes: []domain.Node{
			{
				ID:    "siem-wazuh",
				Image: "ubuntu-24.04-base",
				VCPU:  2,
				RAMMB: 4096,
				Interfaces: []domain.NodeInterface{
					{Network: "mgmt-net", IP: "10.250.0.20"},
				},
				Roles: []string{"siem-wazuh"},
			},
			{
				ID:    "target-win01",
				Image: "win2022-base",
				VCPU:  2,
				RAMMB: 4096,
				Interfaces: []domain.NodeInterface{
					{Network: "mgmt-net", IP: "10.250.0.10"},
				},
				Roles: []string{"target"},
			},
		},
		Telemetry: domain.TelemetrySpec{Provider: "wazuh", WebhookPort: 8443},
	}
}

func TestRangeEngineApplyStopDestroy(t *testing.T) {
	hv := newFakeHypervisor()
	st := newFakeState()
	assets := &fakeAssets{}
	eng := NewRangeEngine(hv, st, assets)

	ctx := context.Background()
	rs, err := eng.Apply(ctx, sampleTopology())
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if rs.RangeID != "three-node-lab" || rs.Status != "running" || len(rs.Handles) != 2 {
		t.Fatalf("unexpected RangeState: %+v", rs)
	}
	for _, h := range rs.Handles {
		if !hv.started[h.ID] {
			t.Fatalf("expected VM %q to be started", h.ID)
		}
	}

	stopped, err := eng.Stop(ctx, rs.RangeID)
	if err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if stopped.Status != "stopped" {
		t.Fatalf("expected status=stopped, got %q", stopped.Status)
	}
	for _, h := range rs.Handles {
		if !hv.stopped[h.ID] {
			t.Fatalf("expected VM %q to be stopped", h.ID)
		}
	}

	if err := eng.Destroy(ctx, rs.RangeID); err != nil {
		t.Fatalf("Destroy failed: %v", err)
	}
	if len(hv.vms) != 0 || len(hv.networks) != 0 {
		t.Fatalf("expected all VMs and networks removed, got vms=%d nets=%d", len(hv.vms), len(hv.networks))
	}
	if len(assets.cleaned) != 1 || assets.cleaned[0] != "three-node-lab" {
		t.Fatalf("expected CleanupRangeAssets called for three-node-lab, got %+v", assets.cleaned)
	}
	if _, err := st.GetRange(ctx, rs.RangeID); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("expected range deleted from state, got %v", err)
	}
}

func TestRangeEngineApplyRollbackOnFailure(t *testing.T) {
	hv := newFakeHypervisor()
	hv.failCreateVMNode = "target-win01"
	st := newFakeState()
	assets := &fakeAssets{}
	eng := NewRangeEngine(hv, st, assets)

	_, err := eng.Apply(context.Background(), sampleTopology())
	if err == nil || !strings.Contains(err.Error(), "simulated CreateVM failure") {
		t.Fatalf("expected simulated CreateVM failure, got %v", err)
	}
	if len(hv.vms) != 0 || len(hv.networks) != 0 {
		t.Fatalf("expected rollback to remove VMs and networks, got vms=%d nets=%d", len(hv.vms), len(hv.networks))
	}
	if len(hv.destroyedVMs) != 1 || len(hv.destroyedNets) != 1 {
		t.Fatalf("expected 1 VM and 1 network rolled back, got vms=%v nets=%v", hv.destroyedVMs, hv.destroyedNets)
	}
	if len(assets.cleaned) != 1 || assets.cleaned[0] != "three-node-lab" {
		t.Fatalf("expected assets cleaned up during rollback, got %+v", assets.cleaned)
	}
	if len(st.ranges) != 0 {
		t.Fatalf("expected no range persisted on failed Apply")
	}
}
