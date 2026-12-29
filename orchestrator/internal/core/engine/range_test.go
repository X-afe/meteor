// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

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
	snapshots        []string
	reverted         []string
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

func (f *fakeHypervisor) SnapshotCreate(_ context.Context, vmID string, name string) error {
	f.snapshots = append(f.snapshots, vmID+":"+name)
	return nil
}

func (f *fakeHypervisor) SnapshotRevert(_ context.Context, vmID string, name string) error {
	f.reverted = append(f.reverted, vmID+":"+name)
	return nil
}

func (f *fakeHypervisor) ListManagedDomains(_ context.Context) ([]domain.VMHandle, error) {
	out := make([]domain.VMHandle, 0, len(f.vms)+1)
	for id, spec := range f.vms {
		out = append(out, domain.VMHandle{ID: id, Name: "meteor-" + spec.RangeID + "-" + spec.Node.ID, NodeID: spec.Node.ID})
	}
	out = append(out, domain.VMHandle{ID: "orphan-uuid", Name: "meteor-orphan-node"})
	return out, nil
}

func (f *fakeHypervisor) ListManagedNetworks(_ context.Context) ([]string, error) {
	out := make([]string, 0, len(f.networks)+1)
	for key := range f.networks {
		parts := strings.SplitN(key, "/", 2)
		out = append(out, "meteor-"+parts[0]+"-"+parts[1])
	}
	out = append(out, "meteor-orphan-net")
	return out, nil
}

func (f *fakeHypervisor) GetMetrics(_ context.Context, vmID string) (domain.VMMetrics, error) {
	return domain.VMMetrics{VMID: vmID, State: "running"}, nil
}

type fakeState struct {
	ranges  map[string]ports.RangeState
	secrets map[string]domain.RangeSecrets
	logs    map[string][]domain.ExecutionLog
}

func newFakeState() *fakeState {
	return &fakeState{
		ranges:  make(map[string]ports.RangeState),
		secrets: make(map[string]domain.RangeSecrets),
		logs:    make(map[string][]domain.ExecutionLog),
	}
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
	delete(s.secrets, rangeID)
	delete(s.logs, rangeID)
	return nil
}

func (s *fakeState) SaveRangeSecrets(_ context.Context, secrets domain.RangeSecrets) error {
	s.secrets[secrets.RangeID] = secrets
	return nil
}

func (s *fakeState) GetRangeSecrets(_ context.Context, rangeID string) (domain.RangeSecrets, error) {
	sec, ok := s.secrets[rangeID]
	if !ok {
		return domain.RangeSecrets{}, ports.ErrNotFound
	}
	return sec, nil
}

func (s *fakeState) RecordExecutionLog(_ context.Context, entry domain.ExecutionLog) error {
	s.logs[entry.RangeID] = append(s.logs[entry.RangeID], entry)
	return nil
}

func (s *fakeState) ListExecutionLogs(_ context.Context, rangeID string, limit int) ([]domain.ExecutionLog, error) {
	entries := s.logs[rangeID]
	if limit > 0 && len(entries) > limit {
		entries = entries[len(entries)-limit:]
	}
	return append([]domain.ExecutionLog(nil), entries...), nil
}

func (s *fakeState) RecordMTTD(_ context.Context, _ domain.MTTDRecord) error {
	return nil
}

func (s *fakeState) ListMTTD(_ context.Context, _ string) ([]domain.MTTDRecord, error) {
	return nil, nil
}

func (s *fakeState) RecordAgentHeartbeat(_ context.Context, _ domain.AgentHeartbeat) error {
	return nil
}

func (s *fakeState) ListAgentHeartbeats(_ context.Context, _ string, _ int) ([]domain.AgentHeartbeat, error) {
	return nil, nil
}

func (s *fakeState) ListRangesByOwner(_ context.Context, ownerID string) ([]domain.RangeRecord, error) {
	out := make([]domain.RangeRecord, 0)
	for _, r := range s.ranges {
		if r.OwnerID == ownerID {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *fakeState) SetRangeOwner(_ context.Context, rangeID, ownerID string) (ports.RangeState, error) {
	r, ok := s.ranges[rangeID]
	if !ok {
		return ports.RangeState{}, ports.ErrNotFound
	}
	r.OwnerID = strings.TrimSpace(ownerID)
	s.ranges[rangeID] = r
	return r, nil
}

func (s *fakeState) RecordTriage(_ context.Context, _, _, _, _ string, _ time.Time) (*domain.MTTDRecord, error) {
	return nil, ports.ErrNotFound
}

func (s *fakeState) RecordContainment(_ context.Context, _, _, _, _ string, _ time.Time) (*domain.MTTDRecord, error) {
	return nil, ports.ErrNotFound
}

func (s *fakeState) UpsertUser(_ context.Context, _ *domain.UserRecord) error {
	return nil
}

func (s *fakeState) GetUserByID(_ context.Context, _ string) (*domain.UserRecord, error) {
	return nil, ports.ErrNotFound
}

func (s *fakeState) GetUserByUsername(_ context.Context, _ string) (*domain.UserRecord, error) {
	return nil, ports.ErrNotFound
}

func (s *fakeState) CreateAPIToken(_ context.Context, _ *domain.APITokenRecord) error {
	return nil
}

func (s *fakeState) ValidateAPIToken(_ context.Context, _ string) (*domain.UserRecord, *domain.APITokenRecord, error) {
	return nil, nil, ports.ErrNotFound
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
		if !hv.vms[h.ID].EnforceNWFilter {
			t.Fatalf("expected EnforceNWFilter=true for VM %q attached to egress=deny network", h.ID)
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

func TestRangeEngineApplyRefusesExistingRange(t *testing.T) {
	ctx := context.Background()
	hv := newFakeHypervisor()
	st := newFakeState()
	assets := &fakeAssets{}
	eng := NewRangeEngine(hv, st, assets)

	live, err := eng.Apply(ctx, sampleTopology())
	if err != nil {
		t.Fatalf("first Apply failed: %v", err)
	}
	prepared := len(assets.prepared)

	// A later step would fail and roll back: the live range must not be touched.
	hv.failCreateVMNode = "target-win01"
	sameID := sampleTopology()
	sameID.Metadata.Name = "three-node LAB" // different name, same range ID
	for _, topo := range []domain.Topology{sampleTopology(), sameID} {
		_, err := eng.Apply(ctx, topo)
		if !errors.Is(err, ErrRangeExists) {
			t.Fatalf("Apply(%q): expected ErrRangeExists, got %v", topo.Metadata.Name, err)
		}
		if !strings.Contains(err.Error(), "Three Node Lab") {
			t.Fatalf("expected error to name the existing topology, got %v", err)
		}
	}

	if len(hv.destroyedVMs) != 0 || len(hv.destroyedNets) != 0 || len(assets.cleaned) != 0 {
		t.Fatalf("live range was rolled back: vms=%v nets=%v assets=%v", hv.destroyedVMs, hv.destroyedNets, assets.cleaned)
	}
	if len(assets.prepared) != prepared {
		t.Fatalf("live range disks were prepared again: %v", assets.prepared)
	}
	if got, err := st.GetRange(ctx, live.RangeID); err != nil || got.Status != "running" {
		t.Fatalf("expected live range still running, got %+v err=%v", got, err)
	}

	// After an explicit destroy, the same topology can be applied again.
	hv.failCreateVMNode = ""
	if err := eng.Destroy(ctx, live.RangeID); err != nil {
		t.Fatalf("Destroy failed: %v", err)
	}
	if _, err := eng.Apply(ctx, sampleTopology()); err != nil {
		t.Fatalf("Apply after Destroy failed: %v", err)
	}
}

type unreadableState struct{ *fakeState }

func (unreadableState) GetRange(context.Context, string) (ports.RangeState, error) {
	return ports.RangeState{}, errors.New("simulated state read error")
}

func TestRangeEngineApplyStopsWhenStateIsUnreadable(t *testing.T) {
	hv := newFakeHypervisor()
	assets := &fakeAssets{}
	eng := NewRangeEngine(hv, unreadableState{newFakeState()}, assets)

	_, err := eng.Apply(context.Background(), sampleTopology())
	if err == nil || !strings.Contains(err.Error(), "simulated state read error") {
		t.Fatalf("expected state read error, got %v", err)
	}
	if len(hv.networks) != 0 || len(assets.prepared) != 0 || len(assets.cleaned) != 0 {
		t.Fatalf("Apply touched resources without knowing whether the range exists")
	}
}

type syncFakeHypervisor struct {
	mu          sync.Mutex
	inner       *fakeHypervisor
	blockRange  string
	enteredOnce sync.Once
	entered     chan struct{}
	release     chan struct{}
}

func (s *syncFakeHypervisor) CreateNetwork(ctx context.Context, rangeID string, net domain.Network) error {
	if rangeID == s.blockRange {
		s.enteredOnce.Do(func() { close(s.entered) })
		<-s.release
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.CreateNetwork(ctx, rangeID, net)
}

func (s *syncFakeHypervisor) DestroyNetwork(ctx context.Context, rangeID, networkName string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.DestroyNetwork(ctx, rangeID, networkName)
}

func (s *syncFakeHypervisor) CreateVM(ctx context.Context, spec ports.VMSpec) (domain.VMHandle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.CreateVM(ctx, spec)
}

func (s *syncFakeHypervisor) StartVM(ctx context.Context, vmID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.StartVM(ctx, vmID)
}

func (s *syncFakeHypervisor) StopVM(ctx context.Context, vmID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.StopVM(ctx, vmID)
}

func (s *syncFakeHypervisor) DestroyVM(ctx context.Context, vmID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.DestroyVM(ctx, vmID)
}

func (s *syncFakeHypervisor) SnapshotCreate(ctx context.Context, vmID, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.SnapshotCreate(ctx, vmID, name)
}

func (s *syncFakeHypervisor) SnapshotRevert(ctx context.Context, vmID, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.SnapshotRevert(ctx, vmID, name)
}

func (s *syncFakeHypervisor) GetMetrics(ctx context.Context, vmID string) (domain.VMMetrics, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.GetMetrics(ctx, vmID)
}

type syncFakeState struct {
	mu    sync.Mutex
	inner *fakeState
}

func (s *syncFakeState) SaveRange(ctx context.Context, st ports.RangeState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.SaveRange(ctx, st)
}

func (s *syncFakeState) GetRange(ctx context.Context, rangeID string) (ports.RangeState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.GetRange(ctx, rangeID)
}

func (s *syncFakeState) ListRanges(ctx context.Context) ([]ports.RangeState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.ListRanges(ctx)
}

func (s *syncFakeState) ListRangesByOwner(ctx context.Context, ownerID string) ([]domain.RangeRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.ListRangesByOwner(ctx, ownerID)
}

func (s *syncFakeState) SetRangeOwner(ctx context.Context, rangeID, ownerID string) (ports.RangeState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.SetRangeOwner(ctx, rangeID, ownerID)
}

func (s *syncFakeState) DeleteRange(ctx context.Context, rangeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.DeleteRange(ctx, rangeID)
}

func (s *syncFakeState) SaveRangeSecrets(ctx context.Context, sec domain.RangeSecrets) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.SaveRangeSecrets(ctx, sec)
}

func (s *syncFakeState) GetRangeSecrets(ctx context.Context, rangeID string) (domain.RangeSecrets, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.GetRangeSecrets(ctx, rangeID)
}

func (s *syncFakeState) RecordExecutionLog(ctx context.Context, e domain.ExecutionLog) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.RecordExecutionLog(ctx, e)
}

func (s *syncFakeState) ListExecutionLogs(ctx context.Context, rangeID string, limit int) ([]domain.ExecutionLog, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.ListExecutionLogs(ctx, rangeID, limit)
}

func (s *syncFakeState) RecordAgentHeartbeat(ctx context.Context, hb domain.AgentHeartbeat) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.RecordAgentHeartbeat(ctx, hb)
}

func (s *syncFakeState) ListAgentHeartbeats(ctx context.Context, rangeID string, limit int) ([]domain.AgentHeartbeat, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.ListAgentHeartbeats(ctx, rangeID, limit)
}

func (s *syncFakeState) RecordMTTD(ctx context.Context, r domain.MTTDRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.RecordMTTD(ctx, r)
}

func (s *syncFakeState) ListMTTD(ctx context.Context, rangeID string) ([]domain.MTTDRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.ListMTTD(ctx, rangeID)
}

func (s *syncFakeState) RecordTriage(ctx context.Context, rangeID, taskID, analyst, notes string, triagedAt time.Time) (*domain.MTTDRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.RecordTriage(ctx, rangeID, taskID, analyst, notes, triagedAt)
}

func (s *syncFakeState) RecordContainment(ctx context.Context, rangeID, taskID, analyst, action string, containedAt time.Time) (*domain.MTTDRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.RecordContainment(ctx, rangeID, taskID, analyst, action, containedAt)
}

func (s *syncFakeState) UpsertUser(ctx context.Context, u *domain.UserRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.UpsertUser(ctx, u)
}

func (s *syncFakeState) GetUserByID(ctx context.Context, userID string) (*domain.UserRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.GetUserByID(ctx, userID)
}

func (s *syncFakeState) GetUserByUsername(ctx context.Context, username string) (*domain.UserRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.GetUserByUsername(ctx, username)
}

func (s *syncFakeState) CreateAPIToken(ctx context.Context, rec *domain.APITokenRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.CreateAPIToken(ctx, rec)
}

func (s *syncFakeState) ValidateAPIToken(ctx context.Context, tokenHash string) (*domain.UserRecord, *domain.APITokenRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.ValidateAPIToken(ctx, tokenHash)
}

type syncFakeAssets struct {
	mu    sync.Mutex
	inner *fakeAssets
}

func (s *syncFakeAssets) PrepareNodeAssets(ctx context.Context, rangeID string, node domain.Node, nets map[string]domain.Network) (NodeAssets, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.PrepareNodeAssets(ctx, rangeID, node, nets)
}

func (s *syncFakeAssets) CleanupRangeAssets(rangeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.CleanupRangeAssets(rangeID)
}

func TestRangeEngineApplyConcurrentReservation(t *testing.T) {
	ctx := context.Background()
	rawHV := newFakeHypervisor()
	rawState := newFakeState()
	rawAssets := &fakeAssets{}
	hv := &syncFakeHypervisor{
		inner:      rawHV,
		blockRange: "three-node-lab",
		entered:    make(chan struct{}),
		release:    make(chan struct{}),
	}
	st := &syncFakeState{inner: rawState}
	assets := &syncFakeAssets{inner: rawAssets}
	eng := NewRangeEngine(hv, st, assets)

	winnerErr := make(chan error, 1)
	go func() {
		_, err := eng.Apply(ctx, sampleTopology())
		winnerErr <- err
	}()

	select {
	case <-hv.entered:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for winner Apply to enter CreateNetwork")
	}

	// While winner is still in CreateNetwork (before SaveRange), concurrent Applies
	// mapping to the same rangeID must fail with ErrRangeExists without touching resources.
	const contenders = 7
	contenderErrs := make(chan error, contenders)
	var wg sync.WaitGroup
	for i := range contenders {
		topo := sampleTopology()
		if i%2 == 1 {
			topo.Metadata.Name = "three-node LAB"
		}
		wg.Add(1)
		go func(tp domain.Topology) {
			defer wg.Done()
			_, err := eng.Apply(ctx, tp)
			contenderErrs <- err
		}(topo)
	}
	wg.Wait()
	close(contenderErrs)

	for err := range contenderErrs {
		if !errors.Is(err, ErrRangeExists) {
			t.Fatalf("concurrent Apply: expected ErrRangeExists, got %v", err)
		}
		if !strings.Contains(err.Error(), "apply already in progress") {
			t.Fatalf("concurrent Apply: expected in-progress message, got %v", err)
		}
	}

	// An unrelated rangeID must not be blocked by three-node-lab's reservation.
	other := sampleTopology()
	other.Metadata.Name = "Other Lab"
	if _, err := eng.Apply(ctx, other); err != nil {
		t.Fatalf("unrelated Apply should not block: %v", err)
	}

	close(hv.release)
	if err := <-winnerErr; err != nil {
		t.Fatalf("winner Apply failed: %v", err)
	}
	if len(rawHV.destroyedVMs) != 0 || len(rawHV.destroyedNets) != 0 || len(rawAssets.cleaned) != 0 {
		t.Fatalf("winner range was rolled back: vms=%v nets=%v assets=%v", rawHV.destroyedVMs, rawHV.destroyedNets, rawAssets.cleaned)
	}

	// After completion, state persistence keeps blocking duplicate applies.
	if _, err := eng.Apply(ctx, sampleTopology()); !errors.Is(err, ErrRangeExists) {
		t.Fatalf("post-Apply duplicate: expected ErrRangeExists, got %v", err)
	}

	// A failed Apply must release its in-process reservation so a retry succeeds.
	failHV := newFakeHypervisor()
	failHV.failCreateVMNode = "target-win01"
	retryEng := NewRangeEngine(failHV, newFakeState(), &fakeAssets{})
	if _, err := retryEng.Apply(ctx, sampleTopology()); err == nil {
		t.Fatalf("expected simulated CreateVM failure")
	}
	failHV.failCreateVMNode = ""
	if _, err := retryEng.Apply(ctx, sampleTopology()); err != nil {
		t.Fatalf("retry after failed Apply should succeed: %v", err)
	}
}

type fakeRangeProvisioner struct {
	provisioned []string
	fail        bool
}

func (f *fakeRangeProvisioner) ProvisionRange(_ context.Context, rs ports.RangeState) error {
	if f.fail {
		return fmt.Errorf("simulated provision error")
	}
	f.provisioned = append(f.provisioned, rs.RangeID)
	return nil
}

func TestRangeEngineProvisionerSnapshotsAndReconcile(t *testing.T) {
	hv := newFakeHypervisor()
	st := newFakeState()
	assets := &fakeAssets{}
	prov := &fakeRangeProvisioner{}

	eng := NewRangeEngine(hv, st, assets)
	eng.SetProvisioner(prov)

	ctx := context.Background()
	rs, err := eng.Apply(ctx, sampleTopology())
	if err != nil {
		t.Fatalf("Apply with provisioner failed: %v", err)
	}
	if len(prov.provisioned) != 1 || prov.provisioned[0] != rs.RangeID {
		t.Fatalf("expected ProvisionRange called for %q, got %+v", rs.RangeID, prov.provisioned)
	}

	if err := eng.SnapshotCreate(ctx, rs.RangeID, "target-win01", "baseline"); err != nil {
		t.Fatalf("SnapshotCreate failed: %v", err)
	}
	if err := eng.SnapshotRevert(ctx, rs.RangeID, "target-win01", "baseline"); err != nil {
		t.Fatalf("SnapshotRevert failed: %v", err)
	}
	if len(hv.snapshots) != 1 || len(hv.reverted) != 1 {
		t.Fatalf("expected snapshot create & revert recorded, got %+v %+v", hv.snapshots, hv.reverted)
	}

	report, err := eng.Reconcile(ctx)
	if err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	if report.RangesChecked != 1 || len(report.OrphanDomains) != 1 || len(report.OrphanNetworks) != 1 {
		t.Fatalf("unexpected ReconcileReport: %+v", report)
	}

	// Simulate missing VM in hypervisor and verify Reconcile marks running range degraded.
	delete(hv.vms, rs.Handles[0].ID)
	degradedReport, err := eng.Reconcile(ctx)
	if err != nil {
		t.Fatalf("Reconcile (missing VM) failed: %v", err)
	}
	if len(degradedReport.MissingDomains) != 1 {
		t.Fatalf("expected 1 MissingDomain, got %+v", degradedReport)
	}
	updatedRS, err := st.GetRange(ctx, rs.RangeID)
	if err != nil {
		t.Fatalf("GetRange after Reconcile: %v", err)
	}
	if updatedRS.Status != "degraded" {
		t.Fatalf("expected range status degraded after missing VM reconcile, got %q", updatedRS.Status)
	}

	// Simulate missing network and stuck provisioning range transitions.
	stuckRS := ports.RangeState{
		RangeID:  "stuck-lab",
		Name:     "stuck-lab",
		Status:   "provisioning",
		Topology: sampleTopology(),
	}
	if err := st.SaveRange(ctx, stuckRS); err != nil {
		t.Fatalf("SaveRange(stuck-lab): %v", err)
	}
	netReport, err := eng.Reconcile(ctx)
	if err != nil {
		t.Fatalf("Reconcile (missing net + stuck provisioning) failed: %v", err)
	}
	if len(netReport.MissingNetworks) == 0 {
		t.Fatalf("expected MissingNetworks for stuck-lab, got %+v", netReport)
	}
	gotStuck, err := st.GetRange(ctx, "stuck-lab")
	if err != nil || gotStuck.Status != "degraded" {
		t.Fatalf("expected stuck provisioning range marked degraded, got=%+v err=%v", gotStuck, err)
	}

	// Verify provisioner failure triggers complete rollback including state deletion.
	hvFail := newFakeHypervisor()
	stFail := newFakeState()
	engFail := NewRangeEngine(hvFail, stFail, &fakeAssets{})
	engFail.SetProvisioner(&fakeRangeProvisioner{fail: true})
	if _, err := engFail.Apply(ctx, sampleTopology()); err == nil || !strings.Contains(err.Error(), "simulated provision error") {
		t.Fatalf("expected provisioner error, got %v", err)
	}
	if len(hvFail.vms) != 0 || len(hvFail.networks) != 0 || len(stFail.ranges) != 0 {
		t.Fatalf("expected full rollback on provisioner failure")
	}
}

func TestRangeEngineApplyEnforceNWFilterByEgressPolicy(t *testing.T) {
	hv := newFakeHypervisor()
	st := newFakeState()
	eng := NewRangeEngine(hv, st, &fakeAssets{})

	topo := sampleTopology()
	topo.Networks = []domain.Network{
		{Name: "nat-net", CIDR: "10.251.0.0/24", Management: true, Egress: "nat"},
		{Name: "deny-net", CIDR: "192.168.50.0/24", VLANID: 50, Egress: "deny"},
	}
	topo.Nodes = []domain.Node{
		{
			ID:         "nat-only",
			Image:      "ubuntu-24.04-base",
			VCPU:       1,
			RAMMB:      1024,
			Interfaces: []domain.NodeInterface{{Network: "nat-net", IP: "10.251.0.10"}},
			Roles:      []string{"target"},
		},
		{
			ID:    "dual-homed-deny",
			Image: "ubuntu-24.04-base",
			VCPU:  1,
			RAMMB: 1024,
			Interfaces: []domain.NodeInterface{
				{Network: "nat-net", IP: "10.251.0.20"},
				{Network: "deny-net", IP: "192.168.50.20"},
			},
			Roles: []string{"target"},
		},
	}

	rs, err := eng.Apply(context.Background(), topo)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	for _, h := range rs.Handles {
		spec := hv.vms[h.ID]
		if h.NodeID == "nat-only" && spec.EnforceNWFilter {
			t.Fatalf("expected EnforceNWFilter=false for nat-only node")
		}
		if h.NodeID == "dual-homed-deny" && !spec.EnforceNWFilter {
			t.Fatalf("expected EnforceNWFilter=true for node attached to deny-net")
		}
	}
}

func TestRangeEngineApplyPersistsOwnerID(t *testing.T) {
	hv := newFakeHypervisor()
	st := newFakeState()
	assets := &fakeAssets{}
	eng := NewRangeEngine(hv, st, assets)
	eng.SetOwner("usr_alice")

	topo := sampleTopology()
	rs, err := eng.Apply(context.Background(), topo)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if rs.OwnerID != "usr_alice" {
		t.Fatalf("expected returned OwnerID=usr_alice, got %q", rs.OwnerID)
	}

	got, err := st.GetRange(context.Background(), rs.RangeID)
	if err != nil {
		t.Fatalf("GetRange: %v", err)
	}
	if got.OwnerID != "usr_alice" {
		t.Fatalf("expected persisted OwnerID=usr_alice, got %q", got.OwnerID)
	}

	owned, err := st.ListRangesByOwner(context.Background(), "usr_alice")
	if err != nil {
		t.Fatalf("ListRangesByOwner: %v", err)
	}
	if len(owned) != 1 || owned[0].RangeID != rs.RangeID {
		t.Fatalf("expected range %q in ListRangesByOwner, got %+v", rs.RangeID, owned)
	}
}

func TestRangeEnginePersistsOrchestratorAddress(t *testing.T) {
	hv := newFakeHypervisor()
	st := newFakeState()
	assets := &fakeAssets{}
	eng := NewRangeEngine(hv, st, assets)
	eng.SetOrchestratorAddress("orch.lab.internal", "10.10.0.5")

	topo := sampleTopology()
	rs, err := eng.Apply(context.Background(), topo)
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if rs.OrchestratorAddr != "orch.lab.internal" || rs.OrchestratorBind != "10.10.0.5" {
		t.Fatalf("unexpected returned orchestrator address: addr=%q bind=%q", rs.OrchestratorAddr, rs.OrchestratorBind)
	}

	got, err := st.GetRange(context.Background(), rs.RangeID)
	if err != nil {
		t.Fatalf("GetRange: %v", err)
	}
	if got.OrchestratorAddr != "orch.lab.internal" || got.OrchestratorBind != "10.10.0.5" {
		t.Fatalf("unexpected persisted orchestrator address: addr=%q bind=%q", got.OrchestratorAddr, got.OrchestratorBind)
	}
}
