// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

// NodeAssets holds per-node disk overlay and seed ISO paths prepared outside core domain logic.
type NodeAssets struct {
	OS            string
	OverlayQCOW2  string
	SeedISOPath   string
	VirtIOISOPath string
	EnableTPM     bool
}

// AssetPreparer prepares and cleans up QCOW2 overlays and seed ISOs for a range.
type AssetPreparer interface {
	PrepareNodeAssets(ctx context.Context, rangeID string, node domain.Node, networks map[string]domain.Network) (NodeAssets, error)
	CleanupRangeAssets(rangeID string) error
}

// RangeProvisioner provisions guest OS dependencies, ephemeral installer staging, and mTLS PKI
// after VMs have booted.
type RangeProvisioner interface {
	ProvisionRange(ctx context.Context, rs ports.RangeState) error
}

// HypervisorInspector is optionally implemented by HypervisorPort adapters to discover live libvirt artifacts.
type HypervisorInspector interface {
	ListManagedDomains(ctx context.Context) ([]domain.VMHandle, error)
	ListManagedNetworks(ctx context.Context) ([]string, error)
}

// ReconcileReport summarizes drift between .meteor.db and live hypervisor domains/networks.
type ReconcileReport struct {
	RangesChecked   int
	MissingDomains  []string
	MissingNetworks []string
	OrphanDomains   []domain.VMHandle
	OrphanNetworks  []string
}

// ErrRangeExists is returned by Apply when the topology name maps to a range that is already recorded.
var ErrRangeExists = errors.New("engine: range already exists")

// RangeEngine orchestrates cyber range deployments, stops, and teardowns across Hexagonal ports.
type RangeEngine struct {
	hv               ports.HypervisorPort
	state            ports.StatePort
	assets           AssetPreparer
	provisioner      RangeProvisioner
	mu               sync.Mutex
	inFlight         map[string]struct{}
	ownerID          string
	orchestratorAddr string
	orchestratorBind string
}

// NewRangeEngine constructs a RangeEngine wired to HypervisorPort, StatePort, and AssetPreparer.
func NewRangeEngine(hv ports.HypervisorPort, state ports.StatePort, assets AssetPreparer) *RangeEngine {
	return &RangeEngine{
		hv:       hv,
		state:    state,
		assets:   assets,
		inFlight: make(map[string]struct{}),
	}
}

func (e *RangeEngine) reserveRange(rangeID string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.inFlight == nil {
		e.inFlight = make(map[string]struct{})
	}
	if _, exists := e.inFlight[rangeID]; exists {
		return false
	}
	e.inFlight[rangeID] = struct{}{}
	return true
}

func (e *RangeEngine) releaseRange(rangeID string) {
	e.mu.Lock()
	delete(e.inFlight, rangeID)
	e.mu.Unlock()
}

// SetProvisioner attaches an optional post-boot RangeProvisioner executed at the end of Apply.
func (e *RangeEngine) SetProvisioner(p RangeProvisioner) {
	e.provisioner = p
}

// SetOwner configures the owner user ID persisted on ranges created by Apply.
func (e *RangeEngine) SetOwner(ownerID string) {
	e.mu.Lock()
	e.ownerID = strings.TrimSpace(ownerID)
	e.mu.Unlock()
}

// SetOrchestratorAddress configures the advertised and bind orchestrator addresses persisted on ranges created by Apply.
func (e *RangeEngine) SetOrchestratorAddress(advertiseAddr, bindIP string) {
	e.mu.Lock()
	e.orchestratorAddr = strings.TrimSpace(advertiseAddr)
	e.orchestratorBind = strings.TrimSpace(bindIP)
	e.mu.Unlock()
}

// Apply provisions isolated networks, per-node CoW overlays and seed ISOs, VMs, and state persistence.
// If any step fails, Apply rolls back created VMs, networks, and generated range assets.
// Apply refuses a range ID that is already recorded: its VMs, networks, and assets share the same
// names, so a rollback would destroy the existing range.
func (e *RangeEngine) Apply(ctx context.Context, topo domain.Topology) (ports.RangeState, error) {
	if e.hv == nil || e.state == nil || e.assets == nil {
		return ports.RangeState{}, fmt.Errorf("engine: RangeEngine requires non-nil hypervisor, state, and asset preparer")
	}

	rangeID := sanitizeRangeID(topo.Metadata.Name)
	if rangeID == "" {
		return ports.RangeState{}, fmt.Errorf("engine: topology metadata.name must produce a non-empty range ID")
	}

	// Reserve rangeID in-process until Apply completes (and either persists state or rolls back).
	if !e.reserveRange(rangeID) {
		return ports.RangeState{}, fmt.Errorf(
			"%w: %q (apply already in progress): wait for it to finish, or change metadata.name",
			ErrRangeExists, rangeID,
		)
	}
	defer e.releaseRange(rangeID)

	existing, err := e.state.GetRange(ctx, rangeID)
	if err == nil {
		return ports.RangeState{}, fmt.Errorf(
			"%w: %q (created from topology %q, status=%s): destroy it first, or change metadata.name",
			ErrRangeExists, rangeID, existing.Name, existing.Status,
		)
	}
	if !errors.Is(err, ports.ErrNotFound) {
		return ports.RangeState{}, fmt.Errorf("engine: check existing range %q: %w", rangeID, err)
	}

	networksMap := make(map[string]domain.Network, len(topo.Networks))
	mgmtNet := ""
	for _, net := range topo.Networks {
		networksMap[net.Name] = net
		if net.Management && mgmtNet == "" {
			mgmtNet = net.Name
		}
	}

	var createdNets []string
	var createdHandles []domain.VMHandle
	statePersisted := false

	rollback := func(cause error) error {
		var rbErrs []error
		if statePersisted {
			if err := e.state.DeleteRange(ctx, rangeID); err != nil && !errors.Is(err, ports.ErrNotFound) {
				rbErrs = append(rbErrs, fmt.Errorf("rollback delete state %q: %w", rangeID, err))
			}
		}
		for i := len(createdHandles) - 1; i >= 0; i-- {
			if err := e.hv.DestroyVM(ctx, createdHandles[i].ID); err != nil {
				rbErrs = append(rbErrs, fmt.Errorf("rollback destroy vm %q: %w", createdHandles[i].Name, err))
			}
		}
		for i := len(createdNets) - 1; i >= 0; i-- {
			if err := e.hv.DestroyNetwork(ctx, rangeID, createdNets[i]); err != nil {
				rbErrs = append(rbErrs, fmt.Errorf("rollback destroy network %q: %w", createdNets[i], err))
			}
		}
		if err := e.assets.CleanupRangeAssets(rangeID); err != nil {
			rbErrs = append(rbErrs, fmt.Errorf("rollback cleanup assets: %w", err))
		}
		if len(rbErrs) > 0 {
			return fmt.Errorf("%w (rollback errors: %v)", cause, errors.Join(rbErrs...))
		}
		return cause
	}

	for _, net := range topo.Networks {
		if err := e.hv.CreateNetwork(ctx, rangeID, net); err != nil {
			return ports.RangeState{}, rollback(fmt.Errorf("engine: create network %q: %w", net.Name, err))
		}
		createdNets = append(createdNets, net.Name)
	}

	for _, node := range topo.Nodes {
		nodeAssets, err := e.assets.PrepareNodeAssets(ctx, rangeID, node, networksMap)
		if err != nil {
			return ports.RangeState{}, rollback(fmt.Errorf("engine: prepare assets for node %q: %w", node.ID, err))
		}

		enforceNWFilter := false
		for _, iface := range node.Interfaces {
			if netSpec, ok := networksMap[iface.Network]; ok {
				if netSpec.Egress == "" || strings.EqualFold(strings.TrimSpace(netSpec.Egress), "deny") {
					enforceNWFilter = true
					break
				}
			}
		}

		handle, err := e.hv.CreateVM(ctx, ports.VMSpec{
			RangeID:         rangeID,
			Node:            node,
			OS:              nodeAssets.OS,
			OverlayQCOW2:    nodeAssets.OverlayQCOW2,
			SeedISOPath:     nodeAssets.SeedISOPath,
			VirtIOISOPath:   nodeAssets.VirtIOISOPath,
			ManagementNet:   mgmtNet,
			EnforceNWFilter: enforceNWFilter,
			EnableTPM:       nodeAssets.EnableTPM,
		})
		if err != nil {
			return ports.RangeState{}, rollback(fmt.Errorf("engine: create VM for node %q: %w", node.ID, err))
		}
		createdHandles = append(createdHandles, handle)

		if err := e.hv.StartVM(ctx, handle.ID); err != nil {
			return ports.RangeState{}, rollback(fmt.Errorf("engine: start VM %q: %w", handle.Name, err))
		}
	}

	e.mu.Lock()
	ownerID := e.ownerID
	orchAddr := e.orchestratorAddr
	orchBind := e.orchestratorBind
	e.mu.Unlock()

	rs := ports.RangeState{
		RangeID:          rangeID,
		Name:             topo.Metadata.Name,
		Status:           "provisioning",
		OwnerID:          ownerID,
		OrchestratorAddr: orchAddr,
		OrchestratorBind: orchBind,
		Topology:         topo,
		Handles:          createdHandles,
	}
	if err := e.state.SaveRange(ctx, rs); err != nil {
		return ports.RangeState{}, rollback(fmt.Errorf("engine: persist range state %q: %w", rangeID, err))
	}
	statePersisted = true

	if e.provisioner != nil {
		if err := e.provisioner.ProvisionRange(ctx, rs); err != nil {
			return ports.RangeState{}, rollback(fmt.Errorf("engine: provision range %q: %w", rangeID, err))
		}
	}

	rs.Status = "running"
	if err := e.state.SaveRange(ctx, rs); err != nil {
		return ports.RangeState{}, rollback(fmt.Errorf("engine: persist running state %q: %w", rangeID, err))
	}

	return rs, nil
}

// Stop shuts down all VMs belonging to rangeID and updates the persisted state to "stopped".
func (e *RangeEngine) Stop(ctx context.Context, rangeID string) (ports.RangeState, error) {
	rs, err := e.state.GetRange(ctx, rangeID)
	if err != nil {
		return ports.RangeState{}, err
	}

	for _, handle := range rs.Handles {
		if err := e.hv.StopVM(ctx, handle.ID); err != nil {
			return ports.RangeState{}, fmt.Errorf("engine: stop VM %q: %w", handle.Name, err)
		}
	}

	rs.Status = "stopped"
	if err := e.state.SaveRange(ctx, rs); err != nil {
		return ports.RangeState{}, fmt.Errorf("engine: update stopped state for %q: %w", rangeID, err)
	}
	return rs, nil
}

// Destroy tears down VMs, isolated networks, range disk artifacts, and the persisted state record.
func (e *RangeEngine) Destroy(ctx context.Context, rangeID string) error {
	rs, err := e.state.GetRange(ctx, rangeID)
	if err != nil {
		return err
	}

	var errs []error
	for i := len(rs.Handles) - 1; i >= 0; i-- {
		h := rs.Handles[i]
		if err := e.hv.DestroyVM(ctx, h.ID); err != nil {
			errs = append(errs, fmt.Errorf("destroy VM %q: %w", h.Name, err))
		}
	}

	for i := len(rs.Topology.Networks) - 1; i >= 0; i-- {
		net := rs.Topology.Networks[i]
		if err := e.hv.DestroyNetwork(ctx, rangeID, net.Name); err != nil {
			errs = append(errs, fmt.Errorf("destroy network %q: %w", net.Name, err))
		}
	}

	if err := e.assets.CleanupRangeAssets(rangeID); err != nil {
		errs = append(errs, fmt.Errorf("cleanup range assets: %w", err))
	}

	if err := e.state.DeleteRange(ctx, rangeID); err != nil {
		errs = append(errs, fmt.Errorf("delete range state %q: %w", rangeID, err))
	}

	return errors.Join(errs...)
}

// SnapshotCreate creates a named snapshot for nodeID inside rangeID.
func (e *RangeEngine) SnapshotCreate(ctx context.Context, rangeID, nodeID, snapName string) error {
	handle, err := e.resolveNodeHandle(ctx, rangeID, nodeID)
	if err != nil {
		return err
	}
	return e.hv.SnapshotCreate(ctx, handle.ID, snapName)
}

// SnapshotRevert reverts nodeID inside rangeID to a previously created snapshot.
func (e *RangeEngine) SnapshotRevert(ctx context.Context, rangeID, nodeID, snapName string) error {
	handle, err := e.resolveNodeHandle(ctx, rangeID, nodeID)
	if err != nil {
		return err
	}
	return e.hv.SnapshotRevert(ctx, handle.ID, snapName)
}

func (e *RangeEngine) resolveNodeHandle(ctx context.Context, rangeID, nodeID string) (domain.VMHandle, error) {
	rs, err := e.state.GetRange(ctx, rangeID)
	if err != nil {
		return domain.VMHandle{}, err
	}
	for _, h := range rs.Handles {
		if h.NodeID == nodeID || h.Name == nodeID || h.ID == nodeID {
			return h, nil
		}
	}
	return domain.VMHandle{}, fmt.Errorf("engine: node %q not found in range %q", nodeID, rangeID)
}

// Reconcile compares persisted ranges in StatePort against live libvirt domains and networks.
func (e *RangeEngine) Reconcile(ctx context.Context) (ReconcileReport, error) {
	inspector, ok := e.hv.(HypervisorInspector)
	if !ok {
		return ReconcileReport{}, fmt.Errorf("engine: hypervisor does not support managed resource inspection")
	}

	ranges, err := e.state.ListRanges(ctx)
	if err != nil {
		return ReconcileReport{}, err
	}
	liveDomains, err := inspector.ListManagedDomains(ctx)
	if err != nil {
		return ReconcileReport{}, err
	}
	liveNets, err := inspector.ListManagedNetworks(ctx)
	if err != nil {
		return ReconcileReport{}, err
	}

	expectedDomNames := make(map[string]struct{})
	expectedNetNames := make(map[string]struct{})
	for _, rs := range ranges {
		for _, h := range rs.Handles {
			expectedDomNames[h.Name] = struct{}{}
		}
		for _, n := range rs.Topology.Networks {
			expectedNetNames[fmt.Sprintf("meteor-%s-%s", rs.RangeID, n.Name)] = struct{}{}
		}
	}

	liveDomMap := make(map[string]domain.VMHandle, len(liveDomains))
	for _, d := range liveDomains {
		liveDomMap[d.Name] = d
	}
	liveNetMap := make(map[string]struct{}, len(liveNets))
	for _, n := range liveNets {
		liveNetMap[n] = struct{}{}
	}

	report := ReconcileReport{
		RangesChecked: len(ranges),
	}
	for _, rs := range ranges {
		rangeMissing := false
		for _, h := range rs.Handles {
			if _, exists := liveDomMap[h.Name]; !exists {
				report.MissingDomains = append(report.MissingDomains, h.Name)
				rangeMissing = true
			}
		}
		for _, n := range rs.Topology.Networks {
			netName := fmt.Sprintf("meteor-%s-%s", rs.RangeID, n.Name)
			if _, exists := liveNetMap[netName]; !exists {
				report.MissingNetworks = append(report.MissingNetworks, netName)
				rangeMissing = true
			}
		}
		if (rangeMissing && rs.Status == "running") || rs.Status == "provisioning" {
			rs.Status = "degraded"
			if saveErr := e.state.SaveRange(ctx, rs); saveErr != nil {
				return report, fmt.Errorf("engine: mark range %q degraded: %w", rs.RangeID, saveErr)
			}
		}
	}
	for _, d := range liveDomains {
		if _, expected := expectedDomNames[d.Name]; !expected {
			report.OrphanDomains = append(report.OrphanDomains, d)
		}
	}
	for _, n := range liveNets {
		if _, expected := expectedNetNames[n]; !expected {
			report.OrphanNetworks = append(report.OrphanNetworks, n)
		}
	}
	return report, nil
}

func sanitizeRangeID(name string) string {
	lower := strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	lastDash := false
	for _, r := range lower {
		isAlnum := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if isAlnum {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.TrimRight(b.String(), "-")
}
