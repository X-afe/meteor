// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

// NodeAssets holds per-node disk overlay and seed ISO paths prepared outside core domain logic.
type NodeAssets struct {
	OverlayQCOW2  string
	SeedISOPath   string
	VirtIOISOPath string
}

// AssetPreparer prepares and cleans up QCOW2 overlays and seed ISOs for a range.
type AssetPreparer interface {
	PrepareNodeAssets(ctx context.Context, rangeID string, node domain.Node, networks map[string]domain.Network) (NodeAssets, error)
	CleanupRangeAssets(rangeID string) error
}

// RangeEngine orchestrates cyber range deployments, stops, and teardowns across Hexagonal ports.
type RangeEngine struct {
	hv     ports.HypervisorPort
	state  ports.StatePort
	assets AssetPreparer
}

// NewRangeEngine constructs a RangeEngine wired to HypervisorPort, StatePort, and AssetPreparer.
func NewRangeEngine(hv ports.HypervisorPort, state ports.StatePort, assets AssetPreparer) *RangeEngine {
	return &RangeEngine{
		hv:     hv,
		state:  state,
		assets: assets,
	}
}

// Apply provisions isolated networks, per-node CoW overlays and seed ISOs, VMs, and state persistence.
// If any step fails, Apply rolls back created VMs, networks, and generated range assets.
func (e *RangeEngine) Apply(ctx context.Context, topo domain.Topology) (ports.RangeState, error) {
	if e.hv == nil || e.state == nil || e.assets == nil {
		return ports.RangeState{}, fmt.Errorf("engine: RangeEngine requires non-nil hypervisor, state, and asset preparer")
	}

	rangeID := sanitizeRangeID(topo.Metadata.Name)
	if rangeID == "" {
		return ports.RangeState{}, fmt.Errorf("engine: topology metadata.name must produce a non-empty range ID")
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

	rollback := func(cause error) error {
		var rbErrs []error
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

		handle, err := e.hv.CreateVM(ctx, ports.VMSpec{
			RangeID:       rangeID,
			Node:          node,
			OverlayQCOW2:  nodeAssets.OverlayQCOW2,
			SeedISOPath:   nodeAssets.SeedISOPath,
			ManagementNet: mgmtNet,
		})
		if err != nil {
			return ports.RangeState{}, rollback(fmt.Errorf("engine: create VM for node %q: %w", node.ID, err))
		}
		createdHandles = append(createdHandles, handle)

		if err := e.hv.StartVM(ctx, handle.ID); err != nil {
			return ports.RangeState{}, rollback(fmt.Errorf("engine: start VM %q: %w", handle.Name, err))
		}
	}

	rs := ports.RangeState{
		RangeID:  rangeID,
		Name:     topo.Metadata.Name,
		Status:   "running",
		Topology: topo,
		Handles:  createdHandles,
	}
	if err := e.state.SaveRange(ctx, rs); err != nil {
		return ports.RangeState{}, rollback(fmt.Errorf("engine: persist range state %q: %w", rangeID, err))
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
