// SPDX-License-Identifier: MPL-2.0

package ports

import (
	"context"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
)

// VMSpec describes the resources and image overlay needed to define a VM.
type VMSpec struct {
	RangeID         string
	Node            domain.Node
	OS              string
	OverlayQCOW2    string
	SeedISOPath     string
	VirtIOISOPath   string
	ManagementNet   string
	EnforceNWFilter bool
	EnableTPM       bool
}

// HypervisorPort abstracts local/remote hypervisor lifecycles, QCOW2 CoW overlays, and SDN isolation.
type HypervisorPort interface {
	CreateNetwork(ctx context.Context, rangeID string, net domain.Network) error
	DestroyNetwork(ctx context.Context, rangeID string, networkName string) error
	CreateVM(ctx context.Context, spec VMSpec) (domain.VMHandle, error)
	StartVM(ctx context.Context, vmID string) error
	StopVM(ctx context.Context, vmID string) error
	DestroyVM(ctx context.Context, vmID string) error
	SnapshotCreate(ctx context.Context, vmID string, name string) error
	SnapshotRevert(ctx context.Context, vmID string, name string) error
	GetMetrics(ctx context.Context, vmID string) (domain.VMMetrics, error)
}
