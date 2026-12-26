// SPDX-License-Identifier: MPL-2.0

package state

import (
	"context"
	"errors"
	"testing"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

func TestStoreGetUserByIDAndSetRangeOwner(t *testing.T) {
	store, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	alice := &domain.UserRecord{Username: "alice", Role: domain.RoleViewer}
	bob := &domain.UserRecord{Username: "bob", Role: domain.RoleOperator}
	if err := store.UpsertUser(ctx, alice); err != nil {
		t.Fatalf("UpsertUser(alice): %v", err)
	}
	if err := store.UpsertUser(ctx, bob); err != nil {
		t.Fatalf("UpsertUser(bob): %v", err)
	}

	gotAlice, err := store.GetUserByID(ctx, alice.ID)
	if err != nil {
		t.Fatalf("GetUserByID(alice): %v", err)
	}
	if gotAlice.Username != "alice" || gotAlice.Role != domain.RoleViewer {
		t.Fatalf("unexpected GetUserByID result: %+v", gotAlice)
	}
	if _, err := store.GetUserByID(ctx, "usr_missing"); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing user ID, got %v", err)
	}

	orig := ports.RangeState{
		RangeID: "owner-lab",
		Name:    "Owner Lab",
		Status:  "running",
		Topology: domain.Topology{
			Metadata: domain.Metadata{Name: "Owner Lab"},
			Nodes:    []domain.Node{{ID: "dc01", Image: "win2022"}},
		},
		Handles: []domain.VMHandle{{ID: "vm-1", NodeID: "dc01", Name: "dc01"}},
	}
	if err := store.SaveRange(ctx, orig); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	if _, err := store.SetRangeOwner(ctx, "missing-range", alice.ID); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing range, got %v", err)
	}

	updated, err := store.SetRangeOwner(ctx, "owner-lab", alice.ID)
	if err != nil {
		t.Fatalf("SetRangeOwner(alice): %v", err)
	}
	if updated.OwnerID != alice.ID || updated.Status != "running" || len(updated.Handles) != 1 || len(updated.Topology.Nodes) != 1 {
		t.Fatalf("SetRangeOwner corrupted fields: %+v", updated)
	}

	aliceRanges, err := store.ListRangesByOwner(ctx, alice.ID)
	if err != nil || len(aliceRanges) != 1 || aliceRanges[0].RangeID != "owner-lab" {
		t.Fatalf("expected owner-lab for alice, got %+v err=%v", aliceRanges, err)
	}

	// Transfer to bob and verify alice no longer owns it.
	if _, err := store.SetRangeOwner(ctx, "owner-lab", bob.ID); err != nil {
		t.Fatalf("SetRangeOwner(bob): %v", err)
	}
	aliceRanges, err = store.ListRangesByOwner(ctx, alice.ID)
	if err != nil || len(aliceRanges) != 0 {
		t.Fatalf("expected 0 ranges for alice after transfer, got %+v err=%v", aliceRanges, err)
	}
	bobRanges, err := store.ListRangesByOwner(ctx, bob.ID)
	if err != nil || len(bobRanges) != 1 || bobRanges[0].OwnerID != bob.ID {
		t.Fatalf("expected owner-lab for bob after transfer, got %+v err=%v", bobRanges, err)
	}
}
