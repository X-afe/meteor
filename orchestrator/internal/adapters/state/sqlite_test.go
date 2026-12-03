// SPDX-License-Identifier: MPL-2.0

package state

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

func sampleTopology(name string) domain.Topology {
	return domain.Topology{
		APIVersion: "meteor.x-afe.org/v1alpha1",
		Kind:       "Topology",
		Metadata: domain.Metadata{
			Name:    name,
			License: "MIT",
		},
		Networks: []domain.Network{
			{Name: "mgmt-net", CIDR: "10.250.0.0/24", Management: true, Egress: "deny"},
		},
		Nodes: []domain.Node{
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
		Telemetry: domain.TelemetrySpec{
			Provider:    "wazuh",
			WebhookPort: 8443,
		},
	}
}

func TestOpenSQLiteFileAndMemory(t *testing.T) {
	memStore, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite(:memory:) failed: %v", err)
	}
	if err := memStore.Close(); err != nil {
		t.Fatalf("memStore.Close() failed: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "sub", ".meteor.db")
	fileStore, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite(%q) failed: %v", dbPath, err)
	}
	defer func() { _ = fileStore.Close() }()

	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("expected sqlite db file at %q: %v", dbPath, err)
	}
}

func TestSQLiteStoreRangeCRUD(t *testing.T) {
	store, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()

	if _, err := store.GetRange(ctx, "missing"); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing GetRange, got %v", err)
	}
	if err := store.DeleteRange(ctx, "missing"); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing DeleteRange, got %v", err)
	}

	initial := ports.RangeState{
		RangeID:  "range-01",
		Name:     "lab-one",
		Status:   "provisioning",
		Topology: sampleTopology("lab-one"),
		Handles: []domain.VMHandle{
			{ID: "vm-uuid-1", Name: "range-01-target-win01", NodeID: "target-win01"},
		},
	}
	if err := store.SaveRange(ctx, initial); err != nil {
		t.Fatalf("SaveRange(initial) failed: %v", err)
	}

	got, err := store.GetRange(ctx, "range-01")
	if err != nil {
		t.Fatalf("GetRange failed: %v", err)
	}
	if got.Name != "lab-one" || got.Status != "provisioning" || len(got.Handles) != 1 {
		t.Fatalf("unexpected GetRange result: %+v", got)
	}
	if got.Topology.Metadata.Name != "lab-one" {
		t.Fatalf("unexpected topology name: %q", got.Topology.Metadata.Name)
	}

	updated := initial
	updated.Status = "running"
	updated.Handles = nil
	if err := store.SaveRange(ctx, updated); err != nil {
		t.Fatalf("SaveRange(updated) failed: %v", err)
	}

	gotUpdated, err := store.GetRange(ctx, "range-01")
	if err != nil {
		t.Fatalf("GetRange after update failed: %v", err)
	}
	if gotUpdated.Status != "running" {
		t.Fatalf("expected status=running, got %q", gotUpdated.Status)
	}
	if gotUpdated.Handles == nil || len(gotUpdated.Handles) != 0 {
		t.Fatalf("expected non-nil empty handles slice, got %#v", gotUpdated.Handles)
	}

	second := ports.RangeState{
		RangeID:  "range-02",
		Name:     "lab-two",
		Status:   "stopped",
		Topology: sampleTopology("lab-two"),
	}
	if err := store.SaveRange(ctx, second); err != nil {
		t.Fatalf("SaveRange(second) failed: %v", err)
	}

	list, err := store.ListRanges(ctx)
	if err != nil {
		t.Fatalf("ListRanges failed: %v", err)
	}
	if len(list) != 2 || list[0].RangeID != "range-01" || list[1].RangeID != "range-02" {
		t.Fatalf("unexpected ListRanges output: %+v", list)
	}

	if err := store.DeleteRange(ctx, "range-01"); err != nil {
		t.Fatalf("DeleteRange failed: %v", err)
	}
	if _, err := store.GetRange(ctx, "range-01"); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteRange, got %v", err)
	}
}

func TestSQLiteStoreMTTDAndCascadeDelete(t *testing.T) {
	store, err := OpenSQLite(filepath.Join(t.TempDir(), ".meteor.db"))
	if err != nil {
		t.Fatalf("OpenSQLite failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:  "range-mttd",
		Name:     "mttd-lab",
		Status:   "running",
		Topology: sampleTopology("mttd-lab"),
	}); err != nil {
		t.Fatalf("SaveRange failed: %v", err)
	}

	t0 := time.Date(2026, 12, 2, 13, 0, 0, 0, time.UTC)
	alerted := t0.Add(12 * time.Second)
	triaged := t0.Add(30 * time.Second)
	contained := t0.Add(60 * time.Second)

	rec1 := domain.MTTDRecord{
		RangeID:          "range-mttd",
		TaskID:           "step-whoami",
		TargetHost:       "192.168.10.10",
		MitreTechniqueID: "T1033",
		CommandHash:      "sha256:abc",
		StartedAt:        t0,
	}
	rec2 := domain.MTTDRecord{
		RangeID:          "range-mttd",
		TaskID:           "step-net-users",
		TargetHost:       "192.168.10.10",
		MitreTechniqueID: "T1087.002",
		CommandHash:      "sha256:def",
		StartedAt:        t0.Add(5 * time.Second),
		AlertedAt:        &alerted,
		TriagedAt:        &triaged,
		ContainedAt:      &contained,
	}

	if err := store.RecordMTTD(ctx, rec1); err != nil {
		t.Fatalf("RecordMTTD(rec1) failed: %v", err)
	}
	if err := store.RecordMTTD(ctx, rec2); err != nil {
		t.Fatalf("RecordMTTD(rec2) failed: %v", err)
	}

	records, err := store.ListMTTD(ctx, "range-mttd")
	if err != nil {
		t.Fatalf("ListMTTD failed: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("expected 2 MTTD records, got %d", len(records))
	}
	if records[0].AlertedAt != nil || records[0].TaskID != "step-whoami" {
		t.Fatalf("unexpected first MTTD record: %+v", records[0])
	}

	// Upsert rec1 with AlertedAt and verify no duplicate row is created.
	rec1.AlertedAt = &alerted
	if err := store.RecordMTTD(ctx, rec1); err != nil {
		t.Fatalf("RecordMTTD(upsert rec1) failed: %v", err)
	}
	upserted, err := store.ListMTTD(ctx, "range-mttd")
	if err != nil {
		t.Fatalf("ListMTTD after upsert failed: %v", err)
	}
	if len(upserted) != 2 || upserted[0].AlertedAt == nil || !upserted[0].AlertedAt.Equal(alerted) {
		t.Fatalf("expected rec1 upsert in place, got %+v", upserted)
	}
	if records[1].AlertedAt == nil || !records[1].AlertedAt.Equal(alerted) {
		t.Fatalf("expected AlertedAt=%v, got %v", alerted, records[1].AlertedAt)
	}
	if records[1].TriagedAt == nil || !records[1].TriagedAt.Equal(triaged) {
		t.Fatalf("expected TriagedAt=%v, got %v", triaged, records[1].TriagedAt)
	}
	if records[1].ContainedAt == nil || !records[1].ContainedAt.Equal(contained) {
		t.Fatalf("expected ContainedAt=%v, got %v", contained, records[1].ContainedAt)
	}

	if err := store.DeleteRange(ctx, "range-mttd"); err != nil {
		t.Fatalf("DeleteRange failed: %v", err)
	}
	remaining, err := store.ListMTTD(ctx, "range-mttd")
	if err != nil {
		t.Fatalf("ListMTTD after delete failed: %v", err)
	}
	if len(remaining) != 0 {
		t.Fatalf("expected 0 MTTD records after DeleteRange, got %d", len(remaining))
	}
}
