// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"testing"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

func TestMTTDCorrelatorMultiKeyAndScorecard(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "mttd-lab", License: "MIT"},
		Networks: []domain.Network{
			{Name: "mgmt-net", CIDR: "10.250.0.0/24", Management: true, Egress: "deny"},
			{Name: "corp", CIDR: "192.168.10.0/24", Egress: "deny"},
		},
		Nodes: []domain.Node{
			{
				ID:    "target-win01",
				Image: "win2022-base",
				Roles: []string{"target"},
				Interfaces: []domain.NodeInterface{
					{Network: "mgmt-net", IP: "10.250.0.10"},
					{Network: "corp", IP: "192.168.10.10"},
				},
			},
		},
	}

	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:  "mttd-lab",
		Name:     "mttd-lab",
		Status:   "running",
		Topology: topo,
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	t0 := time.Date(2026, 12, 3, 0, 10, 0, 0, time.UTC)
	if err := store.RecordMTTD(ctx, domain.MTTDRecord{
		RangeID:          "mttd-lab",
		TaskID:           "task-1",
		TargetHost:       "10.250.0.10",
		MitreTechniqueID: "T1033",
		CommandHash:      "aaaa1111",
		StartedAt:        t0,
	}); err != nil {
		t.Fatalf("RecordMTTD(task-1): %v", err)
	}
	if err := store.RecordMTTD(ctx, domain.MTTDRecord{
		RangeID:          "mttd-lab",
		TaskID:           "task-2",
		TargetHost:       "10.250.0.10",
		MitreTechniqueID: "T1087.002",
		CommandHash:      "bbbb2222",
		StartedAt:        t0.Add(10 * time.Second),
	}); err != nil {
		t.Fatalf("RecordMTTD(task-2): %v", err)
	}

	correlator := NewMTTDCorrelator(store, topo, domain.Expectations{
		MTTDWindowSec: 60,
		MatchKeys:     []string{"target_ip", "mitre_technique_id", "time_window", "command_hash"},
	})

	// Reject wrong host
	if _, ok, err := correlator.CorrelateAlert(ctx, "mttd-lab", domain.AlertEvent{
		Timestamp:   t0.Add(4 * time.Second),
		SourceIP:    "10.250.0.99",
		MitreIDs:    []string{"T1033"},
		CommandHash: "aaaa1111",
	}); err != nil || ok {
		t.Fatalf("expected wrong host rejection, got ok=%v err=%v", ok, err)
	}

	// Reject wrong MITRE ID
	if _, ok, err := correlator.CorrelateAlert(ctx, "mttd-lab", domain.AlertEvent{
		Timestamp:   t0.Add(4 * time.Second),
		SourceIP:    "10.250.0.10",
		MitreIDs:    []string{"T1059"},
		CommandHash: "aaaa1111",
	}); err != nil || ok {
		t.Fatalf("expected wrong MITRE ID rejection, got ok=%v err=%v", ok, err)
	}

	// Reject outside time window
	if _, ok, err := correlator.CorrelateAlert(ctx, "mttd-lab", domain.AlertEvent{
		Timestamp:   t0.Add(120 * time.Second),
		SourceIP:    "10.250.0.10",
		MitreIDs:    []string{"T1033"},
		CommandHash: "aaaa1111",
	}); err != nil || ok {
		t.Fatalf("expected out-of-window rejection, got ok=%v err=%v", ok, err)
	}

	// Reject wrong command hash
	if _, ok, err := correlator.CorrelateAlert(ctx, "mttd-lab", domain.AlertEvent{
		Timestamp:   t0.Add(4 * time.Second),
		SourceIP:    "10.250.0.10",
		MitreIDs:    []string{"T1033"},
		CommandHash: "deadbeef",
	}); err != nil || ok {
		t.Fatalf("expected wrong command hash rejection, got ok=%v err=%v", ok, err)
	}

	// Match task-1 via secondary interface IP alias (192.168.10.10 -> target-win01 -> 10.250.0.10)
	rec, ok, err := correlator.CorrelateAlert(ctx, "mttd-lab", domain.AlertEvent{
		AlertID:     "alert-1",
		Timestamp:   t0.Add(6 * time.Second),
		SourceIP:    "192.168.10.10",
		MitreIDs:    []string{"T1033"},
		CommandHash: "aaaa1111",
	})
	if err != nil || !ok {
		t.Fatalf("expected task-1 correlation match, got ok=%v err=%v", ok, err)
	}
	if d, valid := rec.TimeToAlert(); !valid || d != 6*time.Second {
		t.Fatalf("expected TimeToAlert=6s, got %v (valid=%v)", d, valid)
	}

	records, err := store.ListMTTD(ctx, "mttd-lab")
	if err != nil {
		t.Fatalf("ListMTTD: %v", err)
	}
	scorecard := ComputeScorecard(records)
	if scorecard.TotalSteps != 2 || scorecard.DetectedSteps != 1 {
		t.Fatalf("unexpected scorecard counts: %+v", scorecard)
	}
	if scorecard.DetectionRatePct != 50.0 || scorecard.MeanMTTD != 6*time.Second {
		t.Fatalf("unexpected scorecard metrics: %+v", scorecard)
	}
}
