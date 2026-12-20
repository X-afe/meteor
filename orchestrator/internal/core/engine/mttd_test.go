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

func TestMTTDCorrelatorExpectedRuleIDsExpectedMitreIDsAndRunScoping(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "mttd-exp-lab", License: "MIT"},
		Networks: []domain.Network{{Name: "mgmt-net", CIDR: "10.250.0.0/24", Management: true, Egress: "deny"}},
		Nodes: []domain.Node{
			{
				ID:         "target-win01",
				Image:      "win2022-base",
				Roles:      []string{"target"},
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "10.250.0.10"}},
			},
		},
	}
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "mttd-exp-lab", Name: "mttd-exp-lab", Status: "running", Topology: topo,
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	t0 := time.Date(2026, 12, 3, 1, 0, 0, 0, time.UTC)
	priorAlerted := t0.Add(2 * time.Second)
	// Prior run's detected record on the same rangeID.
	if err := store.RecordMTTD(ctx, domain.MTTDRecord{
		RangeID:          "mttd-exp-lab",
		TaskID:           "run1-task-1",
		TargetHost:       "10.250.0.10",
		MitreTechniqueID: "T1033",
		CommandHash:      "1111",
		StartedAt:        t0,
		AlertedAt:        &priorAlerted,
	}); err != nil {
		t.Fatalf("RecordMTTD(run1-task-1): %v", err)
	}

	// Current run's two tasks.
	tRun2 := t0.Add(5 * time.Minute)
	if err := store.RecordMTTD(ctx, domain.MTTDRecord{
		RangeID:          "mttd-exp-lab",
		TaskID:           "run2-task-1",
		TargetHost:       "10.250.0.10",
		MitreTechniqueID: "T1033",
		CommandHash:      "2222",
		StartedAt:        tRun2,
	}); err != nil {
		t.Fatalf("RecordMTTD(run2-task-1): %v", err)
	}
	if err := store.RecordMTTD(ctx, domain.MTTDRecord{
		RangeID:          "mttd-exp-lab",
		TaskID:           "run2-task-2",
		TargetHost:       "10.250.0.10",
		MitreTechniqueID: "T1087.002",
		CommandHash:      "3333",
		StartedAt:        tRun2.Add(5 * time.Second),
	}); err != nil {
		t.Fatalf("RecordMTTD(run2-task-2): %v", err)
	}

	correlator := NewMTTDCorrelator(store, topo, domain.Expectations{
		MTTDWindowSec:    60,
		MatchKeys:        []string{"target_ip", "mitre_technique_id", "time_window", "command_hash"},
		ExpectedRuleIDs:  []string{"92051", "92052"},
		ExpectedMitreIDs: []string{"T1033"},
	})

	// Alert with non-matching RuleID must be rejected even if all 4 keys match.
	if _, ok, err := correlator.CorrelateAlert(ctx, "mttd-exp-lab", domain.AlertEvent{
		Timestamp:   tRun2.Add(3 * time.Second),
		SourceIP:    "10.250.0.10",
		RuleID:      "99999",
		MitreIDs:    []string{"T1033"},
		CommandHash: "2222",
	}); err != nil || ok {
		t.Fatalf("expected unexpected RuleID rejection, got ok=%v err=%v", ok, err)
	}

	// Alert with matching RuleID but MITRE ID not in ExpectedMitreIDs must be rejected.
	if _, ok, err := correlator.CorrelateAlert(ctx, "mttd-exp-lab", domain.AlertEvent{
		Timestamp:   tRun2.Add(8 * time.Second),
		SourceIP:    "10.250.0.10",
		RuleID:      "92052",
		MitreIDs:    []string{"T1087.002"},
		CommandHash: "3333",
	}); err != nil || ok {
		t.Fatalf("expected unexpected MITRE ID rejection, got ok=%v err=%v", ok, err)
	}

	// Alert satisfying both ExpectedRuleIDs and ExpectedMitreIDs matches run2-task-1.
	rec, ok, err := correlator.CorrelateAlert(ctx, "mttd-exp-lab", domain.AlertEvent{
		Timestamp:   tRun2.Add(4 * time.Second),
		SourceIP:    "10.250.0.10",
		RuleID:      "92051",
		MitreIDs:    []string{"T1033"},
		CommandHash: "2222",
	})
	if err != nil || !ok || rec.TaskID != "run2-task-1" {
		t.Fatalf("expected run2-task-1 match, got rec=%+v ok=%v err=%v", rec, ok, err)
	}

	allRecords, err := store.ListMTTD(ctx, "mttd-exp-lab")
	if err != nil {
		t.Fatalf("ListMTTD: %v", err)
	}
	if len(allRecords) != 3 {
		t.Fatalf("expected 3 total records across runs, got %d", len(allRecords))
	}

	// Unscoped scorecard would show 2/3 (66.7%), while run2-scoped scorecard shows 1/2 (50.0%) with MeanMTTD=4s.
	run2Score := ComputeRunScorecard(allRecords, []string{"run2-task-1", "run2-task-2"})
	if run2Score.TotalSteps != 2 || run2Score.DetectedSteps != 1 || run2Score.DetectionRatePct != 50.0 || run2Score.MeanMTTD != 4*time.Second {
		t.Fatalf("unexpected run2 scoped scorecard: %+v", run2Score)
	}

	// EvaluateExpectedMitreIDs reports detected vs missing techniques for run2.
	run2Records := FilterMTTDRecordsByTaskIDs(allRecords, []string{"run2-task-1", "run2-task-2"})
	matched, missing := EvaluateExpectedMitreIDs(run2Records, []string{"T1033", "T1087.002"})
	if len(matched) != 1 || matched[0] != "T1033" || len(missing) != 1 || missing[0] != "T1087.002" {
		t.Fatalf("unexpected EvaluateExpectedMitreIDs: matched=%v missing=%v", matched, missing)
	}
}

func TestMTTDCorrelatorRunScopedTaskFilterPreventsStaleRecordStealing(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "mttd-rerun-lab", License: "MIT"},
		Networks: []domain.Network{{Name: "mgmt-net", CIDR: "10.250.0.0/24", Management: true, Egress: "deny"}},
		Nodes: []domain.Node{
			{
				ID:         "target-win01",
				Image:      "win2022-base",
				Roles:      []string{"target"},
				Interfaces: []domain.NodeInterface{{Network: "mgmt-net", IP: "10.250.0.10"}},
			},
		},
	}
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "mttd-rerun-lab", Name: "mttd-rerun-lab", Status: "running", Topology: topo,
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	// Run 1 left an UNALERTED record still inside the 120s MTTD window with identical host/MITRE/hash.
	tRun1 := time.Date(2026, 12, 3, 2, 0, 0, 0, time.UTC)
	tRun2 := tRun1.Add(20 * time.Second)
	for _, rec := range []domain.MTTDRecord{
		{
			RangeID:          "mttd-rerun-lab",
			TaskID:           "run1-stale-task",
			TargetHost:       "10.250.0.10",
			MitreTechniqueID: "T1033",
			CommandHash:      "samehash",
			StartedAt:        tRun1,
		},
		{
			RangeID:          "mttd-rerun-lab",
			TaskID:           "run2-active-task",
			TargetHost:       "10.250.0.10",
			MitreTechniqueID: "T1033",
			CommandHash:      "samehash",
			StartedAt:        tRun2,
		},
	} {
		if err := store.RecordMTTD(ctx, rec); err != nil {
			t.Fatalf("RecordMTTD(%s): %v", rec.TaskID, err)
		}
	}

	correlator := NewMTTDCorrelator(store, topo, domain.Expectations{
		MTTDWindowSec: 120,
		MatchKeys:     []string{"target_ip", "mitre_technique_id", "time_window", "command_hash"},
	})
	correlator.SetTaskFilter(func(taskID string) bool {
		return taskID == "run2-active-task"
	})

	matchedRec, ok, err := correlator.CorrelateAlert(ctx, "mttd-rerun-lab", domain.AlertEvent{
		Timestamp:   tRun2.Add(3 * time.Second),
		SourceIP:    "10.250.0.10",
		MitreIDs:    []string{"T1033"},
		CommandHash: "samehash",
	})
	if err != nil || !ok {
		t.Fatalf("expected correlation match for run2-active-task, got ok=%v err=%v", ok, err)
	}
	if matchedRec.TaskID != "run2-active-task" {
		t.Fatalf("stale Run 1 record stole Run 2 alert: matched %q instead of run2-active-task", matchedRec.TaskID)
	}

	allRecords, err := store.ListMTTD(ctx, "mttd-rerun-lab")
	if err != nil {
		t.Fatalf("ListMTTD: %v", err)
	}
	run2Score := ComputeRunScorecard(allRecords, []string{"run2-active-task"})
	if run2Score.TotalSteps != 1 || run2Score.DetectedSteps != 1 || run2Score.DetectionRatePct != 100.0 || run2Score.MeanMTTD != 3*time.Second {
		t.Fatalf("expected 100%% Run 2 scorecard with MeanMTTD=3s, got %+v", run2Score)
	}
}
