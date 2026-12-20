// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"fmt"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

func TestPurpleTrackerExactAndFallbackCorrelationAndScorecard(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	d1 := t0.Add(5 * time.Second)  // MTTD = 5s
	d2 := t0.Add(25 * time.Second) // Started t0+10s -> MTTD = 15s

	topo := domain.Topology{
		Metadata: domain.Metadata{Name: "purple-lab", License: "MIT"},
		Nodes: []domain.Node{
			{
				ID:    "target-win01",
				Image: "win2022-base",
				Interfaces: []domain.NodeInterface{
					{Network: "mgmt-net", IP: "10.250.0.10"},
					{Network: "corp", IP: "192.168.10.10"},
				},
			},
			{
				ID:    "target-lin01",
				Image: "ubuntu24-base",
				Interfaces: []domain.NodeInterface{
					{Network: "mgmt-net", IP: "10.250.0.20"},
				},
			},
		},
	}

	tracker := NewPurpleTracker(
		WithTopologyHosts(topo),
		WithStepMapping(map[string]string{
			"task-1": "step-whoami",
			"task-2": "step-domain-enum",
			"task-3": "step-shadow-read",
			"task-4": "step-undetected",
		}),
	)

	d3 := t0.Add(40 * time.Second) // Started t0+30s -> MTTD = 10s
	tracker.IngestMTTDRecords([]domain.MTTDRecord{
		{
			RangeID:          "purple-lab",
			TaskID:           "task-1",
			TargetHost:       "10.250.0.10",
			MitreTechniqueID: "T1033",
			StartedAt:        t0,
			AlertedAt:        &d1,
		},
		{
			RangeID:          "purple-lab",
			TaskID:           "task-2",
			TargetHost:       "10.250.0.10",
			MitreTechniqueID: "T1087.002",
			StartedAt:        t0.Add(10 * time.Second),
			AlertedAt:        &d2,
		},
		{
			RangeID:          "purple-lab",
			TaskID:           "task-3",
			TargetHost:       "10.250.0.20",
			MitreTechniqueID: "T1003.008",
			StartedAt:        t0.Add(30 * time.Second),
			AlertedAt:        &d3,
		},
		{
			RangeID:          "purple-lab",
			TaskID:           "task-4",
			TargetHost:       "10.250.0.20",
			MitreTechniqueID: "T1082",
			StartedAt:        t0.Add(45 * time.Second),
			AlertedAt:        nil, // Undetected
		},
	})
	tracker.SetSIEMProvider("task-1", "elk")

	// 1. Exact TaskID match for triage & containment on task-1.
	e1Triage, matched, err := tracker.RecordLifecycleEvent(PurpleLifecycleEvent{
		Kind:      PurpleEventTriage,
		RangeID:   "purple-lab",
		TaskID:    "task-1",
		Analyst:   "alice",
		Notes:     "Confirmed process tree",
		Timestamp: d1.Add(20 * time.Second), // MTTT = 20s
	})
	if err != nil || !matched {
		t.Fatalf("triage task-1 failed: matched=%v err=%v", matched, err)
	}
	if !e1Triage.Triaged || !almostEqual(e1Triage.MTTTSec, 20.0) || e1Triage.TriageAnalyst != "alice" || e1Triage.StepID != "step-whoami" {
		t.Fatalf("unexpected task-1 triage entry: %+v", e1Triage)
	}

	e1Contain, matched, err := tracker.RecordLifecycleEvent(PurpleLifecycleEvent{
		Kind:      PurpleEventContainment,
		RangeID:   "purple-lab",
		TaskID:    "task-1",
		Analyst:   "alice",
		Action:    "isolate-host",
		Timestamp: d1.Add(55 * time.Second), // MTTC = 55s, TotalResponse = 60s
	})
	if err != nil || !matched {
		t.Fatalf("contain task-1 failed: matched=%v err=%v", matched, err)
	}
	if !e1Contain.Contained || !almostEqual(e1Contain.MTTCSec, 55.0) || !almostEqual(e1Contain.TotalResponseSec, 60.0) || e1Contain.ContainmentAction != "isolate-host" {
		t.Fatalf("unexpected task-1 contain entry: %+v", e1Contain)
	}

	// 2. Fallback (TargetIP + MitreID) match via secondary topology NIC IP (192.168.10.10 -> target-win01 -> 10.250.0.10) on task-2.
	e2Triage, matched, err := tracker.RecordLifecycleEvent(PurpleLifecycleEvent{
		Kind:      PurpleEventTriage,
		RangeID:   "purple-lab",
		TargetIP:  "192.168.10.10",
		MitreID:   "t1087.002",
		Analyst:   "bob",
		Notes:     "SOAR ticket opened",
		Provider:  "splunk",
		Timestamp: d2.Add(40 * time.Second), // MTTT = 40s
	})
	if err != nil || !matched {
		t.Fatalf("fallback triage task-2 failed: matched=%v err=%v", matched, err)
	}
	if e2Triage.TaskID != "task-2" || !almostEqual(e2Triage.MTTTSec, 40.0) || e2Triage.SIEMProvider != "splunk" {
		t.Fatalf("unexpected task-2 fallback triage entry: %+v", e2Triage)
	}

	// 3. Fallback match by hostname for containment on task-2.
	e2Contain, matched, err := tracker.RecordLifecycleEvent(PurpleLifecycleEvent{
		Kind:      PurpleEventContainment,
		RangeID:   "purple-lab",
		TargetIP:  "target-win01",
		MitreID:   "T1087.002",
		Analyst:   "bob",
		Action:    "disable-account",
		Timestamp: d2.Add(105 * time.Second), // MTTC = 105s, TotalResponse = 120s (15s + 105s)
	})
	if err != nil || !matched {
		t.Fatalf("fallback contain task-2 failed: matched=%v err=%v", matched, err)
	}
	if e2Contain.TaskID != "task-2" || !almostEqual(e2Contain.MTTCSec, 105.0) || !almostEqual(e2Contain.TotalResponseSec, 120.0) {
		t.Fatalf("unexpected task-2 contain entry: %+v", e2Contain)
	}

	// Unknown explicit TaskID must NOT fall back to another task.
	if _, matched, err := tracker.RecordLifecycleEvent(PurpleLifecycleEvent{
		Kind:      PurpleEventTriage,
		TaskID:    "task-does-not-exist",
		TargetIP:  "10.250.0.20",
		MitreID:   "T1003.008",
		Timestamp: d3.Add(5 * time.Second),
	}); err != nil || matched {
		t.Fatalf("expected no match for unknown explicit TaskID, got matched=%v err=%v", matched, err)
	}

	// Verify aggregate scorecard:
	// Total=4, Detected=3 (75%), Triaged=2 (50%), Contained=2 (50%)
	// MTTD: [5, 15, 10] -> min=5, mean=10, max=15
	// MTTT: [20, 40] -> min=20, mean=30, max=40
	// MTTC: [55, 105] -> min=55, mean=80, max=105
	// TotalResponse: [60, 120] -> mean=90
	sc := tracker.Scorecard()
	if sc.TotalSteps != 4 || sc.DetectedSteps != 3 || sc.TriagedSteps != 2 || sc.ContainedSteps != 2 {
		t.Fatalf("unexpected counts in scorecard: %+v", sc)
	}
	if !almostEqual(sc.DetectionRatePct, 75.0) || !almostEqual(sc.TriageRatePct, 50.0) || !almostEqual(sc.ContainmentRatePct, 50.0) {
		t.Fatalf("unexpected rates in scorecard: %+v", sc)
	}
	if !almostEqual(sc.MinMTTDSec, 5.0) || !almostEqual(sc.MeanMTTDSec, 10.0) || !almostEqual(sc.MaxMTTDSec, 15.0) {
		t.Fatalf("unexpected MTTD stats: %+v", sc)
	}
	if !almostEqual(sc.MinMTTTSec, 20.0) || !almostEqual(sc.MeanMTTTSec, 30.0) || !almostEqual(sc.MaxMTTTSec, 40.0) {
		t.Fatalf("unexpected MTTT stats: %+v", sc)
	}
	if !almostEqual(sc.MinMTTCSec, 55.0) || !almostEqual(sc.MeanMTTCSec, 80.0) || !almostEqual(sc.MaxMTTCSec, 105.0) {
		t.Fatalf("unexpected MTTC stats: %+v", sc)
	}
	if !almostEqual(sc.MeanTotalResponseSec, 90.0) {
		t.Fatalf("unexpected MeanTotalResponseSec: got %f want 90.0", sc.MeanTotalResponseSec)
	}

	// Verify Entries() returns chronological deep copies.
	entries := tracker.Entries()
	if len(entries) != 4 {
		t.Fatalf("expected 4 entries, got %d", len(entries))
	}
	if entries[0].TaskID != "task-1" || entries[1].TaskID != "task-2" || entries[2].TaskID != "task-3" || entries[3].TaskID != "task-4" {
		t.Fatalf("entries not chronologically ordered: %+v", entries)
	}
	entries[0].TriageAnalyst = "mutated"
	if fresh := tracker.Entries(); fresh[0].TriageAnalyst != "alice" {
		t.Fatalf("Entries() did not return an isolated copy")
	}
}

func TestPurpleTrackerClockSkewClampingAndPreDetectionPolicy(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	detectedAt := t0.Add(10 * time.Second)

	tracker := NewPurpleTracker(WithClockSkewGrace(2 * time.Second))
	tracker.IngestMTTDRecords([]domain.MTTDRecord{
		{
			RangeID:          "skew-lab",
			TaskID:           "task-detected",
			TargetHost:       "10.250.0.10",
			MitreTechniqueID: "T1033",
			StartedAt:        t0,
			AlertedAt:        &detectedAt,
		},
		{
			RangeID:          "skew-lab",
			TaskID:           "task-undetected",
			TargetHost:       "10.250.0.10",
			MitreTechniqueID: "T1082",
			StartedAt:        t0.Add(5 * time.Second),
			AlertedAt:        nil,
		},
	})

	// Triage on undetected task must be rejected by default.
	if _, _, err := tracker.RecordLifecycleEvent(PurpleLifecycleEvent{
		Kind:      PurpleEventTriage,
		TaskID:    "task-undetected",
		Analyst:   "alice",
		Timestamp: t0.Add(20 * time.Second),
	}); err == nil {
		t.Fatalf("expected error recording triage before SIEM detection")
	}

	// Triage preceding detection by 5s (> 2s grace) must be rejected by default.
	if _, _, err := tracker.RecordLifecycleEvent(PurpleLifecycleEvent{
		Kind:      PurpleEventTriage,
		TaskID:    "task-detected",
		Analyst:   "alice",
		Timestamp: detectedAt.Add(-5 * time.Second),
	}); err == nil {
		t.Fatalf("expected error recording triage before detection beyond skew grace")
	}

	// Triage preceding detection by 1.5s (<= 2s grace) must clamp safely to 0s.
	clamped, matched, err := tracker.RecordLifecycleEvent(PurpleLifecycleEvent{
		Kind:      PurpleEventTriage,
		TaskID:    "task-detected",
		Analyst:   "alice",
		Timestamp: detectedAt.Add(-1500 * time.Millisecond),
	})
	if err != nil || !matched {
		t.Fatalf("expected minor skew to clamp cleanly, got matched=%v err=%v", matched, err)
	}
	if clamped.MTTTSec != 0 || clamped.TriagedAt == nil || !clamped.TriagedAt.Equal(detectedAt) {
		t.Fatalf("expected clamped MTTT=0 at detectedAt, got %+v", clamped)
	}

	// Explicit WithAllowPreDetectionLifecycle(true) permits pre-detection containment while clamping >= 0.
	permissive := NewPurpleTracker(WithAllowPreDetectionLifecycle(true))
	permissive.IngestMTTDRecord(domain.MTTDRecord{
		RangeID:          "skew-lab",
		TaskID:           "task-proactive",
		TargetHost:       "10.250.0.10",
		MitreTechniqueID: "T1033",
		StartedAt:        t0,
		AlertedAt:        &detectedAt,
	})
	proactive, matched, err := permissive.RecordLifecycleEvent(PurpleLifecycleEvent{
		Kind:      PurpleEventContainment,
		TaskID:    "task-proactive",
		Analyst:   "edr-auto",
		Action:    "kill-process",
		Timestamp: detectedAt.Add(-4 * time.Second), // 6s after start, 4s before SIEM alert
	})
	if err != nil || !matched {
		t.Fatalf("permissive tracker failed: matched=%v err=%v", matched, err)
	}
	if proactive.MTTCSec != 0 || !almostEqual(proactive.TotalResponseSec, 6.0) {
		t.Fatalf("expected MTTC clamped to 0 and TotalResponse=6s, got %+v", proactive)
	}
}

func TestPurpleTrackerConcurrencyStreamAndSQLitePersistence(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "sqlite-purple",
		Name:    "sqlite-purple",
		Status:  "running",
		Topology: domain.Topology{
			Metadata: domain.Metadata{Name: "sqlite-purple", License: "MIT"},
		},
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	t0 := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
	a1 := t0.Add(4 * time.Second)
	tr1 := a1.Add(16 * time.Second)
	co1 := a1.Add(46 * time.Second)
	if err := store.RecordMTTD(ctx, domain.MTTDRecord{
		RangeID:          "sqlite-purple",
		TaskID:           "t-1",
		TargetHost:       "10.250.0.10",
		MitreTechniqueID: "T1033",
		StartedAt:        t0,
		AlertedAt:        &a1,
		TriagedAt:        &tr1,
		ContainedAt:      &co1,
	}); err != nil {
		t.Fatalf("RecordMTTD: %v", err)
	}

	records, err := store.ListMTTD(ctx, "sqlite-purple")
	if err != nil {
		t.Fatalf("ListMTTD: %v", err)
	}
	sc, entries := ComputePurpleScorecard(records)
	if sc.TotalSteps != 1 || sc.DetectedSteps != 1 || sc.TriagedSteps != 1 || sc.ContainedSteps != 1 {
		t.Fatalf("unexpected persisted scorecard counts: %+v", sc)
	}
	if !almostEqual(sc.MeanMTTDSec, 4.0) || !almostEqual(sc.MeanMTTTSec, 16.0) || !almostEqual(sc.MeanMTTCSec, 46.0) || !almostEqual(sc.MeanTotalResponseSec, 50.0) {
		t.Fatalf("unexpected persisted scorecard metrics: %+v", sc)
	}
	if len(entries) != 1 || entries[0].TaskID != "t-1" {
		t.Fatalf("unexpected persisted entries: %+v", entries)
	}

	// Test streaming Run() and thread-safety under concurrent writers/readers.
	tracker := NewPurpleTracker()
	const count = 20
	for i := 0; i < count; i++ {
		det := t0.Add(time.Duration(i+1) * time.Second)
		tracker.IngestMTTDRecord(domain.MTTDRecord{
			RangeID:          "concurrent",
			TaskID:           fmt.Sprintf("task-%02d", i),
			TargetHost:       "10.250.0.10",
			MitreTechniqueID: "T1033",
			StartedAt:        t0,
			AlertedAt:        &det,
		})
	}

	eventsCh := make(chan PurpleLifecycleEvent, count*2)
	var updates int
	var updateMu sync.Mutex
	runDone := make(chan error, 1)
	go func() {
		runDone <- tracker.Run(ctx, eventsCh, func(_ PurpleTimelineEntry) {
			updateMu.Lock()
			updates++
			updateMu.Unlock()
		})
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < count; i++ {
			eventsCh <- PurpleLifecycleEvent{
				Kind:      PurpleEventTriage,
				TaskID:    fmt.Sprintf("task-%02d", i),
				Analyst:   "soc-l1",
				Timestamp: t0.Add(time.Duration(i+11) * time.Second),
			}
			eventsCh <- PurpleLifecycleEvent{
				Kind:      PurpleEventContainment,
				TaskID:    fmt.Sprintf("task-%02d", i),
				Analyst:   "soc-l2",
				Action:    "block-process",
				Timestamp: t0.Add(time.Duration(i+31) * time.Second),
			}
		}
		close(eventsCh)
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = tracker.Scorecard()
			_ = tracker.Entries()
		}
	}()
	wg.Wait()

	if err := <-runDone; err != nil {
		t.Fatalf("tracker.Run returned error: %v", err)
	}
	if updates != count*2 {
		t.Fatalf("expected %d updates, got %d", count*2, updates)
	}
	finalSC := tracker.Scorecard()
	if finalSC.TriagedSteps != count || finalSC.ContainedSteps != count || !almostEqual(finalSC.MeanMTTTSec, 10.0) || !almostEqual(finalSC.MeanMTTCSec, 30.0) {
		t.Fatalf("unexpected concurrent scorecard: %+v", finalSC)
	}
}

func TestPurpleTrackerRunSurvivesRejectedEvents(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	d1 := t0.Add(10 * time.Second)

	var errMu sync.Mutex
	var rejected []string
	tracker := NewPurpleTracker(
		WithClockSkewGrace(2*time.Second),
		WithErrorHandler(func(evt PurpleLifecycleEvent, _ error) {
			errMu.Lock()
			rejected = append(rejected, fmt.Sprintf("%s:%s", evt.TaskID, evt.Kind))
			errMu.Unlock()
		}),
	)
	tracker.IngestMTTDRecords([]domain.MTTDRecord{
		{
			RangeID:          "stream-resilience",
			TaskID:           "task-undetected",
			TargetHost:       "10.250.0.10",
			MitreTechniqueID: "T1082",
			StartedAt:        t0,
			AlertedAt:        nil,
		},
		{
			RangeID:          "stream-resilience",
			TaskID:           "task-valid",
			TargetHost:       "10.250.0.10",
			MitreTechniqueID: "T1033",
			StartedAt:        t0,
			AlertedAt:        &d1,
		},
	})

	eventsCh := make(chan PurpleLifecycleEvent, 4)
	// 1. Pre-detection rejection (must NOT kill Run loop)
	eventsCh <- PurpleLifecycleEvent{
		Kind:      PurpleEventTriage,
		TaskID:    "task-undetected",
		Analyst:   "soc-l1",
		Timestamp: t0.Add(15 * time.Second),
	}
	// 2. Out-of-grace pre-detection timestamp on detected task (must NOT kill Run loop)
	eventsCh <- PurpleLifecycleEvent{
		Kind:      PurpleEventTriage,
		TaskID:    "task-valid",
		Analyst:   "soc-l1",
		Timestamp: d1.Add(-8 * time.Second),
	}
	// 3. Valid triage event after the two rejections (MUST still be processed!)
	eventsCh <- PurpleLifecycleEvent{
		Kind:      PurpleEventTriage,
		TaskID:    "task-valid",
		Analyst:   "soc-l1",
		Timestamp: d1.Add(12 * time.Second),
	}
	// 4. Valid containment event (MUST still be processed!)
	eventsCh <- PurpleLifecycleEvent{
		Kind:      PurpleEventContainment,
		TaskID:    "task-valid",
		Analyst:   "soc-l2",
		Action:    "isolate-host",
		Timestamp: d1.Add(30 * time.Second),
	}
	close(eventsCh)

	var updated []string
	if err := tracker.Run(context.Background(), eventsCh, func(entry PurpleTimelineEntry) {
		updated = append(updated, entry.TaskID)
	}); err != nil {
		t.Fatalf("Run() should survive per-event validation errors, got: %v", err)
	}
	if len(rejected) != 2 {
		t.Fatalf("expected 2 rejected callbacks, got %v", rejected)
	}
	if len(updated) != 2 {
		t.Fatalf("expected 2 valid updates after rejections, got %v", updated)
	}
	sc := tracker.Scorecard()
	if sc.TriagedSteps != 1 || sc.ContainedSteps != 1 || !almostEqual(sc.MeanMTTTSec, 12.0) || !almostEqual(sc.MeanMTTCSec, 30.0) {
		t.Fatalf("unexpected scorecard after surviving rejections: %+v", sc)
	}
}

func almostEqual(a, b float64) bool {
	return math.Abs(a-b) < 1e-6
}
