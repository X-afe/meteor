// SPDX-License-Identifier: MPL-2.0

package domain

import (
	"testing"
	"time"
)

func TestMTTDRecordTimeToAlert(t *testing.T) {
	start := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	alert := start.Add(14 * time.Second)

	rec := MTTDRecord{
		RangeID:          "range-01",
		TaskID:           "task-whoami",
		TargetHost:       "192.168.10.10",
		MitreTechniqueID: "T1033",
		StartedAt:        start,
		AlertedAt:        &alert,
	}

	got, ok := rec.TimeToAlert()
	if !ok {
		t.Fatalf("expected valid MTTD duration")
	}
	if got != 14*time.Second {
		t.Fatalf("got %v, want 14s", got)
	}

	unalerted := MTTDRecord{StartedAt: start}
	if _, ok := unalerted.TimeToAlert(); ok {
		t.Fatalf("expected ok=false when AlertedAt is nil")
	}
}
