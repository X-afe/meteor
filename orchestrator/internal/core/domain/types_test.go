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

func TestDeterministicMAC(t *testing.T) {
	m1 := DeterministicMAC("lab-1", "node-a", 0)
	m2 := DeterministicMAC("lab-1", "node-a", 0)
	m3 := DeterministicMAC("lab-1", "node-a", 1)
	if m1 != m2 {
		t.Fatalf("expected deterministic MAC, got %q != %q", m1, m2)
	}
	if m1 == m3 {
		t.Fatalf("expected distinct MACs per interface index, got %q", m1)
	}
	if len(m1) != 17 || m1[:9] != "52:54:00:" {
		t.Fatalf("unexpected QEMU MAC format: %q", m1)
	}
}
