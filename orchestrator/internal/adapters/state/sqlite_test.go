// SPDX-License-Identifier: MPL-2.0

package state

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type memKeyring struct {
	mu   sync.Mutex
	vals map[string]string
	err  error
}

func (m *memKeyring) Get(service, user string) (string, error) {
	if m.err != nil {
		return "", m.err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.vals[service+":"+user]
	if !ok {
		return "", keyring.ErrNotFound
	}
	return v, nil
}

func (m *memKeyring) Set(service, user, password string) error {
	if m.err != nil {
		return m.err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.vals == nil {
		m.vals = make(map[string]string)
	}
	m.vals[service+":"+user] = password
	return nil
}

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

func TestSQLiteStoreSecretsLogsAndFKConstraint(t *testing.T) {
	restoreKR := setKeyringForTest(&memKeyring{err: errors.New("headless no dbus")})
	defer restoreKR()

	dbPath := filepath.Join(t.TempDir(), ".meteor.db")
	store, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	info, err := os.Stat(dbPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on %q, got %o err=%v", dbPath, info.Mode().Perm(), err)
	}

	ctx := context.Background()
	// FK constraint must reject orphan MTTD rows referencing non-existent range.
	if err := store.RecordMTTD(ctx, domain.MTTDRecord{
		RangeID:          "missing-range",
		TaskID:           "t1",
		TargetHost:       "10.0.0.1",
		MitreTechniqueID: "T1033",
		StartedAt:        time.Now().UTC(),
	}); err == nil {
		t.Fatalf("expected FK constraint error when inserting MTTD without parent range")
	}

	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:          "sec-lab",
		Name:             "sec-lab",
		Status:           "running",
		OrchestratorAddr: "orch.lab.internal",
		OrchestratorBind: "10.10.0.5",
		Topology:         sampleTopology("sec-lab"),
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}
	gotRange, err := store.GetRange(ctx, "sec-lab")
	if err != nil {
		t.Fatalf("GetRange: %v", err)
	}
	if gotRange.OrchestratorAddr != "orch.lab.internal" || gotRange.OrchestratorBind != "10.10.0.5" {
		t.Fatalf("unexpected orchestrator address roundtrip: addr=%q bind=%q", gotRange.OrchestratorAddr, gotRange.OrchestratorBind)
	}

	sec := domain.RangeSecrets{
		RangeID:              "sec-lab",
		CACertPEM:            []byte("CA-CERT"),
		CAKeyPEM:             []byte("CA-KEY"),
		WebhookToken:         "tok-123",
		SSHPrivateKeyPEM:     []byte("SSH-PRIV"),
		SSHPublicKey:         "ssh-ed25519 AAAA",
		WindowsAdminPassword: "WinPass!123",
	}
	if err := store.SaveRangeSecrets(ctx, sec); err != nil {
		t.Fatalf("SaveRangeSecrets: %v", err)
	}
	gotSec, err := store.GetRangeSecrets(ctx, "sec-lab")
	if err != nil {
		t.Fatalf("GetRangeSecrets: %v", err)
	}
	if gotSec.WebhookToken != "tok-123" || string(gotSec.CAKeyPEM) != "CA-KEY" || gotSec.WindowsAdminPassword != "WinPass!123" {
		t.Fatalf("unexpected RangeSecrets roundtrip: %+v", gotSec)
	}

	// Verify WAL/SHM and .meteor.key sidecars are restricted to 0600 and secrets are encrypted at rest.
	keyPath := filepath.Join(filepath.Dir(dbPath), ".meteor.key")
	if keyInfo, err := os.Stat(keyPath); err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on %q, got %v err=%v", keyPath, keyInfo, err)
	}
	for _, sidecar := range []string{dbPath + "-wal", dbPath + "-shm"} {
		if scInfo, scErr := os.Stat(sidecar); scErr == nil && scInfo.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions on sidecar %q, got %o", sidecar, scInfo.Mode().Perm())
		}
	}
	var rawRow rangeSecretsModel
	if err := store.db.First(&rawRow, "range_id = ?", "sec-lab").Error; err != nil {
		t.Fatalf("query raw range_secrets row: %v", err)
	}
	if string(rawRow.CAKeyPEM) == "CA-KEY" || rawRow.WebhookToken == "tok-123" || rawRow.WindowsAdminPassword == "WinPass!123" {
		t.Fatalf("expected sensitive range_secrets fields to be encrypted at rest, got plaintext")
	}

	for i, chunk := range []string{"line-1", "line-2", "line-3"} {
		if err := store.RecordExecutionLog(ctx, domain.ExecutionLog{
			RangeID:   "sec-lab",
			TaskID:    "task-1",
			AgentID:   "attacker-bot",
			Stream:    "stdout",
			Chunk:     chunk,
			Timestamp: time.Now().UTC().Add(time.Duration(i) * time.Millisecond),
		}); err != nil {
			t.Fatalf("RecordExecutionLog: %v", err)
		}
	}
	logs, err := store.ListExecutionLogs(ctx, "sec-lab", 2)
	if err != nil {
		t.Fatalf("ListExecutionLogs: %v", err)
	}
	if len(logs) != 2 || logs[0].Chunk != "line-2" || logs[1].Chunk != "line-3" {
		t.Fatalf("unexpected execution logs: %+v", logs)
	}
}

func TestSQLiteStoreKeyringStorageAndHeadlessFallback(t *testing.T) {
	kr := &memKeyring{}
	restoreKR := setKeyringForTest(kr)
	defer restoreKR()

	dir := t.TempDir()
	dbPath := filepath.Join(dir, ".meteor.db")
	store, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite with keyring: %v", err)
	}
	ctx := context.Background()
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:  "kr-lab",
		Name:     "kr-lab",
		Status:   "running",
		Topology: sampleTopology("kr-lab"),
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}
	if err := store.SaveRangeSecrets(ctx, domain.RangeSecrets{
		RangeID:      "kr-lab",
		WebhookToken: "secret-via-keyring",
	}); err != nil {
		t.Fatalf("SaveRangeSecrets: %v", err)
	}
	_ = store.Close()

	// Keyring must hold the master key and no plaintext .meteor.key should exist on disk.
	if len(kr.vals) != 1 {
		t.Fatalf("expected 1 keyring entry, got %d", len(kr.vals))
	}
	if _, statErr := os.Stat(filepath.Join(dir, ".meteor.key")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected no .meteor.key when keyring succeeds, statErr=%v", statErr)
	}

	// Reopening must retrieve the exact same key from keyring and decrypt secrets.
	reopened, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("reopen OpenSQLite: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	got, err := reopened.GetRangeSecrets(ctx, "kr-lab")
	if err != nil || got.WebhookToken != "secret-via-keyring" {
		t.Fatalf("expected decrypted secret from keyring, got=%+v err=%v", got, err)
	}

	// Verify headless fallback warns once and writes 0600 .meteor.key.
	var warnBuf bytes.Buffer
	prevOut := warnKeyringOut
	warnKeyringOut = &warnBuf
	warnKeyringOnce = sync.Once{}
	defer func() { warnKeyringOut = prevOut }()

	setKeyringForTest(&memKeyring{err: errors.New("no secret service")})
	fallbackDB := filepath.Join(t.TempDir(), ".meteor.db")
	fbStore, err := OpenSQLite(fallbackDB)
	if err != nil {
		t.Fatalf("OpenSQLite headless fallback: %v", err)
	}
	_ = fbStore.Close()
	if !bytes.Contains(warnBuf.Bytes(), []byte("OS keyring unavailable")) {
		t.Fatalf("expected headless keyring fallback warning, got %q", warnBuf.String())
	}
	fbKey := filepath.Join(filepath.Dir(fallbackDB), ".meteor.key")
	if info, err := os.Stat(fbKey); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 fallback key %q, got %v err=%v", fbKey, info, err)
	}
}

func TestSQLiteStoreHardensSidecarsOnAllWritesAndPersistsHeartbeats(t *testing.T) {
	restoreKR := setKeyringForTest(&memKeyring{})
	defer restoreKR()

	dbPath := filepath.Join(t.TempDir(), ".meteor.db")
	store, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:  "hb-lab",
		Name:     "hb-lab",
		Status:   "running",
		Topology: sampleTopology("hb-lab"),
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	// Simulate loose permissions on WAL/SHM sidecars before a non-secret write.
	for _, sidecar := range []string{dbPath + "-wal", dbPath + "-shm"} {
		if _, statErr := os.Stat(sidecar); statErr == nil {
			_ = os.Chmod(sidecar, 0o644)
		}
	}

	baseTS := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if err := store.RecordAgentHeartbeat(ctx, domain.AgentHeartbeat{
			RangeID:       "hb-lab",
			AgentID:       "attacker-bot",
			CPUPct:        float64(10 + i),
			MemoryMB:      uint64(128 + i),
			ActiveWorkers: 1,
			QueueDepth:    uint32(i),
			Timestamp:     baseTS.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatalf("RecordAgentHeartbeat %d: %v", i, err)
		}
	}

	for _, sidecar := range []string{dbPath + "-wal", dbPath + "-shm"} {
		if scInfo, scErr := os.Stat(sidecar); scErr == nil && scInfo.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on sidecar %q after non-secret write, got %o", sidecar, scInfo.Mode().Perm())
		}
	}

	hbs, err := store.ListAgentHeartbeats(ctx, "hb-lab", 2)
	if err != nil {
		t.Fatalf("ListAgentHeartbeats: %v", err)
	}
	if len(hbs) != 2 || hbs[0].QueueDepth != 1 || hbs[1].QueueDepth != 2 {
		t.Fatalf("unexpected heartbeats: %+v", hbs)
	}

	if err := store.DeleteRange(ctx, "hb-lab"); err != nil {
		t.Fatalf("DeleteRange: %v", err)
	}
	afterDel, err := store.ListAgentHeartbeats(ctx, "hb-lab", 0)
	if err != nil {
		t.Fatalf("ListAgentHeartbeats after delete: %v", err)
	}
	if len(afterDel) != 0 {
		t.Fatalf("expected 0 heartbeats after DeleteRange, got %d", len(afterDel))
	}
}

func TestSQLiteStoreRefusesFallbackKeyOnExistingKeyringDB(t *testing.T) {
	origKR := &memKeyring{}
	restoreKR := setKeyringForTest(origKR)
	defer restoreKR()

	dir := t.TempDir()
	dbPath := filepath.Join(dir, ".meteor.db")
	keyPath := filepath.Join(dir, ".meteor.key")

	store, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite initial: %v", err)
	}
	ctx := context.Background()
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:  "kr-protect",
		Name:     "kr-protect",
		Status:   "running",
		Topology: sampleTopology("kr-protect"),
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}
	if err := store.SaveRangeSecrets(ctx, domain.RangeSecrets{
		RangeID:      "kr-protect",
		WebhookToken: "token-must-survive",
	}); err != nil {
		t.Fatalf("SaveRangeSecrets: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Simulate headless session where OS keyring is unavailable.
	setKeyringForTest(&memKeyring{err: errors.New("dbus unavailable")})
	if _, err := OpenSQLite(dbPath); err == nil {
		t.Fatalf("expected OpenSQLite to fail when OS keyring is unavailable on existing DB")
	}
	if _, statErr := os.Stat(keyPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("refused headless transition must not create %q (statErr=%v)", keyPath, statErr)
	}

	// Simulate empty keyring (ErrNotFound) when encrypted secrets already exist.
	setKeyringForTest(&memKeyring{})
	if _, err := OpenSQLite(dbPath); err == nil {
		t.Fatalf("expected OpenSQLite to fail when keyring entry is missing for existing range_secrets")
	}
	if _, statErr := os.Stat(keyPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("missing keyring entry must not create %q (statErr=%v)", keyPath, statErr)
	}

	// Restoring original keyring must still decrypt the original secret cleanly.
	setKeyringForTest(origKR)
	reopened, err := OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("reopen OpenSQLite with original keyring: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	got, err := reopened.GetRangeSecrets(ctx, "kr-protect")
	if err != nil || got.WebhookToken != "token-must-survive" {
		t.Fatalf("expected original secret intact, got=%+v err=%v", got, err)
	}
}

func TestSQLiteStorePurpleTeamTriageContainmentAndOwnerIsolation(t *testing.T) {
	store, err := OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	runStatePortComplianceSuite(t, ctx, store)
}
