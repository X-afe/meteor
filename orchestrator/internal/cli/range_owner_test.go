// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

func TestCLIRangeSetOwner(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "meteor.db")
	store, err := state.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}

	ctx := context.Background()
	alice := &domain.UserRecord{Username: "alice", Role: domain.RoleViewer}
	bob := &domain.UserRecord{Username: "bob", Role: domain.RoleOperator}
	disabled := &domain.UserRecord{Username: "disabled-user", Role: domain.RoleViewer, Disabled: true}
	for _, u := range []*domain.UserRecord{alice, bob, disabled} {
		if err := store.UpsertUser(ctx, u); err != nil {
			t.Fatalf("UpsertUser(%s): %v", u.Username, err)
		}
	}
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "cli-owner-lab",
		Name:    "CLI Owner Lab",
		Status:  "running",
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}
	_ = store.Close()

	runCLI := func(args ...string) (string, error) {
		t.Helper()
		cmd := NewRootCmd("test")
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetArgs(append([]string{"--state-db", dbPath}, args...))
		err := cmd.Execute()
		return out.String(), err
	}

	// Assign by username.
	out, err := runCLI("range", "set-owner", "--range", "cli-owner-lab", "--owner", "alice")
	if err != nil || !strings.Contains(out, alice.ID) {
		t.Fatalf("set-owner by username failed: out=%q err=%v", out, err)
	}

	// Assign by user ID.
	out, err = runCLI("range", "set-owner", "--range", "cli-owner-lab", "--owner", bob.ID)
	if err != nil || !strings.Contains(out, bob.ID) {
		t.Fatalf("set-owner by user ID failed: out=%q err=%v", out, err)
	}

	store, err = state.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("reopen SQLite: %v", err)
	}
	rs, err := store.GetRange(ctx, "cli-owner-lab")
	_ = store.Close()
	if err != nil || rs.OwnerID != bob.ID {
		t.Fatalf("expected persisted OwnerID=%s, got %q err=%v", bob.ID, rs.OwnerID, err)
	}

	// Error cases: unknown user, disabled user, missing range.
	if _, err := runCLI("range", "set-owner", "--range", "cli-owner-lab", "--owner", "nobody"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected not found error for unknown owner, got %v", err)
	}
	if _, err := runCLI("range", "set-owner", "--range", "cli-owner-lab", "--owner", "disabled-user"); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("expected disabled error for disabled owner, got %v", err)
	}
	if _, err := runCLI("range", "set-owner", "--range", "missing-range", "--owner", "alice"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected not found error for missing range, got %v", err)
	}
}

func TestCLIApplyFailsFastOnUnknownOwner(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "meteor.db")
	topoPath := filepath.Join(tmp, "topology.yaml")
	topoYAML := `apiVersion: meteor.x-afe.org/v1alpha1
kind: Topology
metadata:
  name: owner-fail-fast
  license: MIT
networks:
  - name: mgmt
    cidr: 10.250.0.0/24
    management: true
    egress: deny
nodes:
  - id: bot-1
    image: ubuntu-24.04
    vcpu: 2
    ram_mb: 2048
    interfaces:
      - network: mgmt
        ip: 10.250.0.10
    roles:
      - meteor-bot
telemetry:
  provider: wazuh
  webhook_port: 8443
`
	if err := os.WriteFile(topoPath, []byte(topoYAML), 0o600); err != nil {
		t.Fatalf("write topology.yaml: %v", err)
	}

	cmd := NewRootCmd("test")
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{
		"--state-db", dbPath,
		"--home-dir", tmp,
		"apply",
		"-t", topoPath,
		"--skip-provision",
		"--owner", "nobody",
	})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "owner \"nobody\" not found") {
		t.Fatalf("expected fast owner-not-found error without touching hypervisor, got %v", err)
	}
}
