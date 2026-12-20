// SPDX-License-Identifier: MPL-2.0

package config

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatalf("failed to resolve caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", ".."))
}

func TestEmbeddedSchemasMatchRepoRoot(t *testing.T) {
	root := repoRoot(t)
	cases := []struct {
		name     string
		embedded []byte
		relPath  string
	}{
		{
			name:     "topology",
			embedded: topologySchemaBytes,
			relPath:  filepath.Join("schemas", "topology.schema.json"),
		},
		{
			name:     "scenario",
			embedded: scenarioSchemaBytes,
			relPath:  filepath.Join("schemas", "scenario.schema.json"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			diskBytes, err := os.ReadFile(filepath.Join(root, tc.relPath))
			if err != nil {
				t.Fatalf("read %s: %v", tc.relPath, err)
			}
			if !bytes.Equal(tc.embedded, diskBytes) {
				t.Fatalf("embedded %s schema diverges from %s", tc.name, tc.relPath)
			}
		})
	}
}

func TestLoadReferenceTemplates(t *testing.T) {
	root := repoRoot(t)

	topoPath := filepath.Join(root, "templates", "three-node-wazuh-lab", "topology.yaml")
	topo, err := LoadTopology(topoPath)
	if err != nil {
		t.Fatalf("LoadTopology(%q) failed: %v", topoPath, err)
	}
	if topo.Metadata.Name != "three-node-wazuh-lab" {
		t.Fatalf("unexpected topology name: %q", topo.Metadata.Name)
	}
	if len(topo.Networks) != 2 || len(topo.Nodes) != 3 {
		t.Fatalf("unexpected topology counts: networks=%d nodes=%d", len(topo.Networks), len(topo.Nodes))
	}

	scPath := filepath.Join(root, "templates", "basic-ad-discovery", "scenario.yaml")
	sc, err := LoadScenario(scPath)
	if err != nil {
		t.Fatalf("LoadScenario(%q) failed: %v", scPath, err)
	}
	if sc.Metadata.Name != "basic-ad-discovery" {
		t.Fatalf("unexpected scenario name: %q", sc.Metadata.Name)
	}
	if len(sc.Selectors) != 2 || len(sc.Steps) != 2 {
		t.Fatalf("unexpected scenario counts: selectors=%d steps=%d", len(sc.Selectors), len(sc.Steps))
	}

	fiTopoPath := filepath.Join(root, "templates", "airgapped-c2-fakeinet", "topology.yaml")
	fiTopo, err := LoadTopology(fiTopoPath)
	if err != nil {
		t.Fatalf("LoadTopology(%q) failed: %v", fiTopoPath, err)
	}
	if fiTopo.Metadata.Name != "airgapped-c2-fakeinet" || len(fiTopo.Networks) != 2 || len(fiTopo.Nodes) != 3 {
		t.Fatalf("unexpected airgapped-c2-fakeinet topology: name=%q networks=%d nodes=%d", fiTopo.Metadata.Name, len(fiTopo.Networks), len(fiTopo.Nodes))
	}

	fiScPath := filepath.Join(root, "templates", "airgapped-c2-fakeinet", "scenario.yaml")
	fiSc, err := LoadScenario(fiScPath)
	if err != nil {
		t.Fatalf("LoadScenario(%q) failed: %v", fiScPath, err)
	}
	if fiSc.Metadata.Name != "airgapped-c2-fakeinet" || len(fiSc.Steps) != 2 {
		t.Fatalf("unexpected airgapped-c2-fakeinet scenario: name=%q steps=%d", fiSc.Metadata.Name, len(fiSc.Steps))
	}
}

func TestTopologyValidationFailures(t *testing.T) {
	base := `apiVersion: meteor.x-afe.org/v1alpha1
kind: Topology
metadata:
  name: test-lab
  license: MIT
networks:
  - name: mgmt-net
    cidr: 10.250.0.0/24
    egress: deny
nodes:
  - id: node-1
    image: ubuntu-24.04-base
    vcpu: 1
    ram_mb: 1024
    interfaces:
      - network: mgmt-net
        ip: 10.250.0.10
    roles:
      - target
telemetry:
  provider: wazuh
  webhook_port: 8443
`

	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "wrong apiVersion",
			yaml: strings.Replace(base, "meteor.x-afe.org/v1alpha1", "meteor.x-afe.org/v99", 1),
			want: "schema validation failed",
		},
		{
			name: "unknown property rejected",
			yaml: base + "extra_field: oops\n",
			want: "schema validation failed",
		},
		{
			name: "invalid ipv4 format",
			yaml: strings.Replace(base, "10.250.0.10", "999.1.1.1", 1),
			want: "schema validation failed",
		},
		{
			name: "unknown network reference",
			yaml: strings.Replace(base, "network: mgmt-net", "network: missing-net", 1),
			want: "unknown network",
		},
		{
			name: "ip outside network cidr",
			yaml: strings.Replace(base, "10.250.0.10", "192.168.1.10", 1),
			want: "outside network",
		},
		{
			name: "duplicate node id",
			yaml: strings.Replace(base, "telemetry:", `  - id: node-1
    image: ubuntu-24.04-base
    vcpu: 1
    ram_mb: 1024
    interfaces:
      - network: mgmt-net
        ip: 10.250.0.11
    roles:
      - target
telemetry:`, 1),
			want: "duplicate node id",
		},
		{
			name: "duplicate ip on same network",
			yaml: strings.Replace(base, "telemetry:", `  - id: node-2
    image: ubuntu-24.04-base
    vcpu: 1
    ram_mb: 1024
    interfaces:
      - network: mgmt-net
        ip: 10.250.0.10
    roles:
      - target
telemetry:`, 1),
			want: "duplicate IP",
		},
		{
			name: "node id with semicolon rejected",
			yaml: strings.Replace(base, "id: node-1", "id: \"bad;id\"", 1),
			want: "schema validation failed",
		},
		{
			name: "node id with path traversal rejected",
			yaml: strings.Replace(base, "id: node-1", "id: \"../escape\"", 1),
			want: "schema validation failed",
		},
		{
			name: "node id with leading hyphen rejected",
			yaml: strings.Replace(base, "id: node-1", "id: \"-leading\"", 1),
			want: "schema validation failed",
		},
		{
			name: "node id with consecutive dots rejected",
			yaml: strings.Replace(base, "id: node-1", "id: \"node..1\"", 1),
			want: "schema validation failed",
		},
		{
			name: "node id with trailing consecutive dots rejected",
			yaml: strings.Replace(base, "id: node-1", "id: \"node..\"", 1),
			want: "schema validation failed",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseTopology([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestTopologyNodeOptionalFieldsValid(t *testing.T) {
	yamlDoc := `apiVersion: meteor.x-afe.org/v1alpha1
kind: Topology
metadata:
  name: valid-optional-fields
  license: MIT
networks:
  - name: mgmt-net
    cidr: 10.250.0.0/24
    management: true
    egress: deny
nodes:
  - id: node.1_a
    image: win2022-base
    vcpu: 2
    ram_mb: 4096
    tpm: true
    ad_domain: corp.local
    interfaces:
      - network: mgmt-net
        ip: 10.250.0.10
    roles:
      - ad-dc
telemetry:
  provider: wazuh
  webhook_port: 8443
`
	topo, err := ParseTopology([]byte(yamlDoc))
	if err != nil {
		t.Fatalf("ParseTopology valid optional fields failed: %v", err)
	}
	if !topo.Nodes[0].TPM || topo.Nodes[0].ADDomain != "corp.local" {
		t.Fatalf("expected tpm=true and ad_domain=corp.local, got %+v", topo.Nodes[0])
	}
}

func TestScenarioValidationFailures(t *testing.T) {
	base := `apiVersion: meteor.x-afe.org/v1alpha1
kind: Scenario
metadata:
  name: test-scenario
  license: MIT
selectors:
  primary:
    role: target
    os: linux
steps:
  - id: step-1
    technique_id: T1033
    target_ref: primary
    executor: bash
    command: "id"
  - id: step-2
    technique_id: T1087.001
    target_ref: primary
    executor: bash
    command: "cat /etc/passwd"
    depends_on:
      - step-1
expectations:
  mttd_window_sec: 60
  match_keys:
    - target_ip
    - mitre_technique_id
`

	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "invalid technique_id pattern",
			yaml: strings.Replace(base, "T1033", "INVALID", 1),
			want: "schema validation failed",
		},
		{
			name: "unknown property rejected",
			yaml: base + "bogus: true\n",
			want: "schema validation failed",
		},
		{
			name: "unknown target_ref",
			yaml: strings.Replace(base, "target_ref: primary", "target_ref: missing-sel", 1),
			want: "unknown selector",
		},
		{
			name: "unknown depends_on",
			yaml: strings.Replace(base, "- step-1", "- step-missing", 1),
			want: "unknown step",
		},
		{
			name: "cyclic depends_on",
			yaml: strings.Replace(base, "command: \"id\"", "command: \"id\"\n    depends_on:\n      - step-2", 1),
			want: "dependency cycle",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseScenario([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
		})
	}
}
