// SPDX-License-Identifier: MPL-2.0

package config

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
)

const (
	topologySchemaURL = "https://meteor.x-afe.org/schemas/topology.schema.json"
	scenarioSchemaURL = "https://meteor.x-afe.org/schemas/scenario.schema.json"
)

//go:embed schemas/topology.schema.json
var topologySchemaBytes []byte

//go:embed schemas/scenario.schema.json
var scenarioSchemaBytes []byte

var (
	topologySchemaOnce sync.Once
	topologySchema     *jsonschema.Schema
	topologySchemaErr  error

	scenarioSchemaOnce sync.Once
	scenarioSchema     *jsonschema.Schema
	scenarioSchemaErr  error
)

func getTopologySchema() (*jsonschema.Schema, error) {
	topologySchemaOnce.Do(func() {
		topologySchema, topologySchemaErr = compileSchema(topologySchemaURL, topologySchemaBytes)
	})
	return topologySchema, topologySchemaErr
}

func getScenarioSchema() (*jsonschema.Schema, error) {
	scenarioSchemaOnce.Do(func() {
		scenarioSchema, scenarioSchemaErr = compileSchema(scenarioSchemaURL, scenarioSchemaBytes)
	})
	return scenarioSchema, scenarioSchemaErr
}

func compileSchema(schemaURL string, raw []byte) (*jsonschema.Schema, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("config: decode embedded schema %s: %w", schemaURL, err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err := compiler.AddResource(schemaURL, doc); err != nil {
		return nil, fmt.Errorf("config: add schema resource %s: %w", schemaURL, err)
	}
	compiled, err := compiler.Compile(schemaURL)
	if err != nil {
		return nil, fmt.Errorf("config: compile schema %s: %w", schemaURL, err)
	}
	return compiled, nil
}

// LoadTopology reads, schema-validates, and semantically validates a topology YAML file.
func LoadTopology(path string) (domain.Topology, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return domain.Topology{}, fmt.Errorf("config: read topology %q: %w", path, err)
	}
	return ParseTopology(data)
}

// ParseTopology validates raw YAML bytes against the topology schema and semantic rules.
func ParseTopology(data []byte) (domain.Topology, error) {
	schema, err := getTopologySchema()
	if err != nil {
		return domain.Topology{}, err
	}
	if err := validateYAMLAgainstSchema(data, schema, "topology"); err != nil {
		return domain.Topology{}, err
	}

	var topo domain.Topology
	if err := yaml.Unmarshal(data, &topo); err != nil {
		return domain.Topology{}, fmt.Errorf("config: unmarshal topology: %w", err)
	}
	if err := validateTopologySemantics(topo); err != nil {
		return domain.Topology{}, err
	}
	return topo, nil
}

// LoadScenario reads, schema-validates, and semantically validates a scenario YAML file.
func LoadScenario(path string) (domain.Scenario, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return domain.Scenario{}, fmt.Errorf("config: read scenario %q: %w", path, err)
	}
	return ParseScenario(data)
}

// ParseScenario validates raw YAML bytes against the scenario schema and semantic rules.
func ParseScenario(data []byte) (domain.Scenario, error) {
	schema, err := getScenarioSchema()
	if err != nil {
		return domain.Scenario{}, err
	}
	if err := validateYAMLAgainstSchema(data, schema, "scenario"); err != nil {
		return domain.Scenario{}, err
	}

	var sc domain.Scenario
	if err := yaml.Unmarshal(data, &sc); err != nil {
		return domain.Scenario{}, fmt.Errorf("config: unmarshal scenario: %w", err)
	}
	if err := validateScenarioSemantics(sc); err != nil {
		return domain.Scenario{}, err
	}
	return sc, nil
}

func validateYAMLAgainstSchema(data []byte, schema *jsonschema.Schema, kind string) error {
	var raw any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("config: parse %s YAML: %w", kind, err)
	}
	if raw == nil {
		return fmt.Errorf("config: %s document is empty", kind)
	}

	jsonBytes, err := json.Marshal(raw)
	if err != nil {
		return fmt.Errorf("config: convert %s YAML to JSON: %w", kind, err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(jsonBytes))
	if err != nil {
		return fmt.Errorf("config: decode %s JSON: %w", kind, err)
	}
	if err := schema.Validate(doc); err != nil {
		return fmt.Errorf("config: %s schema validation failed: %w", kind, err)
	}
	return nil
}

func validateTopologySemantics(topo domain.Topology) error {
	netPrefixes := make(map[string]netip.Prefix, len(topo.Networks))
	usedIPs := make(map[string]map[netip.Addr]string, len(topo.Networks))

	for _, net := range topo.Networks {
		if _, dup := netPrefixes[net.Name]; dup {
			return fmt.Errorf("config: duplicate network name %q", net.Name)
		}
		prefix, err := netip.ParsePrefix(net.CIDR)
		if err != nil {
			return fmt.Errorf("config: network %q has invalid CIDR %q: %w", net.Name, net.CIDR, err)
		}
		if !prefix.Addr().Is4() {
			return fmt.Errorf("config: network %q CIDR %q must be IPv4", net.Name, net.CIDR)
		}
		netPrefixes[net.Name] = prefix
		usedIPs[net.Name] = make(map[netip.Addr]string)
	}

	seenNodes := make(map[string]struct{}, len(topo.Nodes))
	for _, node := range topo.Nodes {
		if strings.Contains(node.ID, "..") {
			return fmt.Errorf("config: node id %q must not contain consecutive dots", node.ID)
		}
		if _, dup := seenNodes[node.ID]; dup {
			return fmt.Errorf("config: duplicate node id %q", node.ID)
		}
		seenNodes[node.ID] = struct{}{}

		for _, iface := range node.Interfaces {
			prefix, ok := netPrefixes[iface.Network]
			if !ok {
				return fmt.Errorf("config: node %q references unknown network %q", node.ID, iface.Network)
			}
			addr, err := netip.ParseAddr(iface.IP)
			if err != nil || !addr.Is4() {
				return fmt.Errorf("config: node %q interface on %q has invalid IPv4 %q", node.ID, iface.Network, iface.IP)
			}
			if !prefix.Contains(addr) {
				return fmt.Errorf("config: node %q IP %s is outside network %q CIDR %s", node.ID, iface.IP, iface.Network, prefix.String())
			}
			if prevNode, dup := usedIPs[iface.Network][addr]; dup {
				return fmt.Errorf("config: duplicate IP %s on network %q (nodes %q and %q)", iface.IP, iface.Network, prevNode, node.ID)
			}
			usedIPs[iface.Network][addr] = node.ID
		}
	}

	return nil
}

func validateScenarioSemantics(sc domain.Scenario) error {
	stepDeps := make(map[string][]string, len(sc.Steps))
	for _, step := range sc.Steps {
		if _, dup := stepDeps[step.ID]; dup {
			return fmt.Errorf("config: duplicate step id %q", step.ID)
		}
		if _, ok := sc.Selectors[step.TargetRef]; !ok {
			return fmt.Errorf("config: step %q references unknown selector %q", step.ID, step.TargetRef)
		}
		stepDeps[step.ID] = step.DependsOn
	}

	for _, step := range sc.Steps {
		for _, dep := range step.DependsOn {
			if _, ok := stepDeps[dep]; !ok {
				return fmt.Errorf("config: step %q depends_on unknown step %q", step.ID, dep)
			}
		}
	}

	// 0 = unvisited, 1 = visiting, 2 = visited
	visitState := make(map[string]uint8, len(sc.Steps))
	var visit func(id string) error
	visit = func(id string) error {
		visitState[id] = 1
		for _, dep := range stepDeps[id] {
			switch visitState[dep] {
			case 1:
				return fmt.Errorf("config: dependency cycle detected involving step %q and %q", id, dep)
			case 0:
				if err := visit(dep); err != nil {
					return err
				}
			}
		}
		visitState[id] = 2
		return nil
	}

	for _, step := range sc.Steps {
		if visitState[step.ID] == 0 {
			if err := visit(step.ID); err != nil {
				return err
			}
		}
	}

	return nil
}
