// SPDX-License-Identifier: MPL-2.0

package telemetry

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

// NewNormalizer returns a SIEMNormalizer for the configured topology telemetry provider.
func NewNormalizer(provider string) (ports.SIEMNormalizer, error) {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "", "wazuh":
		return WazuhNormalizer{}, nil
	case "elk":
		return ELKNormalizer{}, nil
	case "custom":
		return CustomNormalizer{}, nil
	default:
		return nil, fmt.Errorf("telemetry: unsupported provider %q (expected wazuh, elk, or custom)", provider)
	}
}

// ELKNormalizer parses Elastic Common Schema (ECS) webhook alerts into normalized AlertEvents.
type ELKNormalizer struct{}

type elkAlert struct {
	ID        string `json:"_id"`
	Timestamp string `json:"@timestamp"`
	Source    struct {
		IP string `json:"ip"`
	} `json:"source"`
	Host struct {
		Name string   `json:"name"`
		IP   []string `json:"ip"`
	} `json:"host"`
	Rule struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		Description string `json:"description"`
	} `json:"rule"`
	Threat struct {
		Technique []struct {
			ID string `json:"id"`
		} `json:"technique"`
	} `json:"threat"`
	Process struct {
		CommandLine string `json:"command_line"`
	} `json:"process"`
}

// Normalize translates single ECS objects, arrays, or {"alerts": [...]} batches.
func (ELKNormalizer) Normalize(payload []byte) ([]domain.AlertEvent, error) {
	raws, err := splitAlertBatch(payload, "elk")
	if err != nil {
		return nil, err
	}

	out := make([]domain.AlertEvent, 0, len(raws))
	for i, raw := range raws {
		var a elkAlert
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, fmt.Errorf("decode elk alert[%d]: %w", i, err)
		}
		if strings.TrimSpace(a.Rule.ID) == "" && strings.TrimSpace(a.ID) == "" && strings.TrimSpace(a.Host.Name) == "" {
			return nil, fmt.Errorf("elk alert[%d] missing rule/host identifiers", i)
		}

		ts, err := parseWazuhTimestamp(a.Timestamp)
		if err != nil {
			ts = time.Now().UTC()
		}

		hostIP := ""
		if len(a.Host.IP) > 0 {
			hostIP = a.Host.IP[0]
		}
		sourceIP := firstNonEmpty(a.Source.IP, hostIP)
		cmdLine := strings.TrimSpace(a.Process.CommandLine)
		cmdHash := ""
		if cmdLine != "" {
			cmdHash = computeCommandHash(cmdLine)
		}

		mitreIDs := make([]string, 0, len(a.Threat.Technique))
		for _, tech := range a.Threat.Technique {
			if norm := strings.ToUpper(strings.TrimSpace(tech.ID)); norm != "" {
				mitreIDs = append(mitreIDs, norm)
			}
		}

		out = append(out, domain.AlertEvent{
			AlertID:        firstNonEmpty(a.ID, fmt.Sprintf("elk-%s-%d", a.Rule.ID, ts.UnixNano())),
			Provider:       "elk",
			Timestamp:      ts,
			SourceIP:       sourceIP,
			AgentName:      strings.TrimSpace(a.Host.Name),
			RuleID:         strings.TrimSpace(a.Rule.ID),
			Description:    firstNonEmpty(a.Rule.Description, a.Rule.Name),
			MitreIDs:       mitreIDs,
			CommandLine:    cmdLine,
			CommandHash:    cmdHash,
			RawPayloadJSON: append([]byte(nil), raw...),
		})
	}
	return out, nil
}

// CustomNormalizer parses generic flat JSON alert payloads into normalized AlertEvents.
type CustomNormalizer struct{}

type customAlert struct {
	AlertID     string   `json:"alert_id"`
	Timestamp   string   `json:"timestamp"`
	SourceIP    string   `json:"source_ip"`
	AgentName   string   `json:"agent_name"`
	RuleID      string   `json:"rule_id"`
	Description string   `json:"description"`
	MitreIDs    []string `json:"mitre_ids"`
	CommandLine string   `json:"command_line"`
}

// Normalize translates single flat JSON alert objects, arrays, or {"alerts": [...]} batches.
func (CustomNormalizer) Normalize(payload []byte) ([]domain.AlertEvent, error) {
	raws, err := splitAlertBatch(payload, "custom")
	if err != nil {
		return nil, err
	}

	out := make([]domain.AlertEvent, 0, len(raws))
	for i, raw := range raws {
		var a customAlert
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, fmt.Errorf("decode custom alert[%d]: %w", i, err)
		}
		if strings.TrimSpace(a.RuleID) == "" && strings.TrimSpace(a.AlertID) == "" && strings.TrimSpace(a.AgentName) == "" {
			return nil, fmt.Errorf("custom alert[%d] missing rule/agent identifiers", i)
		}

		ts, err := parseWazuhTimestamp(a.Timestamp)
		if err != nil {
			ts = time.Now().UTC()
		}

		cmdLine := strings.TrimSpace(a.CommandLine)
		cmdHash := ""
		if cmdLine != "" {
			cmdHash = computeCommandHash(cmdLine)
		}

		mitreIDs := make([]string, 0, len(a.MitreIDs))
		for _, id := range a.MitreIDs {
			if norm := strings.ToUpper(strings.TrimSpace(id)); norm != "" {
				mitreIDs = append(mitreIDs, norm)
			}
		}

		out = append(out, domain.AlertEvent{
			AlertID:        firstNonEmpty(a.AlertID, fmt.Sprintf("custom-%s-%d", a.RuleID, ts.UnixNano())),
			Provider:       "custom",
			Timestamp:      ts,
			SourceIP:       strings.TrimSpace(a.SourceIP),
			AgentName:      strings.TrimSpace(a.AgentName),
			RuleID:         strings.TrimSpace(a.RuleID),
			Description:    strings.TrimSpace(a.Description),
			MitreIDs:       mitreIDs,
			CommandLine:    cmdLine,
			CommandHash:    cmdHash,
			RawPayloadJSON: append([]byte(nil), raw...),
		})
	}
	return out, nil
}

func splitAlertBatch(payload []byte, provider string) ([]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty %s payload", provider)
	}

	switch trimmed[0] {
	case '[':
		var raws []json.RawMessage
		if err := json.Unmarshal(trimmed, &raws); err != nil {
			return nil, fmt.Errorf("decode %s alert array: %w", provider, err)
		}
		return raws, nil
	case '{':
		var env struct {
			Alerts []json.RawMessage `json:"alerts"`
		}
		if err := json.Unmarshal(trimmed, &env); err == nil && len(env.Alerts) > 0 {
			return env.Alerts, nil
		}
		return []json.RawMessage{trimmed}, nil
	default:
		return nil, fmt.Errorf("invalid %s JSON payload", provider)
	}
}
