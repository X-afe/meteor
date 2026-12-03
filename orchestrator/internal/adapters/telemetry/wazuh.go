// SPDX-License-Identifier: MPL-2.0

package telemetry

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
)

// WazuhNormalizer parses Wazuh JSON webhook alerts into normalized domain.AlertEvents.
type WazuhNormalizer struct{}

type wazuhEnvelope struct {
	Alerts []json.RawMessage `json:"alerts"`
}

type wazuhAlert struct {
	ID        string          `json:"id"`
	Timestamp string          `json:"timestamp"`
	FullLog   string          `json:"full_log"`
	Agent     wazuhAgent      `json:"agent"`
	Rule      wazuhRule       `json:"rule"`
	Data      wazuhData       `json:"data"`
	Raw       json.RawMessage `json:"-"`
}

type wazuhAgent struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	IP   string `json:"ip"`
}

type wazuhRule struct {
	ID          string     `json:"id"`
	Level       int        `json:"level"`
	Description string     `json:"description"`
	Mitre       wazuhMitre `json:"mitre"`
}

type wazuhMitre struct {
	ID []string `json:"id"`
}

type wazuhData struct {
	SrcIP       string   `json:"srcip"`
	DstIP       string   `json:"dstip"`
	Command     string   `json:"command"`
	CommandLine string   `json:"commandLine"`
	Win         wazuhWin `json:"win"`
	Audit       struct {
		Execve []string `json:"execve"`
		Exe    string   `json:"exe"`
	} `json:"audit"`
}

type wazuhWin struct {
	EventData struct {
		CommandLine       string `json:"commandLine"`
		ParentCommandLine string `json:"parentCommandLine"`
		Image             string `json:"image"`
	} `json:"eventdata"`
}

// Normalize translates single Wazuh alert objects, arrays, or {"alerts": [...]} batches.
func (WazuhNormalizer) Normalize(payload []byte) ([]domain.AlertEvent, error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty wazuh payload")
	}

	var raws []json.RawMessage
	switch trimmed[0] {
	case '[':
		if err := json.Unmarshal(trimmed, &raws); err != nil {
			return nil, fmt.Errorf("decode wazuh alert array: %w", err)
		}
	case '{':
		var env wazuhEnvelope
		if err := json.Unmarshal(trimmed, &env); err == nil && len(env.Alerts) > 0 {
			raws = env.Alerts
		} else {
			raws = []json.RawMessage{trimmed}
		}
	default:
		return nil, fmt.Errorf("invalid wazuh JSON payload")
	}

	out := make([]domain.AlertEvent, 0, len(raws))
	for i, raw := range raws {
		var a wazuhAlert
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, fmt.Errorf("decode wazuh alert[%d]: %w", i, err)
		}
		if strings.TrimSpace(a.Rule.ID) == "" && strings.TrimSpace(a.ID) == "" && strings.TrimSpace(a.Agent.Name) == "" {
			return nil, fmt.Errorf("wazuh alert[%d] missing rule/agent identifiers", i)
		}

		ts, err := parseWazuhTimestamp(a.Timestamp)
		if err != nil {
			ts = time.Now().UTC()
		}

		sourceIP := firstNonEmpty(a.Agent.IP, a.Data.SrcIP, a.Data.DstIP)
		cmdLine := extractCommandLine(a)
		cmdHash := ""
		if cmdLine != "" {
			cmdHash = computeCommandHash(cmdLine)
		}

		mitreIDs := make([]string, 0, len(a.Rule.Mitre.ID))
		for _, id := range a.Rule.Mitre.ID {
			if norm := strings.ToUpper(strings.TrimSpace(id)); norm != "" {
				mitreIDs = append(mitreIDs, norm)
			}
		}

		out = append(out, domain.AlertEvent{
			AlertID:        firstNonEmpty(a.ID, fmt.Sprintf("wazuh-%s-%d", a.Rule.ID, ts.UnixNano())),
			Provider:       "wazuh",
			Timestamp:      ts,
			SourceIP:       sourceIP,
			AgentName:      strings.TrimSpace(a.Agent.Name),
			RuleID:         strings.TrimSpace(a.Rule.ID),
			Description:    strings.TrimSpace(a.Rule.Description),
			MitreIDs:       mitreIDs,
			CommandLine:    cmdLine,
			CommandHash:    cmdHash,
			RawPayloadJSON: append([]byte(nil), raw...),
		})
	}

	return out, nil
}

func extractCommandLine(a wazuhAlert) string {
	if cmd := strings.TrimSpace(a.Data.Win.EventData.CommandLine); cmd != "" {
		return cmd
	}
	if cmd := strings.TrimSpace(a.Data.CommandLine); cmd != "" {
		return cmd
	}
	if cmd := strings.TrimSpace(a.Data.Command); cmd != "" {
		return cmd
	}
	if len(a.Data.Audit.Execve) > 0 {
		return strings.TrimSpace(strings.Join(a.Data.Audit.Execve, " "))
	}
	return strings.TrimSpace(a.FullLog)
}

func computeCommandHash(command string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(command)))
	return hex.EncodeToString(sum[:])
}

func parseWazuhTimestamp(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, fmt.Errorf("empty timestamp")
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.000-0700",
		"2006-01-02T15:04:05-0700",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unsupported timestamp format %q", raw)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
