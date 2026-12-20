// SPDX-License-Identifier: MPL-2.0

package telemetry

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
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
		return ELKNormalizer{Provider: "elk"}, nil
	case "elastic":
		return ELKNormalizer{Provider: "elastic"}, nil
	case "custom":
		return CustomNormalizer{}, nil
	default:
		return nil, fmt.Errorf("telemetry: unsupported provider %q (expected wazuh, elk, elastic, or custom)", provider)
	}
}

// ELKNormalizer parses Elastic Common Schema (ECS), Kibana Detection Engine / Elastic Security,
// Elasticsearch Watcher, and Logstash webhook alerts into normalized AlertEvents.
type ELKNormalizer struct {
	Provider string
}

// stringOrSlice decodes a JSON string or array of strings cleanly (common across ECS fields like host.ip).
type stringOrSlice []string

func (s *stringOrSlice) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*s = nil
		return nil
	}
	if trimmed[0] == '[' {
		var arr []string
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			// Fall back to mixed-type array by coercing scalars.
			var generic []any
			if err2 := json.Unmarshal(trimmed, &generic); err2 != nil {
				return err
			}
			out := make([]string, 0, len(generic))
			for _, item := range generic {
				if str := scalarToString(item); str != "" {
					out = append(out, str)
				}
			}
			*s = out
			return nil
		}
		*s = arr
		return nil
	}
	var single string
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return err
	}
	if strings.TrimSpace(single) != "" {
		*s = []string{single}
	}
	return nil
}

type elkSubtechnique struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type elkSubtechniqueList []elkSubtechnique

func (l *elkSubtechniqueList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*l = nil
		return nil
	}
	if trimmed[0] == '[' {
		var arr []elkSubtechnique
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return err
		}
		*l = arr
		return nil
	}
	var single elkSubtechnique
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return err
	}
	*l = []elkSubtechnique{single}
	return nil
}

type elkTechnique struct {
	ID           string              `json:"id"`
	Name         string              `json:"name"`
	Subtechnique elkSubtechniqueList `json:"subtechnique"`
}

type elkTechniqueList []elkTechnique

func (l *elkTechniqueList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*l = nil
		return nil
	}
	if trimmed[0] == '[' {
		var arr []elkTechnique
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return err
		}
		*l = arr
		return nil
	}
	var single elkTechnique
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return err
	}
	*l = []elkTechnique{single}
	return nil
}

type elkThreat struct {
	Framework string           `json:"framework"`
	Technique elkTechniqueList `json:"technique"`
}

type elkThreatList []elkThreat

func (l *elkThreatList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*l = nil
		return nil
	}
	if trimmed[0] == '[' {
		var arr []elkThreat
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return err
		}
		*l = arr
		return nil
	}
	var single elkThreat
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return err
	}
	*l = []elkThreat{single}
	return nil
}

type elkRule struct {
	ID          string        `json:"id"`
	RuleID      string        `json:"rule_id"`
	UUID        string        `json:"uuid"`
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Threat      elkThreatList `json:"threat"`
}

type elkAlert struct {
	ID        string `json:"_id"`
	AltID     string `json:"id"`
	Timestamp string `json:"@timestamp"`
	AltTS     string `json:"timestamp"`
	Date      string `json:"date"`
	Message   string `json:"message"`
	Event     struct {
		ID       string `json:"id"`
		Ingested string `json:"ingested"`
		Created  string `json:"created"`
	} `json:"event"`
	Source struct {
		IP     stringOrSlice `json:"ip"`
		Domain string        `json:"domain"`
	} `json:"source"`
	Destination struct {
		IP stringOrSlice `json:"ip"`
	} `json:"destination"`
	Host struct {
		Name     string        `json:"name"`
		Hostname string        `json:"hostname"`
		IP       stringOrSlice `json:"ip"`
	} `json:"host"`
	Agent struct {
		Name string        `json:"name"`
		IP   stringOrSlice `json:"ip"`
	} `json:"agent"`
	Observer struct {
		Hostname string `json:"hostname"`
	} `json:"observer"`
	Rule   elkRule       `json:"rule"`
	Threat elkThreatList `json:"threat"`
	Kibana struct {
		Alert struct {
			UUID  string  `json:"uuid"`
			Start string  `json:"start"`
			Rule  elkRule `json:"rule"`
		} `json:"alert"`
	} `json:"kibana"`
	Signal struct {
		OriginalEvent struct {
			ID string `json:"id"`
		} `json:"original_event"`
		Rule elkRule `json:"rule"`
	} `json:"signal"`
	Process struct {
		CommandLine string        `json:"command_line"`
		Args        stringOrSlice `json:"args"`
	} `json:"process"`
}

type elkExtractedDoc struct {
	Raw          json.RawMessage
	OuterID      string
	EnvelopeRule elkRule
	EnvelopeDate string
}

// Normalize translates Elastic Security / Kibana Detection Engine webhooks,
// Elasticsearch Watcher / search hit batches, Logstash single docs, arrays,
// {"alerts": [...]} batches, and NDJSON streams into normalized AlertEvents.
func (n ELKNormalizer) Normalize(payload []byte) ([]domain.AlertEvent, error) {
	docs, err := extractELKDocs(payload)
	if err != nil {
		return nil, err
	}

	provider := strings.ToLower(strings.TrimSpace(n.Provider))
	if provider == "" {
		provider = "elk"
	}

	out := make([]domain.AlertEvent, 0, len(docs))
	for i, doc := range docs {
		var a elkAlert
		if err := json.Unmarshal(doc.Raw, &a); err != nil {
			return nil, fmt.Errorf("decode elk alert[%d]: %w", i, err)
		}

		alertID := firstNonEmpty(a.ID, doc.OuterID, a.Kibana.Alert.UUID, a.Signal.OriginalEvent.ID, a.Event.ID, a.AltID)
		ruleID := firstNonEmpty(
			a.Rule.ID,
			a.Rule.RuleID,
			a.Kibana.Alert.Rule.RuleID,
			a.Kibana.Alert.Rule.ID,
			a.Kibana.Alert.Rule.UUID,
			a.Signal.Rule.ID,
			a.Signal.Rule.RuleID,
			doc.EnvelopeRule.ID,
			doc.EnvelopeRule.RuleID,
			doc.EnvelopeRule.UUID,
		)
		hostName := firstNonEmpty(a.Host.Name, a.Host.Hostname, a.Agent.Name, a.Observer.Hostname, a.Source.Domain)
		if ruleID == "" && alertID == "" && hostName == "" {
			return nil, fmt.Errorf("elk alert[%d] missing rule/host identifiers", i)
		}

		tsRaw := firstNonEmpty(a.Timestamp, a.Kibana.Alert.Start, a.Event.Ingested, a.Event.Created, a.AltTS, a.Date, doc.EnvelopeDate)
		ts, err := parseFlexibleTimestamp(tsRaw)
		if err != nil {
			ts = time.Now().UTC()
		}

		sourceIP := firstNonEmpty(
			selectPreferredIP(a.Host.IP),
			selectPreferredIP(a.Source.IP),
			selectPreferredIP(a.Agent.IP),
			selectPreferredIP(a.Destination.IP),
		)

		cmdLine := strings.TrimSpace(a.Process.CommandLine)
		if cmdLine == "" && len(a.Process.Args) > 0 {
			cmdLine = strings.TrimSpace(strings.Join(a.Process.Args, " "))
		}
		cmdHash := ""
		if cmdLine != "" {
			cmdHash = computeCommandHash(cmdLine)
		}

		mitreIDs := collectELKMitreIDs(
			a.Threat,
			a.Rule.Threat,
			a.Kibana.Alert.Rule.Threat,
			a.Signal.Rule.Threat,
			doc.EnvelopeRule.Threat,
		)

		desc := firstNonEmpty(
			a.Rule.Description,
			a.Rule.Name,
			a.Kibana.Alert.Rule.Description,
			a.Kibana.Alert.Rule.Name,
			a.Signal.Rule.Description,
			a.Signal.Rule.Name,
			doc.EnvelopeRule.Description,
			doc.EnvelopeRule.Name,
			a.Message,
		)

		out = append(out, domain.AlertEvent{
			AlertID:        firstNonEmpty(alertID, fmt.Sprintf("%s-%s-%d", provider, ruleID, ts.UnixNano())),
			Provider:       provider,
			Timestamp:      ts,
			SourceIP:       sourceIP,
			AgentName:      hostName,
			RuleID:         ruleID,
			Description:    desc,
			MitreIDs:       mitreIDs,
			CommandLine:    cmdLine,
			CommandHash:    cmdHash,
			RawPayloadJSON: append([]byte(nil), doc.Raw...),
		})
	}
	return out, nil
}

func extractELKDocs(payload []byte) ([]elkExtractedDoc, error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty elk payload")
	}

	raws, err := decodeJSONBatchOrNDJSON(trimmed, "elk")
	if err != nil {
		return nil, err
	}

	docs := make([]elkExtractedDoc, 0, len(raws))
	for _, raw := range raws {
		expanded, err := unwrapELKEnvelope(raw)
		if err != nil {
			return nil, err
		}
		docs = append(docs, expanded...)
	}
	if len(docs) == 0 {
		return nil, fmt.Errorf("elk payload contained zero alerts")
	}
	return docs, nil
}

type elkHit struct {
	ID     string          `json:"_id"`
	Source json.RawMessage `json:"_source"`
}

type elkHitsEnvelope struct {
	Hits []elkHit `json:"hits"`
}

func unwrapELKEnvelope(raw json.RawMessage) ([]elkExtractedDoc, error) {
	var env struct {
		ID      string            `json:"_id"`
		Source  json.RawMessage   `json:"_source"`
		Date    string            `json:"date"`
		Rule    elkRule           `json:"rule"`
		Alerts  []json.RawMessage `json:"alerts"`
		Hits    *elkHitsEnvelope  `json:"hits"`
		Payload *struct {
			Hits *elkHitsEnvelope `json:"hits"`
		} `json:"payload"`
		Context *struct {
			Rule   elkRule           `json:"rule"`
			Date   string            `json:"date"`
			Alerts []json.RawMessage `json:"alerts"`
			Alert  json.RawMessage   `json:"alert"`
			Hits   []elkHit          `json:"hits"`
		} `json:"context"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("decode elk envelope: %w", err)
	}

	envRule := mergeELKRules(env.Rule, func() elkRule {
		if env.Context != nil {
			return env.Context.Rule
		}
		return elkRule{}
	}())
	envDate := env.Date
	if envDate == "" && env.Context != nil {
		envDate = env.Context.Date
	}

	// Kibana Detection Engine / Elastic Security webhook: context.alerts[]
	if env.Context != nil && env.Context.Alerts != nil {
		out := make([]elkExtractedDoc, 0, len(env.Context.Alerts))
		for _, item := range env.Context.Alerts {
			out = append(out, unwrapSingleHit(item, envRule, envDate))
		}
		return out, nil
	}
	// Kibana Detection Engine single-alert webhook: context.alert
	if env.Context != nil && len(bytes.TrimSpace(env.Context.Alert)) > 0 && !bytes.Equal(bytes.TrimSpace(env.Context.Alert), []byte("null")) {
		return []elkExtractedDoc{unwrapSingleHit(env.Context.Alert, envRule, envDate)}, nil
	}
	// Kibana Watcher / connector hits under context.hits[]
	if env.Context != nil && env.Context.Hits != nil {
		return convertELKHits(env.Context.Hits, envRule, envDate), nil
	}
	// Elasticsearch search / Watcher response: hits.hits[]._source
	if env.Hits != nil && env.Hits.Hits != nil {
		return convertELKHits(env.Hits.Hits, envRule, envDate), nil
	}
	// Elasticsearch Watcher payload wrapper: payload.hits.hits[]._source
	if env.Payload != nil && env.Payload.Hits != nil && env.Payload.Hits.Hits != nil {
		return convertELKHits(env.Payload.Hits.Hits, envRule, envDate), nil
	}
	// Generic alerts[] wrapper
	if env.Alerts != nil {
		out := make([]elkExtractedDoc, 0, len(env.Alerts))
		for _, item := range env.Alerts {
			out = append(out, unwrapSingleHit(item, envRule, envDate))
		}
		return out, nil
	}
	// Single Elasticsearch hit wrapper: {"_id": "...", "_source": {...}}
	if len(bytes.TrimSpace(env.Source)) > 0 && !bytes.Equal(bytes.TrimSpace(env.Source), []byte("null")) {
		return []elkExtractedDoc{{
			Raw:          bytes.TrimSpace(env.Source),
			OuterID:      strings.TrimSpace(env.ID),
			EnvelopeRule: envRule,
			EnvelopeDate: envDate,
		}}, nil
	}

	return []elkExtractedDoc{{
		Raw:          bytes.TrimSpace(raw),
		EnvelopeRule: envRule,
		EnvelopeDate: envDate,
	}}, nil
}

func unwrapSingleHit(raw json.RawMessage, envRule elkRule, envDate string) elkExtractedDoc {
	var hit elkHit
	if err := json.Unmarshal(raw, &hit); err == nil && len(bytes.TrimSpace(hit.Source)) > 0 && !bytes.Equal(bytes.TrimSpace(hit.Source), []byte("null")) {
		return elkExtractedDoc{
			Raw:          bytes.TrimSpace(hit.Source),
			OuterID:      strings.TrimSpace(hit.ID),
			EnvelopeRule: envRule,
			EnvelopeDate: envDate,
		}
	}
	return elkExtractedDoc{
		Raw:          bytes.TrimSpace(raw),
		EnvelopeRule: envRule,
		EnvelopeDate: envDate,
	}
}

func convertELKHits(hits []elkHit, envRule elkRule, envDate string) []elkExtractedDoc {
	out := make([]elkExtractedDoc, 0, len(hits))
	for _, h := range hits {
		src := bytes.TrimSpace(h.Source)
		if len(src) == 0 || bytes.Equal(src, []byte("null")) {
			continue
		}
		out = append(out, elkExtractedDoc{
			Raw:          src,
			OuterID:      strings.TrimSpace(h.ID),
			EnvelopeRule: envRule,
			EnvelopeDate: envDate,
		})
	}
	return out
}

func mergeELKRules(primary, secondary elkRule) elkRule {
	out := primary
	out.ID = firstNonEmpty(primary.ID, secondary.ID)
	out.RuleID = firstNonEmpty(primary.RuleID, secondary.RuleID)
	out.UUID = firstNonEmpty(primary.UUID, secondary.UUID)
	out.Name = firstNonEmpty(primary.Name, secondary.Name)
	out.Description = firstNonEmpty(primary.Description, secondary.Description)
	if len(out.Threat) == 0 && len(secondary.Threat) > 0 {
		out.Threat = secondary.Threat
	}
	return out
}

func collectELKMitreIDs(lists ...elkThreatList) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(id string) {
		norm := strings.ToUpper(strings.TrimSpace(id))
		if norm == "" {
			return
		}
		if _, exists := seen[norm]; exists {
			return
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	for _, list := range lists {
		for _, threat := range list {
			for _, tech := range threat.Technique {
				// Prefer subtechniques when present, and also include parent technique ID.
				for _, sub := range tech.Subtechnique {
					add(sub.ID)
				}
				add(tech.ID)
			}
		}
	}
	return out
}

func selectPreferredIP(ips []string) string {
	var fallback string
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		if fallback == "" {
			fallback = ip
		}
		parsed := net.ParseIP(ip)
		if parsed != nil && !parsed.IsLoopback() && !parsed.IsLinkLocalUnicast() {
			return ip
		}
	}
	return fallback
}

// FieldMapping defines declarative dot-separated JSON paths for translating arbitrary
// SIEM webhook payloads (Splunk, Microsoft Sentinel, Google SecOps/Chronicle, QRadar, etc.)
// into normalized domain.AlertEvents.
type FieldMapping struct {
	Provider        string `json:"provider,omitempty" yaml:"provider,omitempty"`
	AlertIDPath     string `json:"alert_id_path,omitempty" yaml:"alert_id_path,omitempty"`
	TimestampPath   string `json:"timestamp_path,omitempty" yaml:"timestamp_path,omitempty"`
	TargetIPPath    string `json:"target_ip_path,omitempty" yaml:"target_ip_path,omitempty"`
	TargetHostPath  string `json:"target_host_path,omitempty" yaml:"target_host_path,omitempty"`
	RuleIDPath      string `json:"rule_id_path,omitempty" yaml:"rule_id_path,omitempty"`
	RuleDescPath    string `json:"rule_desc_path,omitempty" yaml:"rule_desc_path,omitempty"`
	MitreIDPath     string `json:"mitre_id_path,omitempty" yaml:"mitre_id_path,omitempty"`
	CommandLinePath string `json:"command_line_path,omitempty" yaml:"command_line_path,omitempty"`
	SeverityPath    string `json:"severity_path,omitempty" yaml:"severity_path,omitempty"`
	EventKindPath   string `json:"event_kind_path,omitempty" yaml:"event_kind_path,omitempty"`
	AlertArrayPath  string `json:"alert_array_path,omitempty" yaml:"alert_array_path,omitempty"`
}

// Validate checks that FieldMapping defines at least one identifying extraction path.
func (m FieldMapping) Validate() error {
	if firstNonEmpty(
		m.RuleIDPath,
		m.AlertIDPath,
		m.TargetIPPath,
		m.TargetHostPath,
		m.MitreIDPath,
		m.CommandLinePath,
	) == "" {
		return fmt.Errorf("telemetry: custom field mapping must specify at least one alert field path")
	}
	return nil
}

// SplunkFieldMapping returns a production FieldMapping preset for Splunk webhook alert actions.
func SplunkFieldMapping() FieldMapping {
	return FieldMapping{
		Provider:        "splunk",
		AlertIDPath:     "sid",
		TimestampPath:   "result._time",
		TargetIPPath:    "result.dest_ip",
		TargetHostPath:  "result.host",
		RuleIDPath:      "search_name",
		RuleDescPath:    "result.signature",
		MitreIDPath:     "result.mitre_technique_id",
		CommandLinePath: "result.process",
		SeverityPath:    "result.severity",
		EventKindPath:   "result.event_kind",
	}
}

// SentinelFieldMapping returns a production FieldMapping preset for Microsoft Sentinel Logic App webhooks.
func SentinelFieldMapping() FieldMapping {
	return FieldMapping{
		Provider:        "sentinel",
		AlertIDPath:     "object.name",
		TimestampPath:   "object.properties.timeGeneratedUtc",
		TargetIPPath:    "object.properties.entities[].properties.address",
		TargetHostPath:  "object.properties.entities[].properties.hostName",
		RuleIDPath:      "object.properties.alertRuleId",
		RuleDescPath:    "object.properties.title",
		MitreIDPath:     "object.properties.techniques",
		CommandLinePath: "object.properties.entities[].properties.commandLine",
		SeverityPath:    "object.properties.severity",
		EventKindPath:   "object.properties.status",
		AlertArrayPath:  "alerts",
	}
}

// CustomMappingNormalizer normalizes arbitrary SIEM JSON webhooks using a declarative FieldMapping.
type CustomMappingNormalizer struct {
	provider string
	mapping  FieldMapping
}

// NewCustomMappingNormalizer builds a CustomMappingNormalizer bound to provider and mapping.
func NewCustomMappingNormalizer(provider string, mapping FieldMapping) (*CustomMappingNormalizer, error) {
	if err := mapping.Validate(); err != nil {
		return nil, err
	}
	prov := strings.ToLower(strings.TrimSpace(provider))
	if prov == "" {
		prov = strings.ToLower(strings.TrimSpace(mapping.Provider))
	}
	if prov == "" {
		prov = "custom"
	}
	mapping.Provider = prov
	return &CustomMappingNormalizer{
		provider: prov,
		mapping:  mapping,
	}, nil
}

// Normalize extracts AlertEvents from payload using the configured dot-separated JSON paths.
func (n *CustomMappingNormalizer) Normalize(payload []byte) ([]domain.AlertEvent, error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty %s payload", n.provider)
	}

	raws, err := n.extractAlertItems(trimmed)
	if err != nil {
		return nil, err
	}

	out := make([]domain.AlertEvent, 0, len(raws))
	for i, raw := range raws {
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("decode %s alert[%d]: %w", n.provider, i, err)
		}

		alertID := firstStringAtPath(doc, n.mapping.AlertIDPath)
		ruleID := firstStringAtPath(doc, n.mapping.RuleIDPath)
		targetHost := firstStringAtPath(doc, n.mapping.TargetHostPath)
		targetIP := selectPreferredIP(stringsAtPath(doc, n.mapping.TargetIPPath))
		desc := firstStringAtPath(doc, n.mapping.RuleDescPath)
		severity := firstStringAtPath(doc, n.mapping.SeverityPath)
		eventKind := firstStringAtPath(doc, n.mapping.EventKindPath)
		mitreIDs := extractMitreAtPath(doc, n.mapping.MitreIDPath)
		cmdLine := extractCommandAtPath(doc, n.mapping.CommandLinePath)

		if ruleID == "" && alertID == "" && targetHost == "" && targetIP == "" && len(mitreIDs) == 0 {
			return nil, fmt.Errorf("%s alert[%d] missing mapped identifiers", n.provider, i)
		}

		tsRaw := firstStringAtPath(doc, n.mapping.TimestampPath)
		ts, err := parseFlexibleTimestamp(tsRaw)
		if err != nil {
			ts = time.Now().UTC()
		}

		cmdHash := ""
		if cmdLine != "" {
			cmdHash = computeCommandHash(cmdLine)
		}

		if desc == "" {
			parts := make([]string, 0, 2)
			if eventKind != "" {
				parts = append(parts, eventKind)
			}
			if severity != "" {
				parts = append(parts, "severity="+severity)
			}
			desc = strings.Join(parts, " ")
		}

		out = append(out, domain.AlertEvent{
			AlertID:        firstNonEmpty(alertID, fmt.Sprintf("%s-%s-%d", n.provider, ruleID, ts.UnixNano())),
			Provider:       n.provider,
			Timestamp:      ts,
			SourceIP:       targetIP,
			AgentName:      targetHost,
			RuleID:         ruleID,
			Description:    desc,
			MitreIDs:       mitreIDs,
			CommandLine:    cmdLine,
			CommandHash:    cmdHash,
			RawPayloadJSON: append([]byte(nil), raw...),
		})
	}
	return out, nil
}

// ExtractMetadata resolves the optional severity and event kind paths from a raw alert JSON document.
func (n *CustomMappingNormalizer) ExtractMetadata(raw []byte) (severity, eventKind string) {
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", ""
	}
	return firstStringAtPath(doc, n.mapping.SeverityPath), firstStringAtPath(doc, n.mapping.EventKindPath)
}

func (n *CustomMappingNormalizer) extractAlertItems(trimmed []byte) ([]json.RawMessage, error) {
	if path := strings.TrimSpace(n.mapping.AlertArrayPath); path != "" {
		var root any
		if err := json.Unmarshal(trimmed, &root); err == nil {
			vals := resolveJSONPath(root, path)
			var items []json.RawMessage
			for _, v := range vals {
				switch typed := v.(type) {
				case []any:
					for _, elem := range typed {
						b, merr := json.Marshal(elem)
						if merr != nil {
							return nil, fmt.Errorf("marshal %s alert element: %w", n.provider, merr)
						}
						items = append(items, b)
					}
				case map[string]any:
					b, merr := json.Marshal(typed)
					if merr != nil {
						return nil, fmt.Errorf("marshal %s alert object: %w", n.provider, merr)
					}
					items = append(items, b)
				}
			}
			if len(items) > 0 {
				return items, nil
			}
		}
	}
	return splitAlertBatch(trimmed, n.provider)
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

// Normalize translates single flat JSON alert objects, arrays, {"alerts": [...]} batches, or NDJSON.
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

		ts, err := parseFlexibleTimestamp(a.Timestamp)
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

	raws, err := decodeJSONBatchOrNDJSON(trimmed, provider)
	if err != nil {
		return nil, err
	}
	if len(raws) == 1 && len(raws[0]) > 0 && raws[0][0] == '{' {
		var env struct {
			Alerts []json.RawMessage `json:"alerts"`
		}
		if err := json.Unmarshal(raws[0], &env); err == nil && len(env.Alerts) > 0 {
			return env.Alerts, nil
		}
	}
	return raws, nil
}

func decodeJSONBatchOrNDJSON(trimmed []byte, provider string) ([]json.RawMessage, error) {
	switch trimmed[0] {
	case '[':
		var raws []json.RawMessage
		if err := json.Unmarshal(trimmed, &raws); err != nil {
			return nil, fmt.Errorf("decode %s alert array: %w", provider, err)
		}
		return raws, nil
	case '{':
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		var out []json.RawMessage
		for {
			var item json.RawMessage
			if err := dec.Decode(&item); err != nil {
				if err == io.EOF {
					break
				}
				return nil, fmt.Errorf("decode %s JSON payload: %w", provider, err)
			}
			item = bytes.TrimSpace(item)
			if len(item) > 0 {
				out = append(out, item)
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("empty %s payload", provider)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("invalid %s JSON payload", provider)
	}
}

// resolveJSONPath traverses a decoded JSON tree along dot-separated segments,
// supporting object keys, dot or bracket array indices (e.g. "entities.0.ip", "ip[0]"),
// wildcard/repeated bracket expansion (e.g. "entities[*].ip", "entities[].ip", "matrix[][]"),
// and implicit array fan-out when traversing an object key across a JSON array.
func resolveJSONPath(root any, path string) []any {
	clean := strings.TrimSpace(path)
	if clean == "" || root == nil {
		return nil
	}
	clean = strings.TrimPrefix(clean, "$.")
	clean = strings.TrimPrefix(clean, "$")
	if clean == "" {
		return []any{root}
	}

	rawSegments := strings.Split(clean, ".")
	current := []any{root}
	for _, seg := range rawSegments {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		key, brackets, ok := parsePathSegment(seg)
		if !ok {
			return nil
		}

		if key != "" {
			next := make([]any, 0, len(current))
			for _, node := range current {
				next = append(next, stepJSONKey(node, key)...)
			}
			if len(next) == 0 {
				return nil
			}
			current = next
		}

		for _, br := range brackets {
			next := make([]any, 0, len(current))
			for _, node := range current {
				next = append(next, stepJSONBracket(node, br)...)
			}
			if len(next) == 0 {
				return nil
			}
			current = next
		}
	}
	return current
}

func parsePathSegment(seg string) (key string, brackets []string, ok bool) {
	firstIdx := strings.IndexByte(seg, '[')
	if firstIdx == -1 {
		if strings.ContainsRune(seg, ']') {
			return "", nil, false
		}
		return seg, nil, true
	}

	key = strings.TrimSpace(seg[:firstIdx])
	rest := seg[firstIdx:]
	for len(rest) > 0 {
		if rest[0] != '[' {
			return "", nil, false
		}
		closeIdx := strings.IndexByte(rest, ']')
		if closeIdx == -1 {
			return "", nil, false
		}
		token := strings.TrimSpace(rest[1:closeIdx])
		brackets = append(brackets, token)
		rest = rest[closeIdx+1:]
	}
	return key, brackets, true
}

func stepJSONKey(node any, key string) []any {
	if node == nil {
		return nil
	}
	switch typed := node.(type) {
	case map[string]any:
		val, ok := typed[key]
		if !ok || val == nil {
			return nil
		}
		return []any{val}
	case []any:
		if key == "*" {
			out := make([]any, 0, len(typed))
			for _, elem := range typed {
				if elem != nil {
					out = append(out, elem)
				}
			}
			return out
		}
		if idx, err := strconv.Atoi(key); err == nil {
			if idx >= 0 && idx < len(typed) && typed[idx] != nil {
				return []any{typed[idx]}
			}
			return nil
		}
		var out []any
		for _, elem := range typed {
			out = append(out, stepJSONKey(elem, key)...)
		}
		return out
	default:
		return nil
	}
}

func stepJSONBracket(node any, token string) []any {
	arr, isArr := node.([]any)
	if !isArr {
		return nil
	}
	if token == "" || token == "*" {
		out := make([]any, 0, len(arr))
		for _, elem := range arr {
			if elem != nil {
				out = append(out, elem)
			}
		}
		return out
	}
	idx, err := strconv.Atoi(token)
	if err != nil || idx < 0 || idx >= len(arr) || arr[idx] == nil {
		return nil
	}
	return []any{arr[idx]}
}

func stringsAtPath(doc any, path string) []string {
	vals := resolveJSONPath(doc, path)
	var out []string
	var collect func(v any)
	collect = func(v any) {
		switch typed := v.(type) {
		case []any:
			for _, elem := range typed {
				collect(elem)
			}
		default:
			if s := scalarToString(typed); s != "" {
				out = append(out, s)
			}
		}
	}
	for _, v := range vals {
		collect(v)
	}
	return out
}

func firstStringAtPath(doc any, path string) string {
	vals := stringsAtPath(doc, path)
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

func extractMitreAtPath(doc any, path string) []string {
	rawVals := stringsAtPath(doc, path)
	seen := make(map[string]struct{}, len(rawVals))
	out := make([]string, 0, len(rawVals))
	for _, raw := range rawVals {
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ';'
		}) {
			norm := strings.ToUpper(strings.TrimSpace(part))
			if norm == "" {
				continue
			}
			if _, exists := seen[norm]; exists {
				continue
			}
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	return out
}

func extractCommandAtPath(doc any, path string) string {
	vals := resolveJSONPath(doc, path)
	if len(vals) == 0 {
		return ""
	}
	trimmedPath := strings.TrimSpace(path)
	if strings.HasSuffix(trimmedPath, "[]") || strings.HasSuffix(trimmedPath, "[*]") {
		parts := make([]string, 0, len(vals))
		for _, v := range vals {
			switch typed := v.(type) {
			case []any:
				for _, elem := range typed {
					if s := scalarToString(elem); s != "" {
						parts = append(parts, s)
					}
				}
			default:
				if s := scalarToString(typed); s != "" {
					parts = append(parts, s)
				}
			}
		}
		if len(parts) > 0 {
			return strings.TrimSpace(strings.Join(parts, " "))
		}
		return ""
	}
	for _, v := range vals {
		switch typed := v.(type) {
		case string:
			if s := strings.TrimSpace(typed); s != "" {
				return s
			}
		case []any:
			parts := make([]string, 0, len(typed))
			for _, elem := range typed {
				if s := scalarToString(elem); s != "" {
					parts = append(parts, s)
				}
			}
			if len(parts) > 0 {
				return strings.TrimSpace(strings.Join(parts, " "))
			}
		}
	}
	return ""
}

func scalarToString(v any) string {
	switch typed := v.(type) {
	case string:
		return strings.TrimSpace(typed)
	case float64:
		if typed == float64(int64(typed)) {
			return strconv.FormatInt(int64(typed), 10)
		}
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(typed)
	case json.Number:
		return strings.TrimSpace(typed.String())
	default:
		return ""
	}
}

func parseFlexibleTimestamp(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, fmt.Errorf("empty timestamp")
	}
	if ts, err := parseWazuhTimestamp(raw); err == nil {
		return ts, nil
	}
	extraLayouts := []string{
		"2006-01-02 15:04:05",
		"2006-01-02 15:04:05.000",
		"2006-01-02 15:04:05Z07:00",
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
	}
	for _, layout := range extraLayouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), nil
		}
	}
	// Support Unix epoch seconds or milliseconds (common in Splunk/QRadar/custom JSON).
	if f, err := strconv.ParseFloat(raw, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f > 0 && f < 1e16 {
		if f >= 1e12 {
			sec := int64(f) / 1000
			nsec := (int64(f) % 1000) * int64(time.Millisecond)
			return time.Unix(sec, nsec).UTC(), nil
		}
		sec := int64(f)
		nsec := int64((f - float64(sec)) * float64(time.Second))
		return time.Unix(sec, nsec).UTC(), nil
	}
	return time.Time{}, fmt.Errorf("unsupported timestamp format %q", raw)
}
