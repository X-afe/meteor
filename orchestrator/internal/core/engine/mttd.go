// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

const (
	defaultMTTDWindow = 120 * time.Second
	clockSkewGrace    = 2 * time.Second
)

// MTTDScorecard summarizes detection coverage and latency across scenario steps.
type MTTDScorecard struct {
	TotalSteps       int
	DetectedSteps    int
	DetectionRatePct float64
	MeanMTTD         time.Duration
	MinMTTD          time.Duration
	MaxMTTD          time.Duration
}

// MTTDCorrelator correlates normalized SIEM alerts against pending attack execution records
// across up to 4 keys: target_ip, mitre_technique_id, time_window, and command_hash,
// plus optional ExpectedRuleIDs, ExpectedMitreIDs, and run-scoped task filtering.
type MTTDCorrelator struct {
	state            ports.StatePort
	window           time.Duration
	matchKeys        map[string]bool
	expectedRuleIDs  map[string]bool
	expectedMitreIDs map[string]bool
	hostGroup        map[string]string

	mu         sync.RWMutex
	taskFilter func(taskID string) bool
}

// SetTaskFilter scopes correlation so only pending records matching allow(rec.TaskID) can be matched.
func (c *MTTDCorrelator) SetTaskFilter(allow func(taskID string) bool) {
	c.mu.Lock()
	c.taskFilter = allow
	c.mu.Unlock()
}

// NewMTTDCorrelator builds a Multi-Key MTTD correlator scoped to topo and expectations.
func NewMTTDCorrelator(state ports.StatePort, topo domain.Topology, exp domain.Expectations) *MTTDCorrelator {
	window := defaultMTTDWindow
	if exp.MTTDWindowSec > 0 {
		window = time.Duration(exp.MTTDWindowSec) * time.Second
	}

	keys := make(map[string]bool)
	if len(exp.MatchKeys) == 0 {
		keys["target_ip"] = true
		keys["mitre_technique_id"] = true
		keys["time_window"] = true
		keys["command_hash"] = true
	} else {
		for _, k := range exp.MatchKeys {
			if norm := strings.ToLower(strings.TrimSpace(k)); norm != "" {
				keys[norm] = true
			}
		}
	}

	expectedRules := make(map[string]bool, len(exp.ExpectedRuleIDs))
	for _, r := range exp.ExpectedRuleIDs {
		if norm := strings.ToLower(strings.TrimSpace(r)); norm != "" {
			expectedRules[norm] = true
		}
	}

	expectedMitre := make(map[string]bool, len(exp.ExpectedMitreIDs))
	for _, id := range exp.ExpectedMitreIDs {
		if norm := strings.ToUpper(strings.TrimSpace(id)); norm != "" {
			expectedMitre[norm] = true
		}
	}

	hostGroup := make(map[string]string)
	for _, node := range topo.Nodes {
		group := strings.ToLower(strings.TrimSpace(node.ID))
		if group == "" {
			continue
		}
		hostGroup[group] = group
		for _, iface := range node.Interfaces {
			if ip := strings.ToLower(strings.TrimSpace(iface.IP)); ip != "" {
				hostGroup[ip] = group
			}
		}
	}

	return &MTTDCorrelator{
		state:            state,
		window:           window,
		matchKeys:        keys,
		expectedRuleIDs:  expectedRules,
		expectedMitreIDs: expectedMitre,
		hostGroup:        hostGroup,
	}
}

// CorrelateAlert evaluates alert against all pending MTTDRecords for rangeID and updates the
// matching record with AlertedAt in StatePort.
func (c *MTTDCorrelator) CorrelateAlert(
	ctx context.Context,
	rangeID string,
	alert domain.AlertEvent,
) (domain.MTTDRecord, bool, error) {
	if c.state == nil {
		return domain.MTTDRecord{}, false, fmt.Errorf("engine: MTTDCorrelator requires non-nil StatePort")
	}

	records, err := c.state.ListMTTD(ctx, rangeID)
	if err != nil {
		return domain.MTTDRecord{}, false, err
	}

	alertTS := alert.Timestamp.UTC()
	if alertTS.IsZero() {
		alertTS = time.Now().UTC()
	}

	c.mu.RLock()
	taskFilter := c.taskFilter
	c.mu.RUnlock()

	for _, rec := range records {
		if rec.AlertedAt != nil {
			continue
		}
		if taskFilter != nil && !taskFilter(rec.TaskID) {
			continue
		}
		if !c.matchesRecord(rec, alert, alertTS) {
			continue
		}

		recordedTS := alertTS
		if recordedTS.Before(rec.StartedAt) {
			// Clamp minor clock skew within grace so TimeToAlert remains non-negative.
			recordedTS = rec.StartedAt
		}
		rec.AlertedAt = &recordedTS
		if prov := strings.ToLower(strings.TrimSpace(alert.Provider)); prov != "" {
			rec.SIEMProvider = prov
		}
		if err := c.state.RecordMTTD(ctx, rec); err != nil {
			return domain.MTTDRecord{}, false, err
		}
		return rec, true, nil
	}

	return domain.MTTDRecord{}, false, nil
}

// Run consumes normalized alerts until ctx cancels or alerts closes, invoking onMatch for each match.
func (c *MTTDCorrelator) Run(
	ctx context.Context,
	rangeID string,
	alerts <-chan domain.AlertEvent,
	onMatch func(domain.MTTDRecord),
) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case alert, ok := <-alerts:
			if !ok {
				return nil
			}
			rec, matched, err := c.CorrelateAlert(ctx, rangeID, alert)
			if err != nil {
				return err
			}
			if matched && onMatch != nil {
				onMatch(rec)
			}
		}
	}
}

func (c *MTTDCorrelator) matchesRecord(rec domain.MTTDRecord, alert domain.AlertEvent, alertTS time.Time) bool {
	if len(c.expectedRuleIDs) > 0 {
		gotRule := strings.ToLower(strings.TrimSpace(alert.RuleID))
		if gotRule == "" || !c.expectedRuleIDs[gotRule] {
			return false
		}
	}
	if len(c.expectedMitreIDs) > 0 && !matchesAnyExpectedMitre(c.expectedMitreIDs, alert.MitreIDs) {
		return false
	}
	if c.matchKeys["target_ip"] && !c.matchHost(rec.TargetHost, alert) {
		return false
	}
	if c.matchKeys["mitre_technique_id"] && !matchMitre(rec.MitreTechniqueID, alert.MitreIDs) {
		return false
	}
	if c.matchKeys["time_window"] {
		earliest := rec.StartedAt.Add(-clockSkewGrace)
		latest := rec.StartedAt.Add(c.window)
		if alertTS.Before(earliest) || alertTS.After(latest) {
			return false
		}
	}
	if c.matchKeys["command_hash"] {
		want := strings.ToLower(strings.TrimSpace(rec.CommandHash))
		got := strings.ToLower(strings.TrimSpace(alert.CommandHash))
		if want == "" || got == "" || want != got {
			return false
		}
	}
	return true
}

func matchesAnyExpectedMitre(expected map[string]bool, gotIDs []string) bool {
	for _, id := range gotIDs {
		if norm := strings.ToUpper(strings.TrimSpace(id)); norm != "" && expected[norm] {
			return true
		}
	}
	return false
}

func (c *MTTDCorrelator) matchHost(targetHost string, alert domain.AlertEvent) bool {
	want := strings.ToLower(strings.TrimSpace(targetHost))
	if want == "" {
		return false
	}
	wantGroup, wantKnown := c.hostGroup[want]

	candidates := []string{alert.SourceIP, alert.AgentName}
	for _, cand := range candidates {
		norm := strings.ToLower(strings.TrimSpace(cand))
		if norm == "" {
			continue
		}
		if norm == want {
			return true
		}
		if candGroup, candKnown := c.hostGroup[norm]; wantKnown && candKnown && candGroup == wantGroup {
			return true
		}
	}
	return false
}

func matchMitre(want string, gotIDs []string) bool {
	normWant := strings.ToUpper(strings.TrimSpace(want))
	if normWant == "" {
		return false
	}
	for _, id := range gotIDs {
		if strings.ToUpper(strings.TrimSpace(id)) == normWant {
			return true
		}
	}
	return false
}

// ComputeScorecard aggregates detection rate and min/mean/max MTTD across records.
func ComputeScorecard(records []domain.MTTDRecord) MTTDScorecard {
	sc := MTTDScorecard{
		TotalSteps: len(records),
	}
	if len(records) == 0 {
		return sc
	}

	var sum time.Duration
	for _, rec := range records {
		d, ok := rec.TimeToAlert()
		if !ok {
			continue
		}
		sc.DetectedSteps++
		sum += d
		if sc.DetectedSteps == 1 || d < sc.MinMTTD {
			sc.MinMTTD = d
		}
		if d > sc.MaxMTTD {
			sc.MaxMTTD = d
		}
	}

	sc.DetectionRatePct = (float64(sc.DetectedSteps) / float64(sc.TotalSteps)) * 100.0
	if sc.DetectedSteps > 0 {
		sc.MeanMTTD = sum / time.Duration(sc.DetectedSteps)
	}
	return sc
}

// FilterMTTDRecordsByTaskIDs returns only records whose TaskID appears in taskIDs.
func FilterMTTDRecordsByTaskIDs(records []domain.MTTDRecord, taskIDs []string) []domain.MTTDRecord {
	if len(records) == 0 || len(taskIDs) == 0 {
		return nil
	}
	allowed := make(map[string]struct{}, len(taskIDs))
	for _, id := range taskIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}
	if len(allowed) == 0 {
		return nil
	}
	out := make([]domain.MTTDRecord, 0, len(allowed))
	for _, rec := range records {
		if _, ok := allowed[rec.TaskID]; ok {
			out = append(out, rec)
		}
	}
	return out
}

// ComputeRunScorecard computes an MTTDScorecard scoped strictly to the task IDs executed in one run.
func ComputeRunScorecard(records []domain.MTTDRecord, taskIDs []string) MTTDScorecard {
	return ComputeScorecard(FilterMTTDRecordsByTaskIDs(records, taskIDs))
}

// EvaluateExpectedMitreIDs partitions expectedMitreIDs into techniques detected vs missing across records.
func EvaluateExpectedMitreIDs(records []domain.MTTDRecord, expectedMitreIDs []string) (matched, missing []string) {
	detected := make(map[string]bool, len(records))
	for _, rec := range records {
		if _, ok := rec.TimeToAlert(); !ok {
			continue
		}
		if norm := strings.ToUpper(strings.TrimSpace(rec.MitreTechniqueID)); norm != "" {
			detected[norm] = true
		}
	}
	seen := make(map[string]bool, len(expectedMitreIDs))
	for _, raw := range expectedMitreIDs {
		norm := strings.ToUpper(strings.TrimSpace(raw))
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		if detected[norm] {
			matched = append(matched, norm)
		} else {
			missing = append(missing, norm)
		}
	}
	return matched, missing
}
