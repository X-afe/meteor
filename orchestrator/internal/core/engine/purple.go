// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
)

// PurpleEventKind identifies the SOC lifecycle stage recorded for a detected attack step.
type PurpleEventKind string

const (
	// PurpleEventTriage marks analyst or SOAR acknowledgment and initial alert triage.
	PurpleEventTriage PurpleEventKind = "triage"
	// PurpleEventContainment marks host isolation, process termination, or account containment.
	PurpleEventContainment PurpleEventKind = "containment"
)

// PurpleLifecycleEvent captures a triage or containment event emitted by a SIEM, SOAR, EDR, or operator.
type PurpleLifecycleEvent struct {
	Kind      PurpleEventKind `json:"kind"`
	RangeID   string          `json:"range_id"`
	TaskID    string          `json:"task_id"`
	TargetIP  string          `json:"target_ip"`
	MitreID   string          `json:"mitre_id"`
	Analyst   string          `json:"analyst"`
	Notes     string          `json:"notes"`
	Action    string          `json:"action"`
	Provider  string          `json:"provider"`
	Timestamp time.Time       `json:"timestamp"`
}

// PurpleTimelineEntry tracks the full detect -> triage -> contain lifecycle for one attack step.
type PurpleTimelineEntry struct {
	TaskID             string     `json:"task_id"`
	StepID             string     `json:"step_id,omitempty"`
	MitreID            string     `json:"mitre_id"`
	TargetIP           string     `json:"target_ip"`
	StartedAt          time.Time  `json:"started_at"`
	DetectedAt         *time.Time `json:"detected_at,omitempty"`
	TriagedAt          *time.Time `json:"triaged_at,omitempty"`
	ContainedAt        *time.Time `json:"contained_at,omitempty"`
	Detected           bool       `json:"detected"`
	Triaged            bool       `json:"triaged"`
	Contained          bool       `json:"contained"`
	MTTDSec            float64    `json:"mttd_sec"`
	MTTTSec            float64    `json:"mttt_sec"`
	MTTCSec            float64    `json:"mttc_sec"`
	TotalResponseSec   float64    `json:"total_response_sec"`
	TriageAnalyst      string     `json:"triage_analyst,omitempty"`
	TriageNotes        string     `json:"triage_notes,omitempty"`
	ContainmentAnalyst string     `json:"containment_analyst,omitempty"`
	ContainmentAction  string     `json:"containment_action,omitempty"`
	SIEMProvider       string     `json:"siem_provider,omitempty"`
}

// PurpleScorecard aggregates Purple Team detection, triage, and containment performance metrics.
type PurpleScorecard struct {
	TotalSteps           int     `json:"total_steps"`
	DetectedSteps        int     `json:"detected_steps"`
	TriagedSteps         int     `json:"triaged_steps"`
	ContainedSteps       int     `json:"contained_steps"`
	DetectionRatePct     float64 `json:"detection_rate_pct"`
	TriageRatePct        float64 `json:"triage_rate_pct"`
	ContainmentRatePct   float64 `json:"containment_rate_pct"`
	MinMTTDSec           float64 `json:"min_mttd_sec"`
	MeanMTTDSec          float64 `json:"mean_mttd_sec"`
	MaxMTTDSec           float64 `json:"max_mttd_sec"`
	MinMTTTSec           float64 `json:"min_mttt_sec"`
	MeanMTTTSec          float64 `json:"mean_mttt_sec"`
	MaxMTTTSec           float64 `json:"max_mttt_sec"`
	MinMTTCSec           float64 `json:"min_mttc_sec"`
	MeanMTTCSec          float64 `json:"mean_mttc_sec"`
	MaxMTTCSec           float64 `json:"max_mttc_sec"`
	MeanTotalResponseSec float64 `json:"mean_total_response_sec"`
}

// PurpleTrackerOption configures a PurpleTracker instance.
type PurpleTrackerOption func(*PurpleTracker)

// WithClockSkewGrace overrides the negative clock-skew tolerance clamped to zero (default 2s).
func WithClockSkewGrace(grace time.Duration) PurpleTrackerOption {
	return func(t *PurpleTracker) {
		if grace >= 0 {
			t.clockSkewGrace = grace
		}
	}
}

// WithAllowPreDetectionLifecycle allows recording triage/containment timestamps prior to
// SIEM detection (or without a prior detection alert), clamping MTTT/MTTC to >= 0.
func WithAllowPreDetectionLifecycle(allow bool) PurpleTrackerOption {
	return func(t *PurpleTracker) {
		t.allowPreDetection = allow
	}
}

// WithTopologyHosts indexes topology node IDs and interface IPs so fallback matching
// can correlate events referencing a node hostname or secondary interface IP.
func WithTopologyHosts(topo domain.Topology) PurpleTrackerOption {
	return func(t *PurpleTracker) {
		for _, node := range topo.Nodes {
			group := strings.ToLower(strings.TrimSpace(node.ID))
			if group == "" {
				continue
			}
			t.hostGroup[group] = group
			for _, iface := range node.Interfaces {
				if ip := strings.ToLower(strings.TrimSpace(iface.IP)); ip != "" {
					t.hostGroup[ip] = group
				}
			}
		}
	}
}

// WithStepMapping binds METEOR task IDs to human-readable scenario step IDs.
func WithStepMapping(taskToStep map[string]string) PurpleTrackerOption {
	return func(t *PurpleTracker) {
		for k, v := range taskToStep {
			tk := strings.TrimSpace(k)
			sv := strings.TrimSpace(v)
			if tk != "" && sv != "" {
				t.stepByTask[tk] = sv
			}
		}
	}
}

// WithErrorHandler installs an optional callback invoked by Run() when an individual
// lifecycle event fails validation so callers can log/observe rejections without halting the stream.
func WithErrorHandler(fn func(PurpleLifecycleEvent, error)) PurpleTrackerOption {
	return func(t *PurpleTracker) {
		t.errorHandler = fn
	}
}

// PurpleTracker correlates MTTDRecords with Purple Team triage and containment lifecycle
// events in a thread-safe manner and computes MTTD, MTTT, MTTC, and total response scorecards.
type PurpleTracker struct {
	mu                sync.RWMutex
	entries           map[string]*PurpleTimelineEntry
	hostGroup         map[string]string
	stepByTask        map[string]string
	clockSkewGrace    time.Duration
	allowPreDetection bool
	errorHandler      func(PurpleLifecycleEvent, error)
}

// NewPurpleTracker creates a thread-safe PurpleTracker with optional configuration.
func NewPurpleTracker(opts ...PurpleTrackerOption) *PurpleTracker {
	t := &PurpleTracker{
		entries:        make(map[string]*PurpleTimelineEntry),
		hostGroup:      make(map[string]string),
		stepByTask:     make(map[string]string),
		clockSkewGrace: clockSkewGrace,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(t)
		}
	}
	return t
}

// IngestMTTDRecords loads or updates a batch of domain.MTTDRecords into the tracker.
func (t *PurpleTracker) IngestMTTDRecords(records []domain.MTTDRecord) {
	for _, rec := range records {
		t.IngestMTTDRecord(rec)
	}
}

// IngestMTTDRecord inserts or updates a tracked timeline entry from a domain.MTTDRecord.
func (t *PurpleTracker) IngestMTTDRecord(rec domain.MTTDRecord) {
	taskID := strings.TrimSpace(rec.TaskID)
	if taskID == "" {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	entry, exists := t.entries[taskID]
	if !exists {
		entry = &PurpleTimelineEntry{
			TaskID: taskID,
			StepID: t.stepByTask[taskID],
		}
		t.entries[taskID] = entry
	}

	if host := strings.TrimSpace(rec.TargetHost); host != "" {
		entry.TargetIP = host
	}
	if mitre := strings.ToUpper(strings.TrimSpace(rec.MitreTechniqueID)); mitre != "" {
		entry.MitreID = mitre
	}
	if !rec.StartedAt.IsZero() {
		entry.StartedAt = rec.StartedAt.UTC()
	}
	if entry.StepID == "" {
		entry.StepID = t.stepByTask[taskID]
	}

	if rec.AlertedAt != nil {
		det := rec.AlertedAt.UTC()
		if !entry.StartedAt.IsZero() && det.Before(entry.StartedAt) && entry.StartedAt.Sub(det) <= t.clockSkewGrace {
			det = entry.StartedAt
		}
		entry.DetectedAt = &det
		entry.Detected = true
	}

	if rec.TriagedAt != nil {
		tri := rec.TriagedAt.UTC()
		entry.TriagedAt = &tri
		entry.Triaged = true
	}
	if analyst := strings.TrimSpace(rec.TriageAnalyst); analyst != "" {
		entry.TriageAnalyst = analyst
	}
	if notes := strings.TrimSpace(rec.TriageNotes); notes != "" {
		entry.TriageNotes = notes
	}

	if rec.ContainedAt != nil {
		con := rec.ContainedAt.UTC()
		entry.ContainedAt = &con
		entry.Contained = true
	}
	if analyst := strings.TrimSpace(rec.ContainmentAnalyst); analyst != "" {
		entry.ContainmentAnalyst = analyst
	}
	if action := strings.TrimSpace(rec.ContainmentAction); action != "" {
		entry.ContainmentAction = action
	}
	if prov := strings.ToLower(strings.TrimSpace(rec.SIEMProvider)); prov != "" {
		entry.SIEMProvider = prov
	}

	recomputeEntryMetrics(entry)
}

// SetSIEMProvider records the SIEM provider name associated with a tracked task.
func (t *PurpleTracker) SetSIEMProvider(taskID, provider string) {
	tk := strings.TrimSpace(taskID)
	prov := strings.ToLower(strings.TrimSpace(provider))
	if tk == "" || prov == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if entry, ok := t.entries[tk]; ok {
		entry.SIEMProvider = prov
	}
}

// SetStepID associates a scenario step ID with a tracked task ID.
func (t *PurpleTracker) SetStepID(taskID, stepID string) {
	tk := strings.TrimSpace(taskID)
	st := strings.TrimSpace(stepID)
	if tk == "" || st == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stepByTask[tk] = st
	if entry, ok := t.entries[tk]; ok {
		entry.StepID = st
	}
}

// RecordLifecycleEvent correlates a triage or containment event against tracked entries
// by exact TaskID or fallback (TargetIP + MitreID), enforcing clock-skew and ordering rules.
func (t *PurpleTracker) RecordLifecycleEvent(evt PurpleLifecycleEvent) (PurpleTimelineEntry, bool, error) {
	kind := PurpleEventKind(strings.ToLower(strings.TrimSpace(string(evt.Kind))))
	if kind == "contain" {
		kind = PurpleEventContainment
	}
	if kind != PurpleEventTriage && kind != PurpleEventContainment {
		return PurpleTimelineEntry{}, false, fmt.Errorf("engine: unsupported purple event kind %q", evt.Kind)
	}

	ts := evt.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	entry := t.findMatchingEntryLocked(evt, kind)
	if entry == nil {
		return PurpleTimelineEntry{}, false, nil
	}

	if !entry.Detected || entry.DetectedAt == nil {
		if !t.allowPreDetection {
			return PurpleTimelineEntry{}, false, fmt.Errorf(
				"engine: cannot record %s for task %q before SIEM detection",
				kind, entry.TaskID,
			)
		}
		if !entry.StartedAt.IsZero() && ts.Before(entry.StartedAt) {
			if entry.StartedAt.Sub(ts) <= t.clockSkewGrace {
				ts = entry.StartedAt
			}
		}
	} else {
		detectedAt := *entry.DetectedAt
		if ts.Before(detectedAt) {
			skew := detectedAt.Sub(ts)
			if skew <= t.clockSkewGrace {
				// Clamp minor clock skew safely to zero delta.
				ts = detectedAt
			} else if !t.allowPreDetection {
				return PurpleTimelineEntry{}, false, fmt.Errorf(
					"engine: %s timestamp %s precedes detection %s for task %q beyond clock skew grace (%s)",
					kind, ts.Format(time.RFC3339), detectedAt.Format(time.RFC3339), entry.TaskID, t.clockSkewGrace,
				)
			}
		}
	}

	if prov := strings.ToLower(strings.TrimSpace(evt.Provider)); prov != "" && entry.SIEMProvider == "" {
		entry.SIEMProvider = prov
	}

	switch kind {
	case PurpleEventTriage:
		tCopy := ts
		entry.TriagedAt = &tCopy
		entry.Triaged = true
		if analyst := strings.TrimSpace(evt.Analyst); analyst != "" {
			entry.TriageAnalyst = analyst
		}
		if notes := strings.TrimSpace(evt.Notes); notes != "" {
			entry.TriageNotes = notes
		}
	case PurpleEventContainment:
		cCopy := ts
		entry.ContainedAt = &cCopy
		entry.Contained = true
		if analyst := strings.TrimSpace(evt.Analyst); analyst != "" {
			entry.ContainmentAnalyst = analyst
		}
		if action := strings.TrimSpace(evt.Action); action != "" {
			entry.ContainmentAction = action
		}
	}

	recomputeEntryMetrics(entry)
	return cloneTimelineEntry(entry), true, nil
}

// Run consumes streaming PurpleLifecycleEvents until ctx cancels or events closes.
// Per-event validation errors (such as a pre-detection or out-of-grace webhook) are
// reported to the optional WithErrorHandler callback without terminating the stream.
func (t *PurpleTracker) Run(
	ctx context.Context,
	events <-chan PurpleLifecycleEvent,
	onUpdate func(PurpleTimelineEntry),
) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case evt, ok := <-events:
			if !ok {
				return nil
			}
			entry, matched, err := t.RecordLifecycleEvent(evt)
			if err != nil {
				t.mu.RLock()
				handler := t.errorHandler
				t.mu.RUnlock()
				if handler != nil {
					handler(evt, err)
				}
				continue
			}
			if matched && onUpdate != nil {
				onUpdate(entry)
			}
		}
	}
}

// Entries returns a chronologically sorted deep copy of all tracked PurpleTimelineEntries.
func (t *PurpleTracker) Entries() []PurpleTimelineEntry {
	t.mu.RLock()
	defer t.mu.RUnlock()

	out := make([]PurpleTimelineEntry, 0, len(t.entries))
	for _, entry := range t.entries {
		out = append(out, cloneTimelineEntry(entry))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.Before(out[j].StartedAt)
		}
		return out[i].TaskID < out[j].TaskID
	})
	return out
}

// Scorecard computes aggregate detection, triage, containment, and total response metrics.
func (t *PurpleTracker) Scorecard() PurpleScorecard {
	t.mu.RLock()
	defer t.mu.RUnlock()

	sc := PurpleScorecard{
		TotalSteps: len(t.entries),
	}
	if sc.TotalSteps == 0 {
		return sc
	}

	var sumMTTD, sumMTTT, sumMTTC, sumTotalResp float64
	var mtttSamples, mttcSamples, totalRespSamples int

	for _, entry := range t.entries {
		if entry.Detected {
			sc.DetectedSteps++
			sumMTTD += entry.MTTDSec
			if sc.DetectedSteps == 1 || entry.MTTDSec < sc.MinMTTDSec {
				sc.MinMTTDSec = entry.MTTDSec
			}
			if entry.MTTDSec > sc.MaxMTTDSec {
				sc.MaxMTTDSec = entry.MTTDSec
			}
		}
		if entry.Triaged {
			sc.TriagedSteps++
			if entry.Detected {
				mtttSamples++
				sumMTTT += entry.MTTTSec
				if mtttSamples == 1 || entry.MTTTSec < sc.MinMTTTSec {
					sc.MinMTTTSec = entry.MTTTSec
				}
				if entry.MTTTSec > sc.MaxMTTTSec {
					sc.MaxMTTTSec = entry.MTTTSec
				}
			}
		}
		if entry.Contained {
			sc.ContainedSteps++
			if entry.Detected {
				mttcSamples++
				sumMTTC += entry.MTTCSec
				if mttcSamples == 1 || entry.MTTCSec < sc.MinMTTCSec {
					sc.MinMTTCSec = entry.MTTCSec
				}
				if entry.MTTCSec > sc.MaxMTTCSec {
					sc.MaxMTTCSec = entry.MTTCSec
				}
			}
			if !entry.StartedAt.IsZero() && entry.ContainedAt != nil {
				totalRespSamples++
				sumTotalResp += entry.TotalResponseSec
			}
		}
	}

	total := float64(sc.TotalSteps)
	sc.DetectionRatePct = (float64(sc.DetectedSteps) / total) * 100.0
	sc.TriageRatePct = (float64(sc.TriagedSteps) / total) * 100.0
	sc.ContainmentRatePct = (float64(sc.ContainedSteps) / total) * 100.0

	if sc.DetectedSteps > 0 {
		sc.MeanMTTDSec = sumMTTD / float64(sc.DetectedSteps)
	}
	if mtttSamples > 0 {
		sc.MeanMTTTSec = sumMTTT / float64(mtttSamples)
	}
	if mttcSamples > 0 {
		sc.MeanMTTCSec = sumMTTC / float64(mttcSamples)
	}
	if totalRespSamples > 0 {
		sc.MeanTotalResponseSec = sumTotalResp / float64(totalRespSamples)
	}

	return sc
}

// ComputePurpleScorecard computes a PurpleScorecard and timeline entries directly from persisted MTTDRecords.
func ComputePurpleScorecard(records []domain.MTTDRecord) (PurpleScorecard, []PurpleTimelineEntry) {
	tracker := NewPurpleTracker(WithAllowPreDetectionLifecycle(true))
	tracker.IngestMTTDRecords(records)
	return tracker.Scorecard(), tracker.Entries()
}

func (t *PurpleTracker) findMatchingEntryLocked(evt PurpleLifecycleEvent, kind PurpleEventKind) *PurpleTimelineEntry {
	if taskID := strings.TrimSpace(evt.TaskID); taskID != "" {
		return t.entries[taskID]
	}

	wantHost := strings.ToLower(strings.TrimSpace(evt.TargetIP))
	wantMitre := strings.ToUpper(strings.TrimSpace(evt.MitreID))
	if wantHost == "" || wantMitre == "" {
		return nil
	}

	candidates := make([]*PurpleTimelineEntry, 0)
	for _, entry := range t.entries {
		if !t.hostsMatchLocked(entry.TargetIP, wantHost) {
			continue
		}
		if strings.ToUpper(strings.TrimSpace(entry.MitreID)) != wantMitre {
			continue
		}
		candidates = append(candidates, entry)
	}
	if len(candidates) == 0 {
		return nil
	}

	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].StartedAt.Equal(candidates[j].StartedAt) {
			return candidates[i].StartedAt.Before(candidates[j].StartedAt)
		}
		return candidates[i].TaskID < candidates[j].TaskID
	})

	stageDone := func(e *PurpleTimelineEntry) bool {
		if kind == PurpleEventTriage {
			return e.Triaged
		}
		return e.Contained
	}

	// Prefer the earliest detected entry that has not yet recorded this lifecycle stage.
	for _, c := range candidates {
		if c.Detected && !stageDone(c) {
			return c
		}
	}
	// Next prefer any detected entry (updating existing stage metadata).
	for _, c := range candidates {
		if c.Detected {
			return c
		}
	}
	// Finally fall back to earliest matching candidate (pre-detection check runs next).
	return candidates[0]
}

func (t *PurpleTracker) hostsMatchLocked(entryHost, eventHost string) bool {
	a := strings.ToLower(strings.TrimSpace(entryHost))
	b := strings.ToLower(strings.TrimSpace(eventHost))
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	ga, okA := t.hostGroup[a]
	gb, okB := t.hostGroup[b]
	return okA && okB && ga == gb
}

func recomputeEntryMetrics(entry *PurpleTimelineEntry) {
	if entry.Detected && entry.DetectedAt != nil && !entry.StartedAt.IsZero() {
		entry.MTTDSec = clampDeltaSeconds(*entry.DetectedAt, entry.StartedAt)
	} else {
		entry.MTTDSec = 0
	}

	if entry.Triaged && entry.TriagedAt != nil && entry.Detected && entry.DetectedAt != nil {
		entry.MTTTSec = clampDeltaSeconds(*entry.TriagedAt, *entry.DetectedAt)
	} else {
		entry.MTTTSec = 0
	}

	if entry.Contained && entry.ContainedAt != nil && entry.Detected && entry.DetectedAt != nil {
		entry.MTTCSec = clampDeltaSeconds(*entry.ContainedAt, *entry.DetectedAt)
	} else {
		entry.MTTCSec = 0
	}

	if entry.Contained && entry.ContainedAt != nil && !entry.StartedAt.IsZero() {
		entry.TotalResponseSec = clampDeltaSeconds(*entry.ContainedAt, entry.StartedAt)
	} else {
		entry.TotalResponseSec = 0
	}
}

func clampDeltaSeconds(later, earlier time.Time) float64 {
	d := later.Sub(earlier)
	if d < 0 {
		return 0
	}
	return d.Seconds()
}

func cloneTimelineEntry(src *PurpleTimelineEntry) PurpleTimelineEntry {
	out := *src
	if src.DetectedAt != nil {
		d := *src.DetectedAt
		out.DetectedAt = &d
	}
	if src.TriagedAt != nil {
		tr := *src.TriagedAt
		out.TriagedAt = &tr
	}
	if src.ContainedAt != nil {
		c := *src.ContainedAt
		out.ContainedAt = &c
	}
	return out
}
