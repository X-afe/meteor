// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/engine"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

// purpleStateStore captures the v0.2 StatePort triage/containment persistence extension.
// When the active StatePort implements these methods, CLI mutations persist full analyst,
// notes, and containment action metadata natively; otherwise they fall back cleanly to
// validating via PurpleTracker and persisting timestamps through RecordMTTD.
type purpleStateStore interface {
	RecordTriage(ctx context.Context, rangeID, taskID, analyst, notes string, triagedAt time.Time) (*domain.MTTDRecord, error)
	RecordContainment(ctx context.Context, rangeID, taskID, analyst, action string, containedAt time.Time) (*domain.MTTDRecord, error)
}

// NewPurpleCmd exports the Purple Team scoring and lifecycle command group.
func NewPurpleCmd(v *viper.Viper) *cobra.Command {
	return newPurpleCmd(v)
}

func newPurpleCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "purple",
		Short: "Record Purple Team triage/containment milestones and compute MTTD/MTTT/MTTC scorecards",
	}

	cmd.AddCommand(
		newPurpleScorecardCmd(v),
		newPurpleTriageCmd(v),
		newPurpleContainCmd(v),
	)
	return cmd
}

func newPurpleScorecardCmd(v *viper.Viper) *cobra.Command {
	var rangeID string
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "scorecard",
		Short: "Display the Purple Team MTTD/MTTT/MTTC scorecard for a range",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := state.OpenSQLite(expandHome(v.GetString("state-db")))
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			resolvedRange, err := resolvePurpleRangeID(cmd.Context(), store, rangeID)
			if err != nil {
				return err
			}
			if _, err := store.GetRange(cmd.Context(), resolvedRange); err != nil {
				return err
			}
			records, err := store.ListMTTD(cmd.Context(), resolvedRange)
			if err != nil {
				return err
			}

			scorecard, entries := engine.ComputePurpleScorecard(records)
			if asJSON {
				payload := struct {
					RangeID   string                       `json:"range_id"`
					Scorecard engine.PurpleScorecard       `json:"scorecard"`
					Entries   []engine.PurpleTimelineEntry `json:"entries"`
				}{
					RangeID:   resolvedRange,
					Scorecard: scorecard,
					Entries:   entries,
				}
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(payload)
			}

			return renderPurpleScorecardTable(cmd, resolvedRange, scorecard, entries)
		},
	}

	cmd.Flags().StringVar(&rangeID, "range", "", "Target range ID (auto-selected when only one range exists)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output scorecard and timeline entries as JSON")
	return cmd
}

func newPurpleTriageCmd(v *viper.Viper) *cobra.Command {
	var rangeID string
	var taskID string
	var analyst string
	var notes string
	var timestampRaw string
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "triage",
		Short: "Record analyst triage of a detected attack task (MTTT)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ts, err := parseCLITimestamp(timestampRaw)
			if err != nil {
				return err
			}

			store, err := state.OpenSQLite(expandHome(v.GetString("state-db")))
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			resolvedRange, err := resolvePurpleRangeID(cmd.Context(), store, rangeID)
			if err != nil {
				return err
			}

			entry, err := recordPurpleMilestone(cmd.Context(), store, engine.PurpleLifecycleEvent{
				Kind:      engine.PurpleEventTriage,
				RangeID:   resolvedRange,
				TaskID:    strings.TrimSpace(taskID),
				Analyst:   strings.TrimSpace(analyst),
				Notes:     strings.TrimSpace(notes),
				Provider:  "cli",
				Timestamp: ts,
			})
			if err != nil {
				return err
			}

			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(entry)
			}

			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Recorded triage for range=%s task=%s analyst=%s mttt=%.2fs\n",
				resolvedRange, entry.TaskID, strings.TrimSpace(analyst), entry.MTTTSec,
			)
			return err
		},
	}

	cmd.Flags().StringVar(&rangeID, "range", "", "Target range ID (auto-selected when only one range exists)")
	cmd.Flags().StringVar(&taskID, "task", "", "Target attack task ID")
	cmd.Flags().StringVar(&analyst, "analyst", "", "Analyst or responder recording triage")
	cmd.Flags().StringVar(&notes, "notes", "", "Optional triage investigation notes")
	cmd.Flags().StringVar(&timestampRaw, "timestamp", "", "Optional RFC3339 triage timestamp (defaults to current UTC time)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output updated timeline entry as JSON")
	_ = cmd.MarkFlagRequired("task")
	_ = cmd.MarkFlagRequired("analyst")
	return cmd
}

func newPurpleContainCmd(v *viper.Viper) *cobra.Command {
	var rangeID string
	var taskID string
	var analyst string
	var action string
	var timestampRaw string
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "contain",
		Short: "Record containment of a detected attack task (MTTC)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ts, err := parseCLITimestamp(timestampRaw)
			if err != nil {
				return err
			}

			store, err := state.OpenSQLite(expandHome(v.GetString("state-db")))
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			resolvedRange, err := resolvePurpleRangeID(cmd.Context(), store, rangeID)
			if err != nil {
				return err
			}

			entry, err := recordPurpleMilestone(cmd.Context(), store, engine.PurpleLifecycleEvent{
				Kind:      engine.PurpleEventContainment,
				RangeID:   resolvedRange,
				TaskID:    strings.TrimSpace(taskID),
				Analyst:   strings.TrimSpace(analyst),
				Action:    strings.TrimSpace(action),
				Provider:  "cli",
				Timestamp: ts,
			})
			if err != nil {
				return err
			}

			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(entry)
			}

			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Recorded containment for range=%s task=%s analyst=%s action=%q mttc=%.2fs total_response=%.2fs\n",
				resolvedRange, entry.TaskID, strings.TrimSpace(analyst), strings.TrimSpace(action), entry.MTTCSec, entry.TotalResponseSec,
			)
			return err
		},
	}

	cmd.Flags().StringVar(&rangeID, "range", "", "Target range ID (auto-selected when only one range exists)")
	cmd.Flags().StringVar(&taskID, "task", "", "Target attack task ID")
	cmd.Flags().StringVar(&analyst, "analyst", "", "Analyst or responder executing containment")
	cmd.Flags().StringVar(&action, "action", "", "Containment action performed (e.g. isolate-host, kill-process)")
	cmd.Flags().StringVar(&timestampRaw, "timestamp", "", "Optional RFC3339 containment timestamp (defaults to current UTC time)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output updated timeline entry as JSON")
	_ = cmd.MarkFlagRequired("task")
	_ = cmd.MarkFlagRequired("analyst")
	_ = cmd.MarkFlagRequired("action")
	return cmd
}

func resolvePurpleRangeID(ctx context.Context, store ports.StatePort, requested string) (string, error) {
	if id := strings.TrimSpace(requested); id != "" {
		return id, nil
	}
	ranges, err := store.ListRanges(ctx)
	if err != nil {
		return "", err
	}
	if len(ranges) == 1 {
		return ranges[0].RangeID, nil
	}
	return "", fmt.Errorf("--range is required (found %d ranges in state DB)", len(ranges))
}

func parseCLITimestamp(raw string) (time.Time, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Now().UTC(), nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if ts, err := time.Parse(layout, trimmed); err == nil {
			return ts.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid --timestamp %q (expected RFC3339, e.g. 2026-12-20T15:04:05Z)", raw)
}

func recordPurpleMilestone(
	ctx context.Context,
	store ports.StatePort,
	evt engine.PurpleLifecycleEvent,
) (engine.PurpleTimelineEntry, error) {
	if _, err := store.GetRange(ctx, evt.RangeID); err != nil {
		return engine.PurpleTimelineEntry{}, err
	}

	records, err := store.ListMTTD(ctx, evt.RangeID)
	if err != nil {
		return engine.PurpleTimelineEntry{}, err
	}
	var target *domain.MTTDRecord
	for i := range records {
		if records[i].TaskID == evt.TaskID {
			target = &records[i]
			break
		}
	}
	if target == nil {
		return engine.PurpleTimelineEntry{}, fmt.Errorf("%w: task %q in range %q", ports.ErrNotFound, evt.TaskID, evt.RangeID)
	}

	// Validate detection ordering and clock-skew clamping consistently before persistence.
	tracker := engine.NewPurpleTracker()
	tracker.IngestMTTDRecord(*target)
	validated, matched, err := tracker.RecordLifecycleEvent(evt)
	if err != nil {
		return engine.PurpleTimelineEntry{}, err
	}
	if !matched {
		return engine.PurpleTimelineEntry{}, fmt.Errorf("%w: task %q in range %q", ports.ErrNotFound, evt.TaskID, evt.RangeID)
	}

	persistTS := evt.Timestamp
	if evt.Kind == engine.PurpleEventTriage && validated.TriagedAt != nil {
		persistTS = *validated.TriagedAt
	} else if evt.Kind == engine.PurpleEventContainment && validated.ContainedAt != nil {
		persistTS = *validated.ContainedAt
	}

	if ps, ok := store.(purpleStateStore); ok {
		var rec *domain.MTTDRecord
		if evt.Kind == engine.PurpleEventTriage {
			rec, err = ps.RecordTriage(ctx, evt.RangeID, evt.TaskID, evt.Analyst, evt.Notes, persistTS)
		} else {
			rec, err = ps.RecordContainment(ctx, evt.RangeID, evt.TaskID, evt.Analyst, evt.Action, persistTS)
		}
		if err != nil {
			return engine.PurpleTimelineEntry{}, err
		}
		if rec == nil {
			return engine.PurpleTimelineEntry{}, fmt.Errorf("state: %s returned nil record for range %q task %q", evt.Kind, evt.RangeID, evt.TaskID)
		}

		// Preserve store-persisted timestamps while attaching CLI analyst/notes/action metadata.
		persistedTracker := engine.NewPurpleTracker(engine.WithAllowPreDetectionLifecycle(true))
		persistedTracker.IngestMTTDRecord(*rec)
		entries := persistedTracker.Entries()
		if len(entries) == 0 {
			return engine.PurpleTimelineEntry{}, fmt.Errorf("state: %s returned record with empty task_id for range %q", evt.Kind, evt.RangeID)
		}
		entry := entries[0]
		if evt.Kind == engine.PurpleEventTriage {
			entry.TriageAnalyst = evt.Analyst
			entry.TriageNotes = evt.Notes
		} else {
			entry.ContainmentAnalyst = evt.Analyst
			entry.ContainmentAction = evt.Action
		}
		if entry.SIEMProvider == "" {
			entry.SIEMProvider = evt.Provider
		}
		return entry, nil
	}

	// Fallback path when StatePort does not yet expose RecordTriage/RecordContainment:
	// persist validated TriagedAt/ContainedAt via RecordMTTD.
	updated := *target
	if evt.Kind == engine.PurpleEventTriage {
		updated.TriagedAt = validated.TriagedAt
	} else {
		updated.ContainedAt = validated.ContainedAt
	}
	if err := store.RecordMTTD(ctx, updated); err != nil {
		return engine.PurpleTimelineEntry{}, err
	}
	return validated, nil
}

func renderPurpleScorecardTable(
	cmd *cobra.Command,
	rangeID string,
	sc engine.PurpleScorecard,
	entries []engine.PurpleTimelineEntry,
) error {
	out := cmd.OutOrStdout()
	if _, err := fmt.Fprintf(out, "Purple Team Scorecard - Range: %s\n", rangeID); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(
		out,
		"Detection:   %d/%d (%.1f%%)  MTTD min=%.2fs mean=%.2fs max=%.2fs\n",
		sc.DetectedSteps, sc.TotalSteps, sc.DetectionRatePct,
		sc.MinMTTDSec, sc.MeanMTTDSec, sc.MaxMTTDSec,
	); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(
		out,
		"Triage:      %d/%d (%.1f%%)  MTTT min=%.2fs mean=%.2fs max=%.2fs\n",
		sc.TriagedSteps, sc.TotalSteps, sc.TriageRatePct,
		sc.MinMTTTSec, sc.MeanMTTTSec, sc.MaxMTTTSec,
	); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(
		out,
		"Containment: %d/%d (%.1f%%)  MTTC min=%.2fs mean=%.2fs max=%.2fs  TotalResponse mean=%.2fs\n",
		sc.ContainedSteps, sc.TotalSteps, sc.ContainmentRatePct,
		sc.MinMTTCSec, sc.MeanMTTCSec, sc.MaxMTTCSec, sc.MeanTotalResponseSec,
	); err != nil {
		return err
	}

	if len(entries) == 0 {
		_, err := fmt.Fprintln(out, "\nNo attack execution records found for this range.")
		return err
	}

	if _, err := fmt.Fprintln(out); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "TASK\tMITRE\tTARGET\tDETECTED\tMTTD(s)\tTRIAGED\tMTTT(s)\tCONTAINED\tMTTC(s)"); err != nil {
		return err
	}
	for _, e := range entries {
		mttdStr := "-"
		if e.Detected {
			mttdStr = fmt.Sprintf("%.2f", e.MTTDSec)
		}
		mtttStr := "-"
		if e.Triaged && e.Detected {
			mtttStr = fmt.Sprintf("%.2f", e.MTTTSec)
		}
		mttcStr := "-"
		if e.Contained && e.Detected {
			mttcStr = fmt.Sprintf("%.2f", e.MTTCSec)
		}
		if _, err := fmt.Fprintf(
			tw,
			"%s\t%s\t%s\t%t\t%s\t%t\t%s\t%t\t%s\n",
			e.TaskID, e.MitreID, e.TargetIP, e.Detected, mttdStr, e.Triaged, mtttStr, e.Contained, mttcStr,
		); err != nil {
			return err
		}
	}
	return tw.Flush()
}
