// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/pki"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

func resolveRangeOwnerID(ctx context.Context, store ports.StatePort, rawOwner string) (*domain.UserRecord, error) {
	owner := strings.TrimSpace(rawOwner)
	if owner == "" {
		return nil, fmt.Errorf("owner must not be empty")
	}

	user, err := store.GetUserByUsername(ctx, owner)
	if err != nil {
		if !errors.Is(err, ports.ErrNotFound) {
			return nil, fmt.Errorf("lookup owner %q: %w", owner, err)
		}
		user, err = store.GetUserByID(ctx, owner)
		if err != nil {
			if errors.Is(err, ports.ErrNotFound) {
				return nil, fmt.Errorf("owner %q not found (create the user first via POST /api/v1/auth/tokens)", owner)
			}
			return nil, fmt.Errorf("lookup owner %q: %w", owner, err)
		}
	}

	if user.Disabled {
		return nil, fmt.Errorf("cannot assign disabled user %q (%s) as range owner", user.Username, user.ID)
	}
	return user, nil
}

func newRangeCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "range",
		Short: "Inspect and administer persisted ranges",
	}
	cmd.AddCommand(newRangeSetOwnerCmd(v))
	return cmd
}

func newRangeSetOwnerCmd(v *viper.Viper) *cobra.Command {
	var rangeID string
	var owner string

	cmd := &cobra.Command{
		Use:   "set-owner",
		Short: "Assign an RBAC user as the owner of a range",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, _, closeStore, err := openCLIStateStore(v, nil, nil)
			if err != nil {
				return err
			}
			defer closeStore()

			user, err := resolveRangeOwnerID(cmd.Context(), store, owner)
			if err != nil {
				return err
			}
			updated, err := store.SetRangeOwner(cmd.Context(), strings.TrimSpace(rangeID), user.ID)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Assigned owner %q (%s) to range %q\n",
				user.Username,
				user.ID,
				updated.RangeID,
			)
			return err
		},
	}

	cmd.Flags().StringVar(&rangeID, "range", "", "Target range ID")
	cmd.Flags().StringVar(&owner, "owner", "", "Owner username or user ID")
	_ = cmd.MarkFlagRequired("range")
	_ = cmd.MarkFlagRequired("owner")

	return cmd
}

type rangeStatusSummary struct {
	RangeID     string `json:"range_id"`
	Name        string `json:"name"`
	Status      string `json:"status"`
	OwnerID     string `json:"owner_id,omitempty"`
	VMs         int    `json:"vms"`
	CAStatus    string `json:"ca_status"`
	CAExpiresAt string `json:"ca_expires_at,omitempty"`
}

func newStatusCmd(v *viper.Viper) *cobra.Command {
	var rangeID string
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "status",
		Short: "Show deployed range status and CA certificate expiration",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, _, closeStore, err := openCLIStateStore(v, nil, nil)
			if err != nil {
				return err
			}
			defer closeStore()

			var ranges []ports.RangeState
			if trimmed := strings.TrimSpace(rangeID); trimmed != "" {
				rs, err := store.GetRange(cmd.Context(), trimmed)
				if err != nil {
					return err
				}
				ranges = []ports.RangeState{rs}
			} else {
				ranges, err = store.ListRanges(cmd.Context())
				if err != nil {
					return err
				}
			}

			now := time.Now().UTC()
			summaries := make([]rangeStatusSummary, 0, len(ranges))
			for _, r := range ranges {
				s := rangeStatusSummary{
					RangeID:  r.RangeID,
					Name:     r.Name,
					Status:   r.Status,
					OwnerID:  r.OwnerID,
					VMs:      len(r.Handles),
					CAStatus: "unavailable",
				}
				if sec, secErr := store.GetRangeSecrets(cmd.Context(), r.RangeID); secErr == nil {
					if exp, expErr := pki.ParseCACertExpiry(sec.CACertPEM); expErr == nil {
						s.CAExpiresAt = exp.Format(time.RFC3339)
						if now.Before(exp) {
							s.CAStatus = "valid"
						} else {
							s.CAStatus = "expired"
						}
					}
				}
				summaries = append(summaries, s)
			}

			out := cmd.OutOrStdout()
			if asJSON {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(summaries)
			}
			if len(summaries) == 0 {
				_, err = fmt.Fprintln(out, "No ranges found.")
				return err
			}
			for _, s := range summaries {
				caText := "unavailable"
				if s.CAExpiresAt != "" {
					if exp, err := time.Parse(time.RFC3339, s.CAExpiresAt); err == nil {
						if s.CAStatus == "expired" {
							caText = fmt.Sprintf("EXPIRED at %s", s.CAExpiresAt)
						} else {
							caText = fmt.Sprintf("valid until %s (%s)", s.CAExpiresAt, exp.Sub(now).Round(time.Second))
						}
					}
				}
				if _, err := fmt.Fprintf(out, "%s\tstatus=%s\tvms=%d\tca=%s\n", s.RangeID, s.Status, s.VMs, caText); err != nil {
					return err
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&rangeID, "range", "", "Optional target range ID")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit structured JSON output")
	return cmd
}
