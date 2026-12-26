// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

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
