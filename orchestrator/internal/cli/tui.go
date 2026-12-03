// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/tui"
)

func newTUICmd(v *viper.Viper) *cobra.Command {
	var rangeID string

	cmd := &cobra.Command{
		Use:     "tui",
		Aliases: []string{"ui"},
		Short:   "Launch the Bubble Tea v2 command center dashboard",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			stateDB := expandHome(v.GetString("state-db"))
			store, err := state.OpenSQLite(stateDB)
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			if strings.TrimSpace(rangeID) == "" {
				ranges, err := store.ListRanges(cmd.Context())
				if err != nil {
					return err
				}
				if len(ranges) == 1 {
					rangeID = ranges[0].RangeID
				} else {
					return fmt.Errorf("--range is required (found %d ranges in state DB)", len(ranges))
				}
			}

			rs, err := store.GetRange(cmd.Context(), rangeID)
			if err != nil {
				return err
			}
			records, err := store.ListMTTD(cmd.Context(), rangeID)
			if err != nil {
				return err
			}

			model := tui.NewModel(rs, nil, records)
			prog := tea.NewProgram(model, tea.WithContext(cmd.Context()))
			_, err = prog.Run()
			return err
		},
	}

	cmd.Flags().StringVar(&rangeID, "range", "", "Target range ID")
	return cmd
}
