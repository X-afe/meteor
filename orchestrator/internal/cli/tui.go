// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/c2"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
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

			if !cmd.Flags().Changed("range") && v.IsSet("tui.range") {
				rangeID = v.GetString("tui.range")
			}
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

			var c2Port ports.AgentC2Port
			var telPort ports.TelemetryPort
			sockPath := ipcSocketPath(expandHome(v.GetString("home-dir")), rangeID)
			if c2.ProbeIPC(cmd.Context(), sockPath) {
				ipcCli := c2.NewIPCClient(sockPath)
				c2Port = ipcCli
				telPort = ipcCli.Telemetry()
			}

			model := tui.NewModel(rs, c2Port, records).
				WithContext(cmd.Context()).
				WithState(store).
				WithTelemetry(telPort)
			prog := tea.NewProgram(model, tea.WithContext(cmd.Context()))
			_, err = prog.Run()
			return err
		},
	}

	cmd.Flags().StringVar(&rangeID, "range", "", "Target range ID")
	_ = v.BindPFlag("tui.range", cmd.Flags().Lookup("range"))
	return cmd
}
