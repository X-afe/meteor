// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func newSnapshotCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "snapshot",
		Short: "Create or revert VM snapshots inside a deployed range",
	}

	cmd.AddCommand(
		newSnapshotActionCmd(v, "create", "Create a named libvirt snapshot for a range node"),
		newSnapshotActionCmd(v, "revert", "Revert a range node to a named libvirt snapshot"),
	)
	return cmd
}

func newSnapshotActionCmd(v *viper.Viper, action, shortDesc string) *cobra.Command {
	var rangeID string
	var nodeID string
	var name string

	cmd := &cobra.Command{
		Use:   action,
		Short: shortDesc,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			eng, _, cleanup, err := openRangeEngine(cmd.Context(), v)
			if err != nil {
				return err
			}
			defer cleanup()

			if action == "create" {
				if err := eng.SnapshotCreate(cmd.Context(), rangeID, nodeID, name); err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Created snapshot %q on %s/%s\n", name, rangeID, nodeID)
				return err
			}

			if err := eng.SnapshotRevert(cmd.Context(), rangeID, nodeID, name); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Reverted %s/%s to snapshot %q\n", rangeID, nodeID, name)
			return err
		},
	}

	cmd.Flags().StringVar(&rangeID, "range", "", "Target range ID")
	cmd.Flags().StringVar(&nodeID, "node", "", "Target node ID")
	cmd.Flags().StringVar(&name, "name", "", "Snapshot name")
	_ = cmd.MarkFlagRequired("range")
	_ = cmd.MarkFlagRequired("node")
	_ = cmd.MarkFlagRequired("name")

	return cmd
}
