// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/images"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
)

func newInitCmd(v *viper.Viper) *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Initialize local METEOR workspace and state store",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			homeDir := expandHome(v.GetString("home-dir"))
			stateDB := expandHome(v.GetString("state-db"))

			dirs := []string{
				filepath.Join(homeDir, "images"),
				filepath.Join(homeDir, "cache", "artifacts"),
			}
			for _, dir := range dirs {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					return fmt.Errorf("create workspace directory %q: %w", dir, err)
				}
			}
			images.EnsureTraversePerm(homeDir)
			images.EnsureTraversePerm(filepath.Join(homeDir, "images"))

			store, err := state.OpenSQLite(stateDB)
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			ranges, err := store.ListRanges(cmd.Context())
			if err != nil {
				return err
			}

			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Initialized METEOR workspace: home=%s state_db=%s ranges=%d\n",
				homeDir,
				stateDB,
				len(ranges),
			)
			return err
		},
	}
}
