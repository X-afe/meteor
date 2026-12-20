// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/images"
)

func newInitCmd(v *viper.Viper) *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Initialize local METEOR workspace and state store",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			homeDir := expandHome(v.GetString("home-dir"))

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

			store, dsn, closeStore, err := openCLIStateStore(v, nil, nil)
			if err != nil {
				return err
			}
			defer closeStore()

			ranges, err := store.ListRanges(cmd.Context())
			if err != nil {
				return err
			}

			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Initialized METEOR workspace: home=%s state_db=%s ranges=%d\n",
				homeDir,
				redactStateDSN(dsn),
				len(ranges),
			)
			return err
		},
	}
}
