// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/X-afe/meteor/orchestrator/internal/core/config"
)

func newLoadCmd() *cobra.Command {
	var scenarioPath string
	var rangeID string

	cmd := &cobra.Command{
		Use:   "load",
		Short: "Execute an attack scenario on an active range",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if scenarioPath == "" {
				return fmt.Errorf("--scenario (-f) is required")
			}
			sc, err := config.LoadScenario(scenarioPath)
			if err != nil {
				return err
			}
			return fmt.Errorf("load validated scenario %q (%d steps) for range %q, but attack execution requires Phase 4 (meteor-bot)", sc.Metadata.Name, len(sc.Steps), rangeID)
		},
	}

	cmd.Flags().StringVarP(&scenarioPath, "scenario", "f", "", "Path to scenario.yaml")
	cmd.Flags().StringVar(&rangeID, "range", "", "Target range ID")
	_ = cmd.MarkFlagRequired("scenario")

	return cmd
}
