// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/X-afe/meteor/orchestrator/internal/core/config"
)

func newValidateCmd() *cobra.Command {
	var topologyPath string
	var scenarioPath string

	cmd := &cobra.Command{
		Use:   "validate",
		Short: "Validate topology and scenario YAML files against schemas and semantic rules",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if topologyPath == "" && scenarioPath == "" {
				return fmt.Errorf("at least one of --topology (-t) or --scenario (-s) is required")
			}

			if topologyPath != "" {
				topo, err := config.LoadTopology(topologyPath)
				if err != nil {
					return err
				}
				if _, err := fmt.Fprintf(
					cmd.OutOrStdout(),
					"Topology valid: name=%s networks=%d nodes=%d telemetry=%s:%d\n",
					topo.Metadata.Name,
					len(topo.Networks),
					len(topo.Nodes),
					topo.Telemetry.Provider,
					topo.Telemetry.WebhookPort,
				); err != nil {
					return err
				}
			}

			if scenarioPath != "" {
				sc, err := config.LoadScenario(scenarioPath)
				if err != nil {
					return err
				}
				if _, err := fmt.Fprintf(
					cmd.OutOrStdout(),
					"Scenario valid: name=%s selectors=%d steps=%d mttd_window=%ds\n",
					sc.Metadata.Name,
					len(sc.Selectors),
					len(sc.Steps),
					sc.Expectations.MTTDWindowSec,
				); err != nil {
					return err
				}
			}

			return nil
		},
	}

	cmd.Flags().StringVarP(&topologyPath, "topology", "t", "", "Path to topology.yaml")
	cmd.Flags().StringVarP(&scenarioPath, "scenario", "s", "", "Path to scenario.yaml")

	return cmd
}
