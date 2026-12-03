// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/c2"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/pki"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/config"
	"github.com/X-afe/meteor/orchestrator/internal/core/engine"
)

func newLoadCmd(v *viper.Viper) *cobra.Command {
	var scenarioPath string
	var rangeID string
	var c2Listen string
	var timeout time.Duration

	cmd := &cobra.Command{
		Use:   "load",
		Short: "Execute an attack scenario on an active range",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(scenarioPath) == "" {
				return fmt.Errorf("--scenario (-f) is required")
			}
			sc, err := config.LoadScenario(scenarioPath)
			if err != nil {
				return err
			}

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

			rangePKI, err := pki.NewRangePKI(rangeID, 24*time.Hour)
			if err != nil {
				return err
			}
			host, _, _ := net.SplitHostPort(c2Listen)
			var ipAddrs []net.IP
			if parsed := net.ParseIP(host); parsed != nil {
				ipAddrs = append(ipAddrs, parsed)
			}
			srvCert, err := rangePKI.IssueServerCert("meteor-core", []string{"meteor-core", "localhost"}, ipAddrs)
			if err != nil {
				return err
			}
			srvTLS, err := rangePKI.ServerTLSConfig(srvCert)
			if err != nil {
				return err
			}

			c2Srv := c2.NewServer()
			boundAddr, err := c2Srv.Start(c2Listen, srvTLS)
			if err != nil {
				return err
			}
			defer c2Srv.Stop()

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "C2 mTLS listener active on %s for range %q\n", boundAddr, rangeID)

			runCtx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()

			atk := engine.NewAttackEngine(c2Srv, store)
			outcomes, err := atk.RunScenario(runCtx, rangeID, rs.Topology, sc)
			if err != nil {
				return err
			}

			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Completed scenario %q on range %q (%d steps)\n",
				sc.Metadata.Name,
				rangeID,
				len(outcomes),
			)
			return err
		},
	}

	cmd.Flags().StringVarP(&scenarioPath, "scenario", "f", "", "Path to scenario.yaml")
	cmd.Flags().StringVar(&rangeID, "range", "", "Target range ID")
	cmd.Flags().StringVar(&c2Listen, "c2-listen", "127.0.0.1:50051", "mTLS gRPC C2 listen address")
	cmd.Flags().DurationVar(&timeout, "timeout", 5*time.Minute, "Maximum scenario execution timeout")
	_ = cmd.MarkFlagRequired("scenario")

	return cmd
}
