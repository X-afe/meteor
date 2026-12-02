// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/hypervisor"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/images"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/config"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/engine"
)

type imageAssetPreparer struct {
	store     *images.Store
	sshPubKey string
}

func (p *imageAssetPreparer) PrepareNodeAssets(
	ctx context.Context,
	rangeID string,
	node domain.Node,
	networks map[string]domain.Network,
) (engine.NodeAssets, error) {
	golden, err := p.store.Resolve(node.Image)
	if err != nil {
		return engine.NodeAssets{}, err
	}

	overlayPath, err := p.store.CreateOverlay(ctx, rangeID, node.ID, golden.Path)
	if err != nil {
		return engine.NodeAssets{}, err
	}

	seedPath := filepath.Join(p.store.SeedISOsDir(rangeID), node.ID+".iso")
	if strings.EqualFold(golden.OS, "windows") || strings.Contains(strings.ToLower(node.Image), "win") {
		if err := images.BuildWindowsUnattendISO(seedPath, node, networks, ""); err != nil {
			return engine.NodeAssets{}, err
		}
	} else {
		if err := images.BuildLinuxCloudInitISO(seedPath, node, networks, p.sshPubKey); err != nil {
			return engine.NodeAssets{}, err
		}
	}

	return engine.NodeAssets{
		OverlayQCOW2:  overlayPath,
		SeedISOPath:   seedPath,
		VirtIOISOPath: p.store.ResolveVirtIOWinISO(),
	}, nil
}

func (p *imageAssetPreparer) CleanupRangeAssets(rangeID string) error {
	return p.store.RemoveRangeArtifacts(rangeID)
}

func openRangeEngine(v *viper.Viper) (*engine.RangeEngine, func(), error) {
	homeDir := expandHome(v.GetString("home-dir"))
	stateDB := expandHome(v.GetString("state-db"))
	sock := strings.TrimSpace(v.GetString("libvirt-socket"))

	store, err := state.OpenSQLite(stateDB)
	if err != nil {
		return nil, nil, err
	}

	hv, err := hypervisor.ConnectLibvirt(sock)
	if err != nil {
		_ = store.Close()
		return nil, nil, err
	}

	imgStore := images.NewStore(homeDir)
	hv.SetVirtIOISOPath(imgStore.ResolveVirtIOWinISO())

	eng := engine.NewRangeEngine(hv, store, &imageAssetPreparer{store: imgStore})
	cleanup := func() {
		_ = hv.Close()
		_ = store.Close()
	}
	return eng, cleanup, nil
}

func newApplyCmd(v *viper.Viper) *cobra.Command {
	var topologyPath string

	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Deploy isolated lab topology, networks, overlays, and VMs",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			topo, err := config.LoadTopology(topologyPath)
			if err != nil {
				return err
			}

			eng, cleanup, err := openRangeEngine(v)
			if err != nil {
				return err
			}
			defer cleanup()

			rs, err := eng.Apply(cmd.Context(), topo)
			if err != nil {
				return err
			}

			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Applied range %q (status=%s, vms=%d)\n",
				rs.RangeID,
				rs.Status,
				len(rs.Handles),
			)
			return err
		},
	}

	cmd.Flags().StringVarP(&topologyPath, "topology", "f", "", "Path to topology.yaml")
	_ = cmd.MarkFlagRequired("topology")

	return cmd
}

func newStopCmd(v *viper.Viper) *cobra.Command {
	var rangeID string

	cmd := &cobra.Command{
		Use:   "stop",
		Short: "Pause/shut down running range VMs cleanly",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			eng, cleanup, err := openRangeEngine(v)
			if err != nil {
				return err
			}
			defer cleanup()

			rs, err := eng.Stop(cmd.Context(), rangeID)
			if err != nil {
				return err
			}

			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Stopped range %q (status=%s, vms=%d)\n",
				rs.RangeID,
				rs.Status,
				len(rs.Handles),
			)
			return err
		},
	}

	cmd.Flags().StringVar(&rangeID, "range", "", "Target range ID")
	_ = cmd.MarkFlagRequired("range")

	return cmd
}

func newDestroyCmd(v *viper.Viper) *cobra.Command {
	var rangeID string

	cmd := &cobra.Command{
		Use:   "destroy",
		Short: "Tear down range VMs, overlays, networks, and persisted state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			eng, cleanup, err := openRangeEngine(v)
			if err != nil {
				return err
			}
			defer cleanup()

			if err := eng.Destroy(cmd.Context(), rangeID); err != nil {
				return err
			}

			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Destroyed range %q\n", rangeID)
			return err
		},
	}

	cmd.Flags().StringVar(&rangeID, "range", "", "Target range ID")
	_ = cmd.MarkFlagRequired("range")

	return cmd
}
