// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/images"
	"github.com/X-afe/meteor/orchestrator/internal/core/config"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
)

func newImageCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "image",
		Short: "Manage immutable golden base images (~/.meteor/images/) and seed ISOs",
	}

	cmd.AddCommand(
		newImageListCmd(v),
		newImageImportCmd(v),
		newImageSeedISOCmd(),
	)

	return cmd
}

func newImageListCmd(v *viper.Viper) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List cached golden base images",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store := images.NewStore(expandHome(v.GetString("home-dir")))
			imgs, err := store.List()
			if err != nil {
				return err
			}
			if len(imgs) == 0 {
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "No golden images cached in %s\n", store.ImagesDir())
				return err
			}
			for _, img := range imgs {
				if _, err := fmt.Fprintf(
					cmd.OutOrStdout(),
					"%s\tos=%s\tsize=%d\tsha256=%s\tpath=%s\n",
					img.Name,
					img.OS,
					img.SizeBytes,
					img.SHA256,
					img.Path,
				); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

func newImageImportCmd(v *viper.Viper) *cobra.Command {
	var name string
	var osKind string
	var source string
	var expectedSHA string

	cmd := &cobra.Command{
		Use:   "import",
		Short: "Import a QCOW2 golden base image from a local file or HTTP(S) URL",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store := images.NewStore(expandHome(v.GetString("home-dir")))
			img, err := store.Import(cmd.Context(), images.ImportOptions{
				Name:           name,
				OS:             osKind,
				Source:         source,
				ExpectedSHA256: expectedSHA,
			})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Imported golden image: name=%s os=%s size=%d sha256=%s path=%s\n",
				img.Name,
				img.OS,
				img.SizeBytes,
				img.SHA256,
				img.Path,
			)
			return err
		},
	}

	cmd.Flags().StringVar(&name, "name", "", "Golden image identifier (e.g. ubuntu-24.04-base, win2022-base)")
	cmd.Flags().StringVar(&osKind, "os", "", "Guest OS family (linux or windows)")
	cmd.Flags().StringVar(&source, "source", "", "Local QCOW2 path or HTTP(S) URL")
	cmd.Flags().StringVar(&expectedSHA, "sha256", "", "Expected SHA-256 hex digest for verification")
	_ = cmd.MarkFlagRequired("name")
	_ = cmd.MarkFlagRequired("os")
	_ = cmd.MarkFlagRequired("source")

	return cmd
}

func newImageSeedISOCmd() *cobra.Command {
	var topologyPath string
	var nodeID string
	var outPath string
	var osKind string
	var sshPubKey string
	var adminPassword string

	cmd := &cobra.Command{
		Use:   "seed-iso",
		Short: "Generate a NoCloud CIDATA or Windows Server 2022 autounattend seed ISO",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			topo, err := config.LoadTopology(topologyPath)
			if err != nil {
				return err
			}

			networks := make(map[string]domain.Network, len(topo.Networks))
			for _, n := range topo.Networks {
				networks[n.Name] = n
			}

			var targetNode *domain.Node
			for i := range topo.Nodes {
				if topo.Nodes[i].ID == nodeID {
					targetNode = &topo.Nodes[i]
					break
				}
			}
			if targetNode == nil {
				return fmt.Errorf("node %q not found in topology %q", nodeID, topo.Metadata.Name)
			}

			resolvedOS := strings.ToLower(strings.TrimSpace(osKind))
			if resolvedOS == "" {
				if strings.Contains(strings.ToLower(targetNode.Image), "win") {
					resolvedOS = "windows"
				} else {
					resolvedOS = "linux"
				}
			}

			switch resolvedOS {
			case "linux":
				if err := images.BuildLinuxCloudInitISO(outPath, *targetNode, networks, sshPubKey); err != nil {
					return err
				}
			case "windows":
				if err := images.BuildWindowsUnattendISO(outPath, *targetNode, networks, adminPassword); err != nil {
					return err
				}
			default:
				return fmt.Errorf("unsupported --os %q (expected linux or windows)", osKind)
			}

			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Generated seed ISO: node=%s os=%s path=%s\n",
				targetNode.ID,
				resolvedOS,
				outPath,
			)
			return err
		},
	}

	cmd.Flags().StringVarP(&topologyPath, "topology", "t", "", "Path to topology.yaml")
	cmd.Flags().StringVar(&nodeID, "node", "", "Node ID inside topology.yaml")
	cmd.Flags().StringVar(&outPath, "out", "", "Output ISO file path")
	cmd.Flags().StringVar(&osKind, "os", "", "Override guest OS (linux or windows)")
	cmd.Flags().StringVar(&sshPubKey, "ssh-pubkey", "", "SSH public key for Linux cloud-init user")
	cmd.Flags().StringVar(&adminPassword, "admin-password", "", "Administrator password for Windows autounattend")
	_ = cmd.MarkFlagRequired("topology")
	_ = cmd.MarkFlagRequired("node")
	_ = cmd.MarkFlagRequired("out")

	return cmd
}
