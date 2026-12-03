// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// NewRootCmd builds the root Cobra command with a command-local Viper configuration.
func NewRootCmd(version string) *cobra.Command {
	v := viper.New()
	v.SetEnvPrefix("METEOR")
	v.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))
	v.AutomaticEnv()

	defaultHome := defaultHomeDir()

	rootCmd := &cobra.Command{
		Use:           "meteor",
		Short:         "METEOR - Cyber Range Orchestrator-as-Code",
		Long:          "METEOR deploys isolated KVM/QEMU cyber ranges, runs modular attack chains, and computes automated MTTD scores.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	pf := rootCmd.PersistentFlags()
	pf.String("home-dir", defaultHome, "METEOR home directory for golden images and artifact cache")
	pf.String("state-db", ".meteor.db", "Path to the local SQLite state database")
	pf.String("libvirt-socket", "", "Libvirt Unix socket path (empty auto-detects monolithic or modular sockets)")
	pf.BoolP("verbose", "v", false, "Enable verbose diagnostic output")

	_ = v.BindPFlag("home-dir", pf.Lookup("home-dir"))
	_ = v.BindPFlag("state-db", pf.Lookup("state-db"))
	_ = v.BindPFlag("libvirt-socket", pf.Lookup("libvirt-socket"))
	_ = v.BindPFlag("verbose", pf.Lookup("verbose"))

	rootCmd.AddCommand(
		newVersionCmd(version),
		newInitCmd(v),
		newValidateCmd(),
		newImageCmd(v),
		newApplyCmd(v),
		newLoadCmd(v),
		newStopCmd(v),
		newDestroyCmd(v),
		newTUICmd(v),
	)

	return rootCmd
}

func newVersionCmd(version string) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "meteor %s\n", version)
			return err
		},
	}
}

func defaultHomeDir() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ".meteor"
	}
	return filepath.Join(home, ".meteor")
}

func expandHome(p string) string {
	if p == "~" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return home
		}
		return p
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~\\") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}
