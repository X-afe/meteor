// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

// NewRootCmd builds the root Cobra command with a command-local Viper configuration.
func NewRootCmd(version string) *cobra.Command {
	v := viper.New()
	v.SetEnvPrefix("METEOR")
	v.SetEnvKeyReplacer(strings.NewReplacer("-", "_", ".", "_"))
	v.AutomaticEnv()

	defaultHome := defaultHomeDir()
	v.SetConfigName(".meteor")
	v.SetConfigType("yaml")

	rootCmd := &cobra.Command{
		Use:           "meteor",
		Short:         "METEOR - Cyber Range Orchestrator-as-Code",
		Long:          "METEOR deploys isolated cyber ranges across KVM/QEMU, Proxmox, VMware, and OpenTofu, runs modular attack chains, and computes automated Purple Team MTTD/MTTT/MTTC scorecards.",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if cfgPath := strings.TrimSpace(v.GetString("config")); cfgPath != "" {
				resolved := expandHome(cfgPath)
				v.SetConfigFile(resolved)
				if err := v.ReadInConfig(); err != nil {
					return fmt.Errorf("load meteor config %q: %w", cfgPath, err)
				}
				return nil
			}
			rawHome := strings.TrimSpace(v.GetString("home-dir"))
			homeExplicit := rawHome != "" && (cmd.Flags().Changed("home-dir") || strings.TrimSpace(os.Getenv("METEOR_HOME_DIR")) != "")
			homeDir := expandHome(rawHome)
			if homeDir == "" {
				homeDir = defaultHome
			}
			if homeDir == "" || (!filepath.IsAbs(homeDir) && !homeExplicit) {
				return nil
			}
			v.AddConfigPath(homeDir)
			if err := v.ReadInConfig(); err != nil {
				var notFound viper.ConfigFileNotFoundError
				if !errors.As(err, &notFound) {
					return fmt.Errorf("load meteor config: %w", err)
				}
			}
			return nil
		},
	}

	pf := rootCmd.PersistentFlags()
	pf.String("config", "", "Explicit path to a .meteor.yaml config file (env METEOR_CONFIG; replaces <home-dir>/.meteor.yaml)")
	pf.String("home-dir", defaultHome, "METEOR home directory for golden images and artifact cache")
	pf.String("state-db", ".meteor.db", "Path to the local SQLite state database")
	pf.String("state-dsn", "", "State store DSN (postgres://... or SQLite path; overrides --state-db; env METEOR_STATE_DSN)")
	pf.String("state-key-file", "", "Optional path to 32-byte AES-256-GCM state encryption key (env METEOR_STATE_KEY_FILE)")
	pf.String("hypervisor", "libvirt", "Hypervisor backend (libvirt, proxmox, vmware, opentofu; env METEOR_HYPERVISOR)")
	pf.String("libvirt-socket", "", "Libvirt Unix socket path (empty auto-detects monolithic or modular sockets)")
	pf.BoolP("verbose", "v", false, "Enable verbose diagnostic output")

	_ = v.BindPFlag("config", pf.Lookup("config"))
	_ = v.BindEnv("config", "METEOR_CONFIG")
	_ = v.BindPFlag("home-dir", pf.Lookup("home-dir"))
	_ = v.BindPFlag("state-db", pf.Lookup("state-db"))
	_ = v.BindPFlag("state-dsn", pf.Lookup("state-dsn"))
	_ = v.BindPFlag("state-key-file", pf.Lookup("state-key-file"))
	_ = v.BindPFlag("hypervisor.type", pf.Lookup("hypervisor"))
	_ = v.BindEnv("hypervisor.type", "METEOR_HYPERVISOR", "METEOR_HYPERVISOR_TYPE")
	_ = v.BindPFlag("libvirt-socket", pf.Lookup("libvirt-socket"))
	_ = v.BindPFlag("verbose", pf.Lookup("verbose"))

	rootCmd.AddCommand(
		newVersionCmd(version),
		newInitCmd(v),
		newValidateCmd(),
		newImageCmd(v),
		newArtifactCmd(v),
		newApplyCmd(v),
		newLoadCmd(v),
		newStopCmd(v),
		newDestroyCmd(v),
		newSnapshotCmd(v),
		newDoctorCmd(v),
		newStatusCmd(v),
		newCleanupCmd(v),
		newTUICmd(v),
		newServeCmd(v),
		newRangeCmd(v),
		newFakeInetCmd(v),
		newPurpleCmd(v),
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

func logVerbose(cmd *cobra.Command, v *viper.Viper, format string, args ...any) {
	if v != nil && v.GetBool("verbose") {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "[meteor:verbose] "+format+"\n", args...)
	}
}

func logWarn(cmd *cobra.Command, format string, args ...any) {
	if cmd != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "[meteor:warn] "+format+"\n", args...)
	}
}

func resolveStateDSN(v *viper.Viper, fallbackKeys ...string) string {
	if v != nil {
		if dsn := strings.TrimSpace(v.GetString("state-dsn")); dsn != "" {
			if state.IsPostgresDSN(dsn) {
				return dsn
			}
			return expandHome(dsn)
		}
		for _, k := range fallbackKeys {
			if dsn := strings.TrimSpace(v.GetString(k)); dsn != "" {
				if state.IsPostgresDSN(dsn) {
					return dsn
				}
				return expandHome(dsn)
			}
		}
		if db := strings.TrimSpace(v.GetString("state-db")); db != "" {
			if state.IsPostgresDSN(db) {
				return db
			}
			return expandHome(db)
		}
	}
	return ".meteor.db"
}

func resolveStateKeyFile(v *viper.Viper, fallbackKeys ...string) string {
	if v == nil {
		return ""
	}
	if kp := strings.TrimSpace(v.GetString("state-key-file")); kp != "" {
		return expandHome(kp)
	}
	for _, k := range fallbackKeys {
		if kp := strings.TrimSpace(v.GetString(k)); kp != "" {
			return expandHome(kp)
		}
	}
	return ""
}

func redactStateDSN(dsn string) string {
	if state.IsPostgresDSN(dsn) {
		if info, err := state.ParsePostgresDSN(dsn); err == nil {
			return fmt.Sprintf("postgres://%s:%s/%s", info.Host, info.Port, info.Database)
		}
		return "postgres://<redacted>"
	}
	return dsn
}

func openCLIStateStore(v *viper.Viper, fallbackDSNKeys, fallbackKeyFileKeys []string) (ports.StatePort, string, func(), error) {
	dsn := resolveStateDSN(v, fallbackDSNKeys...)
	keyFile := resolveStateKeyFile(v, fallbackKeyFileKeys...)
	store, err := state.OpenStore(dsn, keyFile)
	if err != nil {
		return nil, "", nil, err
	}
	cleanup := func() {
		if closer, ok := store.(io.Closer); ok {
			_ = closer.Close()
		}
	}
	return store, dsn, cleanup, nil
}
