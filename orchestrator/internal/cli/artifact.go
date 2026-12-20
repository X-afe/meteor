// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/staging"
)

var defaultSyncAgentArtifacts = []string{
	"meteor-bot-linux-amd64",
	"meteor-bot-windows-amd64.exe",
}

func newArtifactCmd(v *viper.Viper) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "artifact",
		Short: "Manage cached non-secret installers and agent binaries (~/.meteor/cache/artifacts/)",
	}

	cmd.AddCommand(
		newArtifactPutCmd(v),
		newArtifactListCmd(v),
		newArtifactSyncCmd(v),
	)

	return cmd
}

func newArtifactPutCmd(v *viper.Viper) *cobra.Command {
	var name string
	var source string
	var expectedSHA string

	cmd := &cobra.Command{
		Use:   "put",
		Short: "Ingest and SHA-256 verify a non-secret installer or binary into the artifact cache",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			src := strings.TrimSpace(source)
			if src == "" {
				return fmt.Errorf("--source is required")
			}
			resolvedSrc := src
			if !strings.HasPrefix(src, "http://") && !strings.HasPrefix(src, "https://") {
				resolvedSrc = expandHome(src)
			}

			resolvedName := strings.TrimSpace(name)
			if resolvedName == "" {
				resolvedName = defaultArtifactName(src)
			}
			if resolvedName == "" {
				return fmt.Errorf("--name could not be inferred from --source %q", src)
			}

			cache := staging.NewArtifactCache(expandHome(v.GetString("home-dir")))
			art, err := cache.Put(cmd.Context(), resolvedName, resolvedSrc, expectedSHA)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Cached artifact: name=%s size=%d sha256=%s path=%s\n",
				art.Name,
				art.SizeBytes,
				art.SHA256,
				art.Path,
			)
			return err
		},
	}

	cmd.Flags().StringVar(&name, "name", "", "Artifact filename in cache (defaults to basename of --source)")
	cmd.Flags().StringVar(&source, "source", "", "Local file path or HTTP(S) URL to ingest")
	cmd.Flags().StringVar(&expectedSHA, "sha256", "", "Optional expected SHA-256 hex digest for verification")
	_ = cmd.MarkFlagRequired("source")

	return cmd
}

func newArtifactListCmd(v *viper.Viper) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List SHA-256 verified artifacts cached for ephemeral staging",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cache := staging.NewArtifactCache(expandHome(v.GetString("home-dir")))
			arts, err := cache.List()
			if err != nil {
				return err
			}
			if len(arts) == 0 {
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "No artifacts cached in %s\n", cache.Dir())
				return err
			}
			for _, art := range arts {
				if _, err := fmt.Fprintf(
					cmd.OutOrStdout(),
					"%s\tsize=%d\tsha256=%s\tpath=%s\n",
					art.Name,
					art.SizeBytes,
					art.SHA256,
					art.Path,
				); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

func newArtifactSyncCmd(v *viper.Viper) *cobra.Command {
	var fromDir string

	cmd := &cobra.Command{
		Use:   "sync",
		Short: "Ingest built meteor-bot binaries from --from-dir into the artifact cache",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			srcDir := expandHome(strings.TrimSpace(fromDir))
			if srcDir == "" {
				srcDir = "./bin"
			}
			info, err := os.Stat(srcDir)
			if err != nil {
				return fmt.Errorf("artifact sync source dir %q unavailable: %w", srcDir, err)
			}
			if !info.IsDir() {
				return fmt.Errorf("artifact sync --from-dir %q is not a directory", srcDir)
			}

			cache := staging.NewArtifactCache(expandHome(v.GetString("home-dir")))
			synced := 0
			for _, name := range defaultSyncAgentArtifacts {
				candidate := filepath.Join(srcDir, name)
				st, statErr := os.Stat(candidate)
				if statErr != nil || st.IsDir() {
					continue
				}
				art, putErr := cache.Put(cmd.Context(), name, candidate, "")
				if putErr != nil {
					return fmt.Errorf("sync %q from %q: %w", name, candidate, putErr)
				}
				synced++
				if _, err := fmt.Fprintf(
					cmd.OutOrStdout(),
					"Synced artifact: name=%s size=%d sha256=%s path=%s\n",
					art.Name,
					art.SizeBytes,
					art.SHA256,
					art.Path,
				); err != nil {
					return err
				}
			}

			if synced == 0 {
				return fmt.Errorf("no built meteor-bot binaries (%s) found in %q (run `make build-agents` first)", strings.Join(defaultSyncAgentArtifacts, ", "), srcDir)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&fromDir, "from-dir", "./bin", "Directory containing built meteor-bot binaries")

	return cmd
}

func defaultArtifactName(src string) string {
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		parsed, err := url.Parse(src)
		if err != nil {
			return ""
		}
		base := path.Base(parsed.Path)
		if base == "." || base == "/" {
			return ""
		}
		return base
	}
	base := filepath.Base(src)
	if base == "." || base == string(filepath.Separator) {
		return ""
	}
	return base
}
