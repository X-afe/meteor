// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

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
		newImageImportVirtIOCmd(v),
		newImageBuildCmd(v),
		newImageSeedISOCmd(v),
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

func newImageSeedISOCmd(v *viper.Viper) *cobra.Command {
	var topologyPath string
	var nodeID string
	var rangeID string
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
				store := images.NewStore(expandHome(v.GetString("home-dir")))
				if golden, resErr := store.Resolve(targetNode.Image); resErr == nil && strings.TrimSpace(golden.OS) != "" {
					resolvedOS = strings.ToLower(strings.TrimSpace(golden.OS))
				} else if strings.Contains(strings.ToLower(targetNode.Image), "win") {
					resolvedOS = "windows"
				} else {
					resolvedOS = "linux"
				}
			}

			trimmedRangeID := strings.TrimSpace(rangeID)
			switch resolvedOS {
			case "linux":
				if err := images.BuildLinuxCloudInitISOForRange(outPath, trimmedRangeID, *targetNode, networks, sshPubKey); err != nil {
					return err
				}
			case "windows":
				if err := images.BuildWindowsUnattendISOForRange(outPath, trimmedRangeID, *targetNode, networks, adminPassword); err != nil {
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
	cmd.Flags().StringVar(&rangeID, "range", "", "Range ID for deterministic MAC matching (matches meteor apply)")
	cmd.Flags().StringVar(&outPath, "out", "", "Output ISO file path")
	cmd.Flags().StringVar(&osKind, "os", "", "Override guest OS (linux or windows)")
	cmd.Flags().StringVar(&sshPubKey, "ssh-pubkey", "", "SSH public key for Linux cloud-init user")
	cmd.Flags().StringVar(&adminPassword, "admin-password", "", "Administrator password for Windows autounattend")
	_ = cmd.MarkFlagRequired("topology")
	_ = cmd.MarkFlagRequired("node")
	_ = cmd.MarkFlagRequired("out")

	return cmd
}

func newImageImportVirtIOCmd(v *viper.Viper) *cobra.Command {
	var source string
	var expectedSHA string

	cmd := &cobra.Command{
		Use:   "import-virtio",
		Short: "Import and SHA-256 verify virtio-win.iso into the golden image cache",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store := images.NewStore(expandHome(v.GetString("home-dir")))
			path, err := store.ImportVirtIOWinISO(cmd.Context(), source, expectedSHA)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Imported virtio-win.iso: path=%s\n", path)
			return err
		},
	}

	cmd.Flags().StringVar(&source, "source", "", "Local path or HTTP(S) URL for virtio-win.iso")
	cmd.Flags().StringVar(&expectedSHA, "sha256", "", "Expected SHA-256 hex digest for verification")
	_ = cmd.MarkFlagRequired("source")
	return cmd
}

func newImageBuildCmd(v *viper.Viper) *cobra.Command {
	buildCmd := &cobra.Command{
		Use:   "build",
		Short: "Build golden base images from installation media",
	}

	var isoPath string
	var name string
	var diskSize string
	var adminPassword string
	var ovmfCode string
	var ovmfVars string
	var enableTPM bool
	var dryRun bool

	win2022Cmd := &cobra.Command{
		Use:   "win2022",
		Short: "Build an unattended Windows Server 2022 QCOW2 golden base image",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := os.Stat(isoPath); err != nil {
				return fmt.Errorf("install ISO %q unavailable: %w", isoPath, err)
			}
			store := images.NewStore(expandHome(v.GetString("home-dir")))
			virtioPath := store.ResolveVirtIOWinISO()
			if virtioPath == "" {
				return fmt.Errorf("virtio-win.iso not found in %s (run `meteor image import-virtio` first)", store.ImagesDir())
			}

			workDir, err := os.MkdirTemp("", "meteor-win2022-*")
			if err != nil {
				return fmt.Errorf("create build temp dir: %w", err)
			}
			defer func() { _ = os.RemoveAll(workDir) }()

			resolvedCode, resolvedVars, ovmfErr := resolveOVMFFirmware(ovmfCode, ovmfVars)
			if ovmfErr != nil {
				if !dryRun || strings.TrimSpace(ovmfCode) != "" || strings.TrimSpace(ovmfVars) != "" {
					return ovmfErr
				}
				resolvedCode = "/usr/share/edk2/x64/OVMF_CODE.4m.fd"
				resolvedVars = "/usr/share/edk2/x64/OVMF_VARS.4m.fd"
			}
			if strings.TrimSpace(resolvedVars) == "" {
				return fmt.Errorf("OVMF_VARS firmware template is required for UEFI build (pass --ovmf-vars or install edk2-ovmf/ovmf)")
			}
			workVars := filepath.Join(workDir, "OVMF_VARS.fd")
			if ovmfErr == nil {
				rawVars, readErr := os.ReadFile(resolvedVars)
				if readErr != nil {
					return fmt.Errorf("read OVMF vars %q: %w", resolvedVars, readErr)
				}
				if writeErr := os.WriteFile(workVars, rawVars, 0o600); writeErr != nil {
					return fmt.Errorf("copy OVMF vars to temp dir: %w", writeErr)
				}
			}

			qcowPath := filepath.Join(workDir, name+".qcow2")
			seedISOPath := filepath.Join(workDir, "unattend.iso")

			winNode := domain.Node{
				ID:    name,
				Image: name,
				VCPU:  2,
				RAMMB: 4096,
			}
			if err := images.BuildWindowsUnattendISOWithOptions(seedISOPath, winNode, map[string]domain.Network{}, images.WindowsUnattendOptions{
				AdminPassword:      adminPassword,
				ShutdownOnComplete: true,
			}); err != nil {
				return err
			}

			if out, err := exec.CommandContext(cmd.Context(), "qemu-img", "create", "-f", "qcow2", qcowPath, diskSize).CombinedOutput(); err != nil {
				return fmt.Errorf("qemu-img create %q: %w: %s", qcowPath, err, strings.TrimSpace(string(out)))
			}

			qemuArgs := []string{
				"-enable-kvm",
				"-machine", "q35,accel=kvm",
				"-cpu", "host",
				"-m", "4096",
				"-smp", "2",
				"-display", "none",
				"-drive", fmt.Sprintf("if=pflash,format=raw,readonly=on,file=%s", resolvedCode),
				"-drive", fmt.Sprintf("if=pflash,format=raw,file=%s", workVars),
				"-drive", fmt.Sprintf("file=%s,if=virtio,format=qcow2", qcowPath),
				"-drive", fmt.Sprintf("file=%s,media=cdrom,readonly=on", isoPath),
				"-drive", fmt.Sprintf("file=%s,media=cdrom,readonly=on", virtioPath),
				"-drive", fmt.Sprintf("file=%s,media=cdrom,readonly=on", seedISOPath),
			}

			if enableTPM {
				tpmSock := filepath.Join(workDir, "swtpm-sock")
				if !dryRun {
					swtpmBin, lookErr := exec.LookPath("swtpm")
					if lookErr != nil {
						return fmt.Errorf("swtpm binary not found for --tpm: %w", lookErr)
					}
					tpmStateDir := filepath.Join(workDir, "tpm")
					if mkErr := os.MkdirAll(tpmStateDir, 0o700); mkErr != nil {
						return fmt.Errorf("create swtpm state dir: %w", mkErr)
					}
					swtpmCmd := exec.CommandContext(
						cmd.Context(),
						swtpmBin, "socket",
						"--tpmstate", "dir="+tpmStateDir,
						"--ctrl", "type=unixio,path="+tpmSock,
						"--tpm2",
					)
					if startErr := swtpmCmd.Start(); startErr != nil {
						return fmt.Errorf("start swtpm emulator: %w", startErr)
					}
					defer func() {
						if swtpmCmd.Process != nil {
							_ = swtpmCmd.Process.Kill()
							_ = swtpmCmd.Wait()
						}
					}()
					deadline := time.Now().Add(3 * time.Second)
					for time.Now().Before(deadline) {
						if _, statErr := os.Stat(tpmSock); statErr == nil {
							break
						}
						time.Sleep(50 * time.Millisecond)
					}
				}
				qemuArgs = append(qemuArgs,
					"-chardev", fmt.Sprintf("socket,id=chrtpm,path=%s", tpmSock),
					"-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
					"-device", "tpm-crb,tpmdev=tpm0",
				)
			}

			if dryRun {
				_, err := fmt.Fprintf(
					cmd.OutOrStdout(),
					"Dry-run Windows Server 2022 build ready: name=%s disk=%s size=%s virtio=%s cmd=qemu-system-x86_64 %s\n",
					name,
					qcowPath,
					diskSize,
					virtioPath,
					strings.Join(qemuArgs, " "),
				)
				return err
			}

			qemuCmd := exec.CommandContext(cmd.Context(), "qemu-system-x86_64", qemuArgs...)
			if out, err := qemuCmd.CombinedOutput(); err != nil {
				return fmt.Errorf("qemu-system-x86_64 unattended install failed: %w: %s", err, strings.TrimSpace(string(out)))
			}

			imported, err := store.Import(cmd.Context(), images.ImportOptions{
				Name:   name,
				OS:     "windows",
				Source: qcowPath,
			})
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Built Windows Server 2022 golden image: name=%s path=%s sha256=%s\n", imported.Name, imported.Path, imported.SHA256)
			return err
		},
	}

	win2022Cmd.Flags().StringVar(&isoPath, "iso", "", "Path to Windows Server 2022 evaluation ISO")
	win2022Cmd.Flags().StringVar(&name, "name", "win2022-base", "Target golden image name")
	win2022Cmd.Flags().StringVar(&diskSize, "disk-size", "40G", "Virtual QCOW2 disk size")
	win2022Cmd.Flags().StringVar(&adminPassword, "admin-password", "", "Administrator password for unattended setup (random if omitted)")
	win2022Cmd.Flags().StringVar(&ovmfCode, "ovmf-code", "", "Path to OVMF_CODE UEFI firmware (auto-detected if omitted)")
	win2022Cmd.Flags().StringVar(&ovmfVars, "ovmf-vars", "", "Path to OVMF_VARS template (auto-detected if omitted)")
	win2022Cmd.Flags().BoolVar(&enableTPM, "tpm", false, "Attach a virtual TPM 2.0 device via swtpm")
	win2022Cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Prepare QCOW2/unattend ISO and print QEMU command without booting installer")
	_ = win2022Cmd.MarkFlagRequired("iso")

	buildCmd.AddCommand(win2022Cmd)
	return buildCmd
}

func resolveOVMFFirmware(explicitCode, explicitVars string) (string, string, error) {
	code := strings.TrimSpace(explicitCode)
	vars := strings.TrimSpace(explicitVars)
	if code != "" {
		if _, err := os.Stat(code); err != nil {
			return "", "", fmt.Errorf("OVMF code firmware %q unavailable: %w", code, err)
		}
		if vars == "" {
			vars = guessOVMFVars(code)
		}
		if vars == "" {
			return "", "", fmt.Errorf("OVMF_VARS firmware template not found for %q (pass --ovmf-vars or install edk2-ovmf/ovmf)", code)
		}
		if _, err := os.Stat(vars); err != nil {
			return "", "", fmt.Errorf("OVMF_VARS firmware %q unavailable: %w", vars, err)
		}
		return code, vars, nil
	}

	candidates := [][2]string{
		{"/usr/share/edk2/x64/OVMF_CODE.4m.fd", "/usr/share/edk2/x64/OVMF_VARS.4m.fd"},
		{"/usr/share/edk2/x64/OVMF_CODE.fd", "/usr/share/edk2/x64/OVMF_VARS.fd"},
		{"/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"},
		{"/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"},
		{"/usr/share/edk2/ovmf/OVMF_CODE.fd", "/usr/share/edk2/ovmf/OVMF_VARS.fd"},
	}

	if vars != "" {
		if _, err := os.Stat(vars); err != nil {
			return "", "", fmt.Errorf("OVMF_VARS firmware %q unavailable: %w", vars, err)
		}
		for _, pair := range candidates {
			if _, err := os.Stat(pair[0]); err == nil {
				return pair[0], vars, nil
			}
		}
		return "", "", fmt.Errorf("OVMF_CODE firmware not found to pair with %q (pass --ovmf-code or install edk2-ovmf/ovmf)", vars)
	}

	foundCodeWithoutVars := ""
	for _, pair := range candidates {
		if _, err := os.Stat(pair[0]); err == nil {
			if _, verr := os.Stat(pair[1]); verr == nil {
				return pair[0], pair[1], nil
			}
			if foundCodeWithoutVars == "" {
				foundCodeWithoutVars = pair[0]
			}
		}
	}
	if foundCodeWithoutVars != "" {
		return "", "", fmt.Errorf("OVMF_VARS firmware template missing for detected %q (install edk2-ovmf/ovmf or pass --ovmf-vars)", foundCodeWithoutVars)
	}
	return "", "", fmt.Errorf("OVMF UEFI firmware not found (install edk2-ovmf/ovmf or pass --ovmf-code/--ovmf-vars)")
}

func guessOVMFVars(codePath string) string {
	cand := strings.Replace(codePath, "OVMF_CODE", "OVMF_VARS", 1)
	if cand != codePath {
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return ""
}
