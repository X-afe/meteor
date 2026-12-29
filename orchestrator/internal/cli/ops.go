// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/hypervisor"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/images"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/pki"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/engine"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type networkByNameDestroyer interface {
	DestroyNetworkByName(ctx context.Context, fullName string) error
}

func newDoctorCmd(v *viper.Viper) *cobra.Command {
	var bundlePath string

	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Run preflight diagnostics on hypervisor, KVM, tools, workspace, and state reconciliation",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			homeDir := expandHome(v.GetString("home-dir"))
			stateDSN := resolveStateDSN(v)
			hvCfg := buildHypervisorConfig(v, homeDir, nil)
			hvType := strings.ToLower(strings.TrimSpace(hvCfg.Type))
			if hvType == "" {
				hvType = hypervisor.ProviderLibvirt
			}

			var reportBuf bytes.Buffer
			hasFailure := false
			checkLine := func(name string, ok bool, detail string) {
				status := "PASS"
				if !ok {
					status = "FAIL"
					hasFailure = true
				}
				line := fmt.Sprintf("[%s] %-22s %s\n", status, name, detail)
				_, _ = fmt.Fprint(out, line)
				reportBuf.WriteString(line)
			}

			if hvType == hypervisor.ProviderLibvirt {
				if kvmFile, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0); err == nil {
					_ = kvmFile.Close()
					checkLine("kvm", true, "/dev/kvm read/write accessible")
				} else {
					checkLine("kvm", false, fmt.Sprintf("/dev/kvm unavailable: %v", err))
				}

				for _, bin := range []string{"qemu-img", "qemu-system-x86_64"} {
					if binPath, err := exec.LookPath(bin); err == nil {
						checkLine(bin, true, binPath)
					} else {
						checkLine(bin, false, err.Error())
					}
				}
			}

			for _, dir := range []string{filepath.Join(homeDir, "images"), filepath.Join(homeDir, "cache", "artifacts")} {
				if info, err := os.Stat(dir); err == nil && info.IsDir() {
					checkLine("workspace", true, dir)
				} else {
					checkLine("workspace", false, fmt.Sprintf("%s missing (run `meteor init`)", dir))
				}
			}

			var store ports.StatePort
			var rangeSummaries []map[string]any
			if state.IsPostgresDSN(stateDSN) {
				opened, _, closeStore, dbErr := openCLIStateStore(v, nil, nil)
				if dbErr != nil {
					checkLine("state-db", false, dbErr.Error())
				} else {
					store = opened
					defer closeStore()
					ranges, _ := store.ListRanges(cmd.Context())
					checkLine("state-db", true, fmt.Sprintf("%s (ranges=%d)", redactStateDSN(stateDSN), len(ranges)))
				}
			} else if _, statErr := os.Stat(stateDSN); os.IsNotExist(statErr) {
				checkLine("state-db", false, fmt.Sprintf("%s missing (run `meteor init`)", stateDSN))
			} else if statErr != nil {
				checkLine("state-db", false, statErr.Error())
			} else {
				opened, _, closeStore, dbErr := openCLIStateStore(v, nil, nil)
				if dbErr != nil {
					checkLine("state-db", false, dbErr.Error())
				} else {
					store = opened
					defer closeStore()
					ranges, _ := store.ListRanges(cmd.Context())
					checkLine("state-db", true, fmt.Sprintf("%s (ranges=%d)", stateDSN, len(ranges)))
				}
			}

			var managedDoms, managedNets []string
			hv, hvErr := hypervisor.NewHypervisor(cmd.Context(), hvCfg)
			if hvErr != nil {
				checkLine(hvType, false, hvErr.Error())
			} else {
				if closer, ok := hv.(io.Closer); ok {
					defer func() { _ = closer.Close() }()
				}
				if inspector, ok := hv.(engine.HypervisorInspector); ok {
					doms, dErr := inspector.ListManagedDomains(cmd.Context())
					nets, nErr := inspector.ListManagedNetworks(cmd.Context())
					if dErr != nil || nErr != nil {
						checkLine(hvType, false, fmt.Sprintf("domainsErr=%v networksErr=%v", dErr, nErr))
					} else {
						for _, d := range doms {
							managedDoms = append(managedDoms, d.Name)
						}
						managedNets = append(managedNets, nets...)
						checkLine(hvType, true, fmt.Sprintf("connected (managed_domains=%d, managed_networks=%d)", len(doms), len(nets)))
					}
				} else {
					checkLine(hvType, true, "connected")
				}

				if store != nil {
					eng := engine.NewRangeEngine(hv, store, &imageAssetPreparer{store: images.NewStore(homeDir)})
					if report, err := eng.Reconcile(cmd.Context()); err == nil {
						detail := fmt.Sprintf("ranges=%d missing_vms=%d missing_nets=%d orphan_vms=%d orphan_nets=%d",
							report.RangesChecked, len(report.MissingDomains), len(report.MissingNetworks), len(report.OrphanDomains), len(report.OrphanNetworks))
						clean := len(report.OrphanDomains) == 0 && len(report.OrphanNetworks) == 0 && len(report.MissingDomains) == 0 && len(report.MissingNetworks) == 0
						checkLine("reconcile", clean, detail)
					} else {
						checkLine("reconcile", false, err.Error())
					}
				}
			}

			if store != nil {
				if latestRanges, listErr := store.ListRanges(cmd.Context()); listErr == nil {
					now := time.Now().UTC()
					for _, r := range latestRanges {
						summary := map[string]any{
							"range_id": r.RangeID,
							"name":     r.Name,
							"status":   r.Status,
							"vms":      len(r.Handles),
							"networks": len(r.Topology.Networks),
						}
						sec, secErr := store.GetRangeSecrets(cmd.Context(), r.RangeID)
						if secErr != nil {
							if errors.Is(secErr, ports.ErrNotFound) {
								summary["ca_status"] = "missing"
								warnLine := fmt.Sprintf("[WARN] %-22s persisted CA secrets missing for range %q\n", "pki:"+r.RangeID, r.RangeID)
								_, _ = fmt.Fprint(out, warnLine)
								reportBuf.WriteString(warnLine)
							} else {
								summary["ca_status"] = "error"
								checkLine("pki:"+r.RangeID, false, secErr.Error())
							}
						} else if exp, expErr := pki.ParseCACertExpiry(sec.CACertPEM); expErr != nil {
							summary["ca_status"] = "invalid"
							checkLine("pki:"+r.RangeID, false, expErr.Error())
						} else {
							summary["ca_expires_at"] = exp.Format(time.RFC3339)
							rem := exp.Sub(now).Round(time.Second)
							if !now.Before(exp) {
								summary["ca_status"] = "expired"
								checkLine("pki:"+r.RangeID, false, fmt.Sprintf("CA expired at %s (run `meteor destroy --range %s`, then `meteor apply --cert-ttl ...`)", exp.Format(time.RFC3339), r.RangeID))
							} else if rem <= 2*time.Hour {
								summary["ca_status"] = "expiring"
								warnLine := fmt.Sprintf("[WARN] %-22s CA expires at %s (%s remaining)\n", "pki:"+r.RangeID, exp.Format(time.RFC3339), rem)
								_, _ = fmt.Fprint(out, warnLine)
								reportBuf.WriteString(warnLine)
							} else {
								summary["ca_status"] = "valid"
								checkLine("pki:"+r.RangeID, true, fmt.Sprintf("CA valid until %s (%s remaining)", exp.Format(time.RFC3339), rem))
							}
						}
						rangeSummaries = append(rangeSummaries, summary)
					}
				}
			}

			if detectUFWEnabled("/etc/ufw/ufw.conf") {
				warnLine := fmt.Sprintf("[WARN] %-22s %s\n", "host-firewall", "UFW is enabled; ensure incoming TCP on meteor management bridges (mbr+) is allowed for ephemeral staging, C2 (50051), and SIEM webhooks (8443) (libvirt nwfilter enforces per-port allowlisting)")
				_, _ = fmt.Fprint(out, warnLine)
				reportBuf.WriteString(warnLine)
			}

			if strings.TrimSpace(bundlePath) != "" {
				if err := writeDoctorBundle(bundlePath, reportBuf.String(), rangeSummaries, managedDoms, managedNets); err != nil {
					return fmt.Errorf("write diagnostic bundle %q: %w", bundlePath, err)
				}
				_, _ = fmt.Fprintf(out, "Diagnostic bundle written to %s\n", bundlePath)
			}

			if hasFailure {
				return fmt.Errorf("doctor checks reported one or more failures")
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&bundlePath, "bundle", "", "Write a sanitized diagnostic .tar.gz bundle to path")
	return cmd
}

func detectUFWEnabled(confPath string) bool {
	data, err := os.ReadFile(confPath)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.EqualFold(trimmed, "ENABLED=yes") {
			return true
		}
	}
	return false
}

func writeDoctorBundle(bundlePath, doctorReport string, ranges []map[string]any, domains, networks []string) error {
	dir := filepath.Dir(bundlePath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(bundlePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	gz := gzip.NewWriter(f)
	defer func() { _ = gz.Close() }()
	tw := tar.NewWriter(gz)
	defer func() { _ = tw.Close() }()

	summaryJSON, _ := json.MarshalIndent(map[string]any{
		"generated_at":     time.Now().UTC().Format(time.RFC3339),
		"os":               runtime.GOOS,
		"arch":             runtime.GOARCH,
		"go_version":       runtime.Version(),
		"ranges":           ranges,
		"managed_domains":  domains,
		"managed_networks": networks,
	}, "", "  ")

	files := map[string][]byte{
		"doctor.txt":   []byte(doctorReport),
		"summary.json": summaryJSON,
	}
	for name, data := range files {
		hdr := &tar.Header{
			Name:    name,
			Mode:    0o600,
			Size:    int64(len(data)),
			ModTime: time.Now().UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
	}
	return nil
}

func newCleanupCmd(v *viper.Viper) *cobra.Command {
	var force bool

	cmd := &cobra.Command{
		Use:   "cleanup",
		Short: "Detect and optionally remove orphaned meteor-* domains and networks",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			homeDir := expandHome(v.GetString("home-dir"))
			stateDSN := resolveStateDSN(v)
			hvCfg := buildHypervisorConfig(v, homeDir, nil)

			hv, err := hypervisor.NewHypervisor(cmd.Context(), hvCfg)
			if err != nil {
				return err
			}
			if closer, ok := hv.(io.Closer); ok {
				defer func() { _ = closer.Close() }()
			}

			var report engine.ReconcileReport
			hasSQLiteMissing := false
			if !state.IsPostgresDSN(stateDSN) {
				if _, statErr := os.Stat(stateDSN); errors.Is(statErr, os.ErrNotExist) {
					hasSQLiteMissing = true
				} else if statErr != nil {
					return statErr
				}
			}

			if hasSQLiteMissing {
				if inspector, ok := hv.(engine.HypervisorInspector); ok {
					doms, dErr := inspector.ListManagedDomains(cmd.Context())
					if dErr != nil {
						return dErr
					}
					nets, nErr := inspector.ListManagedNetworks(cmd.Context())
					if nErr != nil {
						return nErr
					}
					report.OrphanDomains = doms
					report.OrphanNetworks = nets
				}
			} else {
				store, _, closeStore, err := openCLIStateStore(v, nil, nil)
				if err != nil {
					return err
				}
				defer closeStore()

				eng := engine.NewRangeEngine(hv, store, &imageAssetPreparer{store: images.NewStore(homeDir)})
				report, err = eng.Reconcile(cmd.Context())
				if err != nil {
					return err
				}
			}

			out := cmd.OutOrStdout()
			if len(report.OrphanDomains) == 0 && len(report.OrphanNetworks) == 0 {
				_, err = fmt.Fprintf(out, "No orphaned meteor-* domains or networks found.\n")
				return err
			}

			if !force {
				_, _ = fmt.Fprintf(out, "Orphaned resources detected (re-run with --force to destroy):\n")
				for _, d := range report.OrphanDomains {
					_, _ = fmt.Fprintf(out, "  domain: %s (%s)\n", d.Name, d.ID)
				}
				for _, n := range report.OrphanNetworks {
					_, _ = fmt.Fprintf(out, "  network: %s\n", n)
				}
				return nil
			}

			for _, d := range report.OrphanDomains {
				if err := hv.DestroyVM(cmd.Context(), d.ID); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(out, "Destroyed orphan domain %q\n", d.Name)
			}
			for _, n := range report.OrphanNetworks {
				if byName, ok := hv.(networkByNameDestroyer); ok {
					if err := byName.DestroyNetworkByName(cmd.Context(), n); err != nil {
						return err
					}
				} else if err := hv.DestroyNetwork(cmd.Context(), "", n); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(out, "Destroyed orphan network %q\n", n)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&force, "force", false, "Destroy orphaned meteor-* domains and networks")
	return cmd
}
