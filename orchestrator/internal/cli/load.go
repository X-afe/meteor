// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/c2"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/images"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/pki"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/telemetry"
	adaptertui "github.com/X-afe/meteor/orchestrator/internal/adapters/tui"
	"github.com/X-afe/meteor/orchestrator/internal/core/config"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/engine"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

func newLoadCmd(v *viper.Viper) *cobra.Command {
	var scenarioPath string
	var fileAlias string
	var rangeID string
	var c2Listen string
	var webhookListen string
	var webhookTLS bool
	var timeout time.Duration
	var mttdGrace time.Duration
	var launchTUI bool

	cmd := &cobra.Command{
		Use:   "load",
		Short: "Execute an attack scenario on an active range with live C2, telemetry, and MTTD correlation",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path := strings.TrimSpace(scenarioPath)
			if path == "" {
				path = strings.TrimSpace(fileAlias)
			}
			if path == "" {
				return fmt.Errorf("--scenario (-s) is required")
			}

			sc, err := config.LoadScenario(path)
			if err != nil {
				return err
			}

			stateDB := expandHome(v.GetString("state-db"))
			store, err := state.OpenSQLite(stateDB)
			if err != nil {
				return err
			}
			defer func() { _ = store.Close() }()

			if !cmd.Flags().Changed("range") && v.IsSet("load.range") {
				rangeID = v.GetString("load.range")
			}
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
			if rs.Status == "degraded" || rs.Status == "stopped" {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Warning: range %q status is %q (run `meteor doctor` to inspect VM state)\n", rangeID, rs.Status)
			}

			mgmtIP := managementBridgeIP(rs.Topology)
			if !cmd.Flags().Changed("c2-listen") {
				if v.IsSet("load.c2-listen") && strings.TrimSpace(v.GetString("load.c2-listen")) != "" {
					c2Listen = v.GetString("load.c2-listen")
				} else if mgmtIP != "" {
					c2Listen = net.JoinHostPort(mgmtIP, "50051")
				}
			}
			if !cmd.Flags().Changed("webhook-listen") {
				if v.IsSet("load.webhook-listen") && strings.TrimSpace(v.GetString("load.webhook-listen")) != "" {
					webhookListen = v.GetString("load.webhook-listen")
				} else {
					whHost := "127.0.0.1"
					if mgmtIP != "" {
						whHost = mgmtIP
					}
					whPort := rs.Topology.Telemetry.WebhookPort
					if whPort <= 0 {
						whPort = 8443
					}
					webhookListen = fmt.Sprintf("%s:%d", whHost, whPort)
				}
			}

			rangePKI, secrets, err := loadRangePKI(cmd.Context(), store, rangeID)
			if err != nil {
				return err
			}

			c2Host, _, _ := net.SplitHostPort(c2Listen)
			var c2IPs []net.IP
			if parsed := net.ParseIP(c2Host); parsed != nil {
				c2IPs = append(c2IPs, parsed)
			}
			srvCert, err := rangePKI.IssueServerCert("meteor-core", []string{"meteor-core", "localhost"}, c2IPs)
			if err != nil {
				return err
			}
			srvTLS, err := rangePKI.ServerTLSConfig(srvCert)
			if err != nil {
				return err
			}

			c2Srv := c2.NewServer()
			boundC2, err := c2Srv.Start(c2Listen, srvTLS)
			if err != nil {
				return err
			}
			defer c2Srv.Stop()

			var ipcSrv *c2.IPCServer
			ipcSock := ipcSocketPath(expandHome(v.GetString("home-dir")), rangeID)
			if srv, ipcErr := c2.StartIPCServer(ipcSock, c2Srv); ipcErr == nil {
				ipcSrv = srv
				defer func() { _ = ipcSrv.Close() }()
			} else {
				logVerbose(cmd, v, "warning: failed to start TUI IPC socket %q: %v", ipcSock, ipcErr)
			}

			whListener := telemetry.NewWebhookListener()
			if ipcSrv != nil {
				ipcSrv.AttachTelemetry(whListener)
			}
			provider := strings.ToLower(strings.TrimSpace(rs.Topology.Telemetry.Provider))
			if provider == "" {
				provider = "wazuh"
			}
			normalizer, err := telemetry.NewNormalizer(provider)
			if err != nil {
				return err
			}
			if err := whListener.RegisterAdapter(provider, normalizer); err != nil {
				return err
			}
			if secrets.WebhookToken != "" {
				whListener.SetBearerToken(secrets.WebhookToken)
				whListener.SetRequireAuth(true)
			}

			useWebhookTLS := resolveWebhookTLS(rs.Topology, webhookTLS)
			if useWebhookTLS {
				whHost, _, _ := net.SplitHostPort(webhookListen)
				var whIPs []net.IP
				if parsed := net.ParseIP(whHost); parsed != nil {
					whIPs = append(whIPs, parsed)
				}
				whCert, err := rangePKI.IssueServerCert("meteor-webhook", []string{"meteor-webhook", "meteor-core", "localhost"}, whIPs)
				if err != nil {
					return err
				}
				whTLS, err := rangePKI.WebhookTLSConfig(whCert)
				if err != nil {
					return err
				}
				if err := whListener.SetTLSConfig(whTLS); err != nil {
					return err
				}
			}

			runCtx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			stopHeartbeats := engine.StartHeartbeatRecorder(runCtx, c2Srv, store, rangeID)
			defer stopHeartbeats()

			whErrCh := make(chan error, 1)
			go func() {
				whErrCh <- whListener.StartListener(runCtx, webhookListen)
			}()

			type addrResult struct {
				addr string
				err  error
			}
			addrCh := make(chan addrResult, 1)
			go func() {
				addr, addrErr := whListener.Addr(runCtx)
				addrCh <- addrResult{addr: addr, err: addrErr}
			}()

			var boundWH string
			select {
			case err := <-whErrCh:
				return fmt.Errorf("start webhook listener: %w", err)
			case res := <-addrCh:
				if res.err != nil {
					return fmt.Errorf("start webhook listener: %w", res.err)
				}
				boundWH = res.addr
			}

			imgStore := images.NewStore(expandHome(v.GetString("home-dir")))
			osResolver := func(imageName string) string {
				if golden, resErr := imgStore.Resolve(imageName); resErr == nil {
					return golden.OS
				}
				return ""
			}

			atk := engine.NewAttackEngine(c2Srv, store)
			atk.SetExternalHeartbeatRecorder(true)
			atk.SetImageOSResolver(osResolver)
			atk.SetScenarioDir(filepath.Dir(path))

			corrAlerts, cancelCorrAlerts := whListener.SubscribeAlerts(runCtx)
			defer cancelCorrAlerts()

			correlator := engine.NewMTTDCorrelator(store, rs.Topology, sc.Expectations)
			correlator.SetTaskFilter(atk.HasDispatchedTaskID)
			corrErrCh := make(chan error, 1)
			go func() {
				corrErrCh <- correlator.Run(runCtx, rangeID, corrAlerts, func(rec domain.MTTDRecord) {
					logVerbose(cmd, v, "correlated MTTD match: task=%s mitre=%s", rec.TaskID, rec.MitreTechniqueID)
				})
			}()

			_, _ = fmt.Fprintf(
				cmd.OutOrStdout(),
				"C2 mTLS active on %s | Telemetry %s active on %s (tls=%v) for range %q\n",
				boundC2, provider, boundWH, useWebhookTLS, rangeID,
			)

			atkResCh := make(chan loadAttackResult, 1)
			go func() {
				outcomes, runErr := atk.RunScenario(runCtx, rangeID, rs.Topology, sc)
				atkResCh <- loadAttackResult{outcomes: outcomes, err: runErr}
			}()

			var stepCount int
			if launchTUI {
				initialRecords, _ := store.ListMTTD(runCtx, rangeID)
				dash := adaptertui.NewDashboard(runCtx, rs, c2Srv, whListener, store, initialRecords)
				stepCount, err = runLoadTUI(runCtx, cancel, dash.Run, atkResCh, whErrCh, corrErrCh)
				if err != nil {
					return err
				}
			} else {
				stepCount, err = runLoadHeadless(runCtx, cancel, mttdGrace, atkResCh, whErrCh, corrErrCh)
				if err != nil {
					return err
				}
			}

			records, err := store.ListMTTD(cmd.Context(), rangeID)
			if err != nil {
				return err
			}
			scopedRecords := engine.FilterMTTDRecordsByTaskIDs(records, atk.DispatchedTaskIDs())
			scorecard := engine.ComputeScorecard(scopedRecords)
			if stepCount == 0 {
				stepCount = scorecard.TotalSteps
			}
			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"Completed scenario %q on range %q (%d steps) | Detection: %.0f%% (%d/%d) | Mean MTTD: %s\n",
				sc.Metadata.Name,
				rangeID,
				stepCount,
				scorecard.DetectionRatePct,
				scorecard.DetectedSteps,
				scorecard.TotalSteps,
				scorecard.MeanMTTD.Round(time.Millisecond),
			)
			return err
		},
	}

	cmd.Flags().StringVarP(&scenarioPath, "scenario", "s", "", "Path to scenario.yaml")
	cmd.Flags().StringVarP(&fileAlias, "file", "f", "", "Deprecated alias for --scenario")
	_ = cmd.Flags().MarkHidden("file")
	cmd.Flags().StringVar(&rangeID, "range", "", "Target range ID")
	cmd.Flags().StringVar(&c2Listen, "c2-listen", "127.0.0.1:50051", "mTLS gRPC C2 listen address")
	cmd.Flags().StringVar(&webhookListen, "webhook-listen", "", "SIEM webhook listen address (defaults to <mgmt-bridge>:<webhook_port>)")
	cmd.Flags().BoolVar(&webhookTLS, "webhook-tls", false, "Force TLS 1.3 on the SIEM webhook listener")
	cmd.Flags().DurationVar(&timeout, "timeout", 5*time.Minute, "Maximum scenario execution timeout")
	cmd.Flags().DurationVar(&mttdGrace, "mttd-grace", 5*time.Second, "Grace window after scenario completion for trailing SIEM alerts")
	cmd.Flags().BoolVar(&launchTUI, "tui", false, "Launch live Bubble Tea v2 command center during scenario execution")

	_ = v.BindPFlag("load.range", cmd.Flags().Lookup("range"))
	_ = v.BindPFlag("load.c2-listen", cmd.Flags().Lookup("c2-listen"))
	_ = v.BindPFlag("load.webhook-listen", cmd.Flags().Lookup("webhook-listen"))

	return cmd
}

type loadAttackResult struct {
	outcomes []engine.AttackStepOutcome
	err      error
}

func isContextStopErr(runCtx context.Context, err error) bool {
	if errors.Is(err, context.Canceled) {
		return true
	}
	return errors.Is(err, context.DeadlineExceeded) && runCtx != nil && errors.Is(runCtx.Err(), context.DeadlineExceeded)
}

func runLoadHeadless(
	runCtx context.Context,
	cancelRun context.CancelFunc,
	mttdGrace time.Duration,
	atkResCh <-chan loadAttackResult,
	whErrCh <-chan error,
	corrErrCh <-chan error,
) (int, error) {
	var stepCount int

runLoop:
	for {
		select {
		case res := <-atkResCh:
			if res.err != nil {
				cancelRun()
				_ = drainStreamErrors(runCtx, 2*time.Second, whErrCh, corrErrCh)
				return len(res.outcomes), res.err
			}
			stepCount = len(res.outcomes)
			break runLoop
		case whErr, ok := <-whErrCh:
			whErrCh = nil
			if ok && whErr != nil && !isContextStopErr(runCtx, whErr) {
				cancelRun()
				_ = drainStreamErrors(runCtx, 2*time.Second, nil, corrErrCh)
				return stepCount, fmt.Errorf("webhook listener failed: %w", whErr)
			}
		case corrErr, ok := <-corrErrCh:
			corrErrCh = nil
			if ok && corrErr != nil && !isContextStopErr(runCtx, corrErr) {
				cancelRun()
				_ = drainStreamErrors(runCtx, 2*time.Second, whErrCh, nil)
				return stepCount, fmt.Errorf("mttd correlator failed: %w", corrErr)
			}
		}
	}

	if mttdGrace > 0 {
		timer := time.NewTimer(mttdGrace)
	graceLoop:
		for {
			select {
			case <-runCtx.Done():
				timer.Stop()
				break graceLoop
			case <-timer.C:
				break graceLoop
			case whErr, ok := <-whErrCh:
				whErrCh = nil
				if ok && whErr != nil && !isContextStopErr(runCtx, whErr) {
					timer.Stop()
					cancelRun()
					_ = drainStreamErrors(runCtx, 2*time.Second, nil, corrErrCh)
					return stepCount, fmt.Errorf("webhook listener failed: %w", whErr)
				}
			case corrErr, ok := <-corrErrCh:
				corrErrCh = nil
				if ok && corrErr != nil && !isContextStopErr(runCtx, corrErr) {
					timer.Stop()
					cancelRun()
					_ = drainStreamErrors(runCtx, 2*time.Second, whErrCh, nil)
					return stepCount, fmt.Errorf("mttd correlator failed: %w", corrErr)
				}
			}
		}
	}

	cancelRun()
	if streamErr := drainStreamErrors(runCtx, 2*time.Second, whErrCh, corrErrCh); streamErr != nil {
		return stepCount, streamErr
	}
	return stepCount, nil
}

func runLoadTUI(
	runCtx context.Context,
	cancelRun context.CancelFunc,
	runDash func(context.Context) error,
	atkResCh <-chan loadAttackResult,
	whErrCh <-chan error,
	corrErrCh <-chan error,
) (int, error) {
	tuiCtx, cancelTUI := context.WithCancel(runCtx)
	defer cancelTUI()

	var (
		mu        sync.Mutex
		streamErr error
	)
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		whCh := whErrCh
		corrCh := corrErrCh
		for whCh != nil || corrCh != nil {
			select {
			case whErr, ok := <-whCh:
				whCh = nil
				if ok && whErr != nil && !isContextStopErr(runCtx, whErr) {
					mu.Lock()
					if streamErr == nil {
						streamErr = fmt.Errorf("webhook listener failed: %w", whErr)
					}
					mu.Unlock()
					cancelTUI()
					cancelRun()
				}
			case corrErr, ok := <-corrCh:
				corrCh = nil
				if ok && corrErr != nil && !isContextStopErr(runCtx, corrErr) {
					mu.Lock()
					if streamErr == nil {
						streamErr = fmt.Errorf("mttd correlator failed: %w", corrErr)
					}
					mu.Unlock()
					cancelTUI()
					cancelRun()
				}
			}
		}
	}()

	dashErr := runDash(tuiCtx)
	cancelRun()

	var stepCount int
	var atkErr error
	var atkSucceeded bool
	atkTimer := time.NewTimer(3 * time.Second)
	select {
	case res := <-atkResCh:
		atkTimer.Stop()
		stepCount = len(res.outcomes)
		if res.err == nil {
			atkSucceeded = true
		} else if !errors.Is(res.err, context.Canceled) {
			atkErr = res.err
		}
	case <-atkTimer.C:
	}

	drainTimer := time.NewTimer(3 * time.Second)
	select {
	case <-monitorDone:
		drainTimer.Stop()
	case <-drainTimer.C:
	}

	mu.Lock()
	fatalStreamErr := streamErr
	mu.Unlock()

	if fatalStreamErr != nil {
		return stepCount, fatalStreamErr
	}
	if dashErr != nil && !isContextStopErr(runCtx, dashErr) {
		return stepCount, dashErr
	}
	if atkErr != nil {
		return stepCount, atkErr
	}
	if !atkSucceeded && errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return stepCount, fmt.Errorf("scenario timed out: %w", runCtx.Err())
	}
	return stepCount, nil
}

func drainStreamErrors(runCtx context.Context, timeout time.Duration, whErrCh, corrErrCh <-chan error) error {
	if whErrCh == nil && corrErrCh == nil {
		return nil
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for whErrCh != nil || corrErrCh != nil {
		select {
		case whErr, ok := <-whErrCh:
			whErrCh = nil
			if ok && whErr != nil && !isContextStopErr(runCtx, whErr) {
				return fmt.Errorf("webhook listener failed: %w", whErr)
			}
		case corrErr, ok := <-corrErrCh:
			corrErrCh = nil
			if ok && corrErr != nil && !isContextStopErr(runCtx, corrErr) {
				return fmt.Errorf("mttd correlator failed: %w", corrErr)
			}
		case <-timer.C:
			return nil
		}
	}
	return nil
}

func ipcSocketPath(homeDir, rangeID string) string {
	return filepath.Join(homeDir, "run", rangeID+".sock")
}

func loadRangePKI(ctx context.Context, store ports.StatePort, rangeID string) (*pki.RangePKI, domain.RangeSecrets, error) {
	secrets, err := store.GetRangeSecrets(ctx, rangeID)
	if err != nil {
		return nil, domain.RangeSecrets{}, fmt.Errorf("load range PKI secrets for %q (re-run `meteor apply` first): %w", rangeID, err)
	}
	if len(secrets.CACertPEM) == 0 || len(secrets.CAKeyPEM) == 0 {
		return nil, domain.RangeSecrets{}, fmt.Errorf("persisted CA certificate/key missing for range %q (re-run `meteor apply`)", rangeID)
	}
	loaded, err := pki.LoadRangePKI(rangeID, 24*time.Hour, secrets.CACertPEM, secrets.CAKeyPEM)
	if err != nil {
		return nil, domain.RangeSecrets{}, fmt.Errorf("decode persisted CA for range %q: %w", rangeID, err)
	}
	return loaded, secrets, nil
}
