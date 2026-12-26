// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/api"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/c2"
)

const (
	defaultIPCBridgePollInterval = 500 * time.Millisecond
	defaultIPCAlertRetryInterval = 2 * time.Second
)

type activeIPCBridge struct {
	c2Client     *c2.IPCClient
	stopC2       func()
	c2Done       <-chan struct{}
	stopAlerts   func()
	alertsDone   <-chan struct{}
	lastAlertTry time.Time
}

// ipcBridgeManager watches <homeDir>/run/*.sock and dynamically attaches live meteor load
// C2 event and SIEM alert streams onto the API server's WebSocket EventHub.
type ipcBridgeManager struct {
	homeDir            string
	srv                *api.Server
	pollInterval       time.Duration
	alertRetryInterval time.Duration
	verboseLog         func(format string, args ...any)

	mu      sync.Mutex
	started bool
	stopped bool
	bridges map[string]*activeIPCBridge
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

func startServeIPCBridge(
	parentCtx context.Context,
	homeDir string,
	srv *api.Server,
	verboseLog func(format string, args ...any),
) *ipcBridgeManager {
	mgr := newIPCBridgeManager(homeDir, srv, defaultIPCBridgePollInterval, defaultIPCAlertRetryInterval, verboseLog)
	mgr.Start(parentCtx)
	return mgr
}

func newIPCBridgeManager(
	homeDir string,
	srv *api.Server,
	pollInterval time.Duration,
	alertRetryInterval time.Duration,
	verboseLog func(format string, args ...any),
) *ipcBridgeManager {
	if pollInterval <= 0 {
		pollInterval = defaultIPCBridgePollInterval
	}
	if alertRetryInterval <= 0 {
		alertRetryInterval = defaultIPCAlertRetryInterval
	}
	if verboseLog == nil {
		verboseLog = func(string, ...any) {}
	}
	return &ipcBridgeManager{
		homeDir:            homeDir,
		srv:                srv,
		pollInterval:       pollInterval,
		alertRetryInterval: alertRetryInterval,
		verboseLog:         verboseLog,
		bridges:            make(map[string]*activeIPCBridge),
	}
}

func (m *ipcBridgeManager) Start(parentCtx context.Context) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	m.mu.Lock()
	if m.started || m.stopped {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(parentCtx)
	m.started = true
	m.cancel = cancel
	m.wg.Add(1)
	m.mu.Unlock()

	go func() {
		defer m.wg.Done()
		defer m.stopAllBridges()

		m.reconcile(ctx)

		ticker := time.NewTicker(m.pollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.reconcile(ctx)
			}
		}
	}()
}

func (m *ipcBridgeManager) Stop() {
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return
	}
	m.stopped = true
	cancel := m.cancel
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	m.wg.Wait()
}

func (m *ipcBridgeManager) stopAllBridges() {
	type bridgeCleanup struct {
		rangeID string
		bridge  *activeIPCBridge
	}

	m.mu.Lock()
	cleanups := make([]bridgeCleanup, 0, len(m.bridges))
	for rangeID, b := range m.bridges {
		cleanups = append(cleanups, bridgeCleanup{rangeID: rangeID, bridge: b})
		delete(m.bridges, rangeID)
	}
	m.mu.Unlock()

	for _, c := range cleanups {
		if c.bridge.stopAlerts != nil {
			c.bridge.stopAlerts()
		}
		if c.bridge.stopC2 != nil {
			c.bridge.stopC2()
		}
		if m.srv != nil {
			m.srv.DetachC2(c.rangeID)
		}
	}
}

func (m *ipcBridgeManager) reconcile(ctx context.Context) {
	if ctx.Err() != nil || m.srv == nil {
		return
	}

	// 1. Prune bridges whose C2 event stream has closed.
	type closedBridge struct {
		rangeID string
		bridge  *activeIPCBridge
	}
	var pruned []closedBridge

	m.mu.Lock()
	for rangeID, b := range m.bridges {
		if isClosed(b.c2Done) {
			pruned = append(pruned, closedBridge{rangeID: rangeID, bridge: b})
			delete(m.bridges, rangeID)
		}
	}
	m.mu.Unlock()

	for _, p := range pruned {
		if p.bridge.stopAlerts != nil {
			p.bridge.stopAlerts()
		}
		if p.bridge.stopC2 != nil {
			p.bridge.stopC2()
		}
		m.srv.DetachC2(p.rangeID)
		m.verboseLog("detached closed IPC event bridge for range %q", p.rangeID)
	}

	// 2. Discover active IPC sockets under <homeDir>/run/*.sock.
	runDir := filepath.Join(m.homeDir, "run")
	entries, err := os.ReadDir(runDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			m.verboseLog("ipc bridge scan %q: %v", runDir, err)
		}
		return
	}

	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sock") {
			continue
		}
		rangeID := strings.TrimSuffix(entry.Name(), ".sock")
		if rangeID == "" {
			continue
		}

		// Check if an active bridge already exists; retry alert stream if it closed.
		m.mu.Lock()
		existing := m.bridges[rangeID]
		var oldStopAlerts func()
		var retryClient *c2.IPCClient
		shouldRetryAlerts := false
		if existing != nil && isClosed(existing.alertsDone) && time.Since(existing.lastAlertTry) >= m.alertRetryInterval {
			shouldRetryAlerts = true
			oldStopAlerts = existing.stopAlerts
			existing.stopAlerts = nil
			retryClient = existing.c2Client
			existing.lastAlertTry = time.Now()
		}
		m.mu.Unlock()

		if existing != nil {
			if shouldRetryAlerts && retryClient != nil {
				if oldStopAlerts != nil {
					oldStopAlerts()
				}
				if ctx.Err() != nil {
					return
				}
				stopAlerts, alertsDone := m.srv.BridgeTelemetryAlertsWithDone(ctx, rangeID, retryClient.Telemetry())
				m.mu.Lock()
				if m.stopped || m.bridges[rangeID] != existing {
					m.mu.Unlock()
					stopAlerts()
					continue
				}
				existing.stopAlerts = stopAlerts
				existing.alertsDone = alertsDone
				m.mu.Unlock()
			}
			continue
		}

		sockPath := filepath.Join(runDir, entry.Name())
		if !c2.ProbeIPC(ctx, sockPath) {
			continue
		}

		ipcCli := c2.NewIPCClient(sockPath)
		m.mu.Lock()
		if m.stopped || m.bridges[rangeID] != nil || ctx.Err() != nil {
			m.mu.Unlock()
			continue
		}
		m.srv.AttachC2(rangeID, ipcCli)
		stopC2, c2Done := m.srv.BridgeC2EventsWithDone(ctx, rangeID, ipcCli)
		stopAlerts, alertsDone := m.srv.BridgeTelemetryAlertsWithDone(ctx, rangeID, ipcCli.Telemetry())
		m.bridges[rangeID] = &activeIPCBridge{
			c2Client:     ipcCli,
			stopC2:       stopC2,
			c2Done:       c2Done,
			stopAlerts:   stopAlerts,
			alertsDone:   alertsDone,
			lastAlertTry: time.Now(),
		}
		m.mu.Unlock()
		m.verboseLog("attached live IPC event bridge for range %q (%s)", rangeID, sockPath)
	}
}

func isClosed(ch <-chan struct{}) bool {
	if ch == nil {
		return true
	}
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
