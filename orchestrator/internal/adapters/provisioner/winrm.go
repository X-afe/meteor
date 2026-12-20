// SPDX-License-Identifier: MPL-2.0

package provisioner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/masterzen/winrm"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

var _ ports.ProvisionerPort = (*WinRMAdapter)(nil)

const winrmUploadRawChunkBytes = 3072

// WinRMAdapter implements ports.ProvisionerPort for Windows targets over pure-Go WinRM (NTLM/Kerberos).
type WinRMAdapter struct {
	mu                 sync.RWMutex
	authOverrides      map[string]ports.AuthConfig
	postRebootAuth     map[string]ports.AuthConfig
	pollInterval       time.Duration
	rebootDropDelay    time.Duration
	useHTTPS           bool
	insecureSkipVerify bool
	caCert             []byte
	krbConfigPath      string
	useBasicInTest     bool
}

// NewWinRMAdapter creates a WinRMAdapter configured for local lab WinRM provisioning.
func NewWinRMAdapter() *WinRMAdapter {
	return &WinRMAdapter{
		authOverrides:      make(map[string]ports.AuthConfig),
		postRebootAuth:     make(map[string]ports.AuthConfig),
		pollInterval:       2 * time.Second,
		rebootDropDelay:    5 * time.Second,
		insecureSkipVerify: true,
	}
}

// SetHTTPS configures HTTPS transport and TLS certificate verification for WinRM.
func (a *WinRMAdapter) SetHTTPS(useHTTPS, insecureSkipVerify bool) {
	a.mu.Lock()
	a.useHTTPS = useHTTPS
	a.insecureSkipVerify = insecureSkipVerify
	a.mu.Unlock()
}

// SetCACert configures a PEM-encoded CA certificate for WinRM HTTPS verification.
func (a *WinRMAdapter) SetCACert(caPEM []byte) {
	a.mu.Lock()
	a.caCert = append([]byte(nil), caPEM...)
	a.mu.Unlock()
}

// SetKrbConfigPath configures a custom krb5.conf path for Kerberos WinRM sessions.
func (a *WinRMAdapter) SetKrbConfigPath(path string) {
	a.mu.Lock()
	a.krbConfigPath = strings.TrimSpace(path)
	a.mu.Unlock()
}

// SwitchAuthContext updates credentials for targetID (for example Workgroup -> AD Domain).
func (a *WinRMAdapter) SwitchAuthContext(targetID string, auth ports.AuthConfig) error {
	if strings.TrimSpace(targetID) == "" {
		return fmt.Errorf("provisioner: targetID must not be empty")
	}
	a.mu.Lock()
	if a.authOverrides == nil {
		a.authOverrides = make(map[string]ports.AuthConfig)
	}
	a.authOverrides[targetID] = auth
	a.mu.Unlock()
	return nil
}

// SetPostRebootAuth stages credentials for targetID to be promoted automatically
// before post-reboot readiness polling (for example Workgroup -> AD Domain after DC promotion).
func (a *WinRMAdapter) SetPostRebootAuth(targetID string, auth ports.AuthConfig) error {
	if strings.TrimSpace(targetID) == "" {
		return fmt.Errorf("provisioner: targetID must not be empty")
	}
	a.mu.Lock()
	if a.postRebootAuth == nil {
		a.postRebootAuth = make(map[string]ports.AuthConfig)
	}
	a.postRebootAuth[targetID] = auth
	a.mu.Unlock()
	return nil
}

func (a *WinRMAdapter) takePostRebootAuth(targetID string) (ports.AuthConfig, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.postRebootAuth == nil {
		return ports.AuthConfig{}, false
	}
	auth, ok := a.postRebootAuth[targetID]
	if ok {
		delete(a.postRebootAuth, targetID)
	}
	return auth, ok
}

func (a *WinRMAdapter) effectiveAuth(target ports.Target) ports.AuthConfig {
	a.mu.RLock()
	override, ok := a.authOverrides[target.NodeID]
	a.mu.RUnlock()
	if ok {
		return override
	}
	return target.Auth
}

// WaitReady polls the WinRM endpoint until a trivial command exits 0 or timeout expires.
func (a *WinRMAdapter) WaitReady(ctx context.Context, target ports.Target, timeout time.Duration) error {
	waitCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		waitCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	var lastErr error
	for {
		res, err := a.Exec(waitCtx, target, "echo meteor-ready")
		if err == nil && res.ExitCode == 0 {
			return nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("exit code %d: %s", res.ExitCode, strings.TrimSpace(res.Stderr))
		}

		select {
		case <-waitCtx.Done():
			return fmt.Errorf("provisioner: winrm target %q (%s) not ready: %w (last error: %v)", target.NodeID, target.Host, waitCtx.Err(), lastErr)
		case <-time.After(a.pollInterval):
		}
	}
}

// Exec executes command over WinRM and captures stdout, stderr, and exit code.
func (a *WinRMAdapter) Exec(ctx context.Context, target ports.Target, command string) (domain.ExecResult, error) {
	client, err := a.newClient(target)
	if err != nil {
		return domain.ExecResult{}, err
	}

	var stdout, stderr bytes.Buffer
	exitCode, runErr := client.RunWithContext(ctx, command, &stdout, &stderr)
	res := domain.ExecResult{
		ExitCode: exitCode,
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
	}
	if runErr != nil {
		return res, fmt.Errorf("provisioner: winrm exec on %q: %w", target.NodeID, runErr)
	}
	return res, nil
}

// Upload transfers localPath to remotePath over WinRM using chunked PowerShell Base64
// staging, verifies the resulting SHA-256 hash, and restricts ACLs for sensitive modes (e.g. 0600).
func (a *WinRMAdapter) Upload(ctx context.Context, target ports.Target, localPath string, remotePath string, mode fs.FileMode) error {
	raw, err := os.ReadFile(localPath)
	if err != nil {
		return fmt.Errorf("provisioner: read local file %q: %w", localPath, err)
	}

	sum := sha256.Sum256(raw)
	expectedSHA := strings.ToUpper(hex.EncodeToString(sum[:]))
	b64Stage := remotePath + ".b64"

	prepCmd := fmt.Sprintf(
		"powershell -NoProfile -Command \"$dir = Split-Path -Parent '%s'; if ($dir) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }; Remove-Item -Force -ErrorAction SilentlyContinue '%s'\"",
		psEscape(remotePath),
		psEscape(b64Stage),
	)
	if res, err := a.Exec(ctx, target, prepCmd); err != nil {
		return fmt.Errorf("provisioner: prepare upload dir for %q: %w", remotePath, err)
	} else if res.ExitCode != 0 {
		return fmt.Errorf("provisioner: prepare upload dir for %q (exit=%d stderr=%q)", remotePath, res.ExitCode, res.Stderr)
	}

	for off := 0; off < len(raw); off += winrmUploadRawChunkBytes {
		end := off + winrmUploadRawChunkBytes
		if end > len(raw) {
			end = len(raw)
		}
		chunkB64 := base64.StdEncoding.EncodeToString(raw[off:end])
		appendCmd := fmt.Sprintf(
			"powershell -NoProfile -Command \"[IO.File]::AppendAllText('%s', '%s')\"",
			psEscape(b64Stage),
			chunkB64,
		)
		if res, err := a.Exec(ctx, target, appendCmd); err != nil {
			return fmt.Errorf("provisioner: upload chunk to %q: %w", remotePath, err)
		} else if res.ExitCode != 0 {
			return fmt.Errorf("provisioner: upload chunk to %q (exit=%d stderr=%q)", remotePath, res.ExitCode, res.Stderr)
		}
	}

	aclCmd := ""
	if mode != 0 && mode.Perm()&0o077 == 0 {
		aclCmd = fmt.Sprintf("; $null = & icacls '%s' /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F'; if ($LASTEXITCODE -ne 0) { throw ('icacls failed with exit ' + $LASTEXITCODE) }", psEscape(remotePath))
	}

	finalizeCmd := fmt.Sprintf(
		"powershell -NoProfile -Command \"$b64 = if (Test-Path '%s') { [IO.File]::ReadAllText('%s') } else { '' }; [IO.File]::WriteAllBytes('%s', [Convert]::FromBase64String($b64)); Remove-Item -Force -ErrorAction SilentlyContinue '%s'; $h = (Get-FileHash -Algorithm SHA256 '%s').Hash.ToUpper(); if ($h -ne '%s') { throw ('SHA256 mismatch: ' + $h) }%s\"",
		psEscape(b64Stage),
		psEscape(b64Stage),
		psEscape(remotePath),
		psEscape(b64Stage),
		psEscape(remotePath),
		expectedSHA,
		aclCmd,
	)
	if res, err := a.Exec(ctx, target, finalizeCmd); err != nil {
		return fmt.Errorf("provisioner: finalize upload %q: %w", remotePath, err)
	} else if res.ExitCode != 0 {
		return fmt.Errorf("provisioner: finalize upload %q (exit=%d stderr=%q)", remotePath, res.ExitCode, res.Stderr)
	}

	return nil
}

// RebootAndWait restarts the Windows host, waits for WinRM disconnect, and polls readiness again.
func (a *WinRMAdapter) RebootAndWait(ctx context.Context, target ports.Target, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	const bootTimeCmd = "powershell -NoProfile -Command \"(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')\""
	prevBootTime := ""
	if res, err := a.Exec(ctx, target, bootTimeCmd); err == nil && res.ExitCode == 0 {
		candidate := strings.TrimSpace(res.Stdout)
		if _, parseErr := time.Parse(time.RFC3339Nano, candidate); parseErr == nil {
			prevBootTime = candidate
		}
	}

	_, _ = a.Exec(ctx, target, "shutdown /r /t 0 /f")

	dropWait := a.rebootDropDelay
	if dropWait <= 0 {
		dropWait = 5 * time.Second
	}
	dropDeadline := time.Now().Add(dropWait)
	for time.Now().Before(dropDeadline) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if res, err := a.Exec(ctx, target, "echo meteor-reboot-check"); err != nil || res.ExitCode != 0 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(a.pollInterval):
		}
	}

	remaining := time.Until(deadline)
	if timeout > 0 && remaining <= 0 {
		return fmt.Errorf("provisioner: winrm reboot timeout expired for %q", target.NodeID)
	}
	if postAuth, ok := a.takePostRebootAuth(target.NodeID); ok {
		if err := a.SwitchAuthContext(target.NodeID, postAuth); err != nil {
			return err
		}
	}
	if err := a.WaitReady(ctx, target, remaining); err != nil {
		return err
	}

	if prevBootTime != "" {
		for {
			if res, err := a.Exec(ctx, target, bootTimeCmd); err == nil && res.ExitCode == 0 {
				cur := strings.TrimSpace(res.Stdout)
				if _, parseErr := time.Parse(time.RFC3339Nano, cur); parseErr == nil && cur != prevBootTime {
					return nil
				}
			}
			remaining = time.Until(deadline)
			if timeout > 0 && remaining <= 0 {
				return fmt.Errorf("provisioner: winrm reboot verification timed out for %q (LastBootUpTime unchanged)", target.NodeID)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(a.pollInterval):
			}
			if err := a.WaitReady(ctx, target, time.Until(deadline)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a *WinRMAdapter) newClient(target ports.Target) (*winrm.Client, error) {
	if strings.TrimSpace(target.Host) == "" {
		return nil, fmt.Errorf("provisioner: winrm target %q host must not be empty", target.NodeID)
	}

	a.mu.RLock()
	useHTTPS := a.useHTTPS
	insecure := a.insecureSkipVerify
	caCert := append([]byte(nil), a.caCert...)
	krbCfg := a.krbConfigPath
	useBasic := a.useBasicInTest
	a.mu.RUnlock()

	port := target.Port
	if port <= 0 {
		if useHTTPS {
			port = 5986
		} else {
			port = 5985
		}
	}

	auth := a.effectiveAuth(target)
	if strings.TrimSpace(auth.Username) == "" {
		return nil, fmt.Errorf("provisioner: winrm username for target %q must not be empty", target.NodeID)
	}
	username := formatWinRMUsername(auth)

	endpoint := winrm.NewEndpoint(target.Host, port, useHTTPS, insecure, caCert, nil, nil, 60*time.Second)
	params := winrm.NewParameters("PT60S", "en-US", 153600)

	proto := "http"
	if useHTTPS {
		proto = "https"
	}

	switch auth.Kind {
	case "", ports.AuthNTLM:
		if !useBasic {
			params.TransportDecorator = func() winrm.Transporter {
				return &winrm.ClientNTLM{}
			}
		}
	case ports.AuthKerberos:
		settings := &winrm.Settings{
			WinRMUsername: username,
			WinRMPassword: auth.Password,
			WinRMHost:     target.Host,
			WinRMPort:     port,
			WinRMProto:    proto,
			WinRMInsecure: insecure,
			KrbRealm:      strings.ToUpper(strings.TrimSpace(auth.Domain)),
			KrbConfig:     krbCfg,
		}
		params.TransportDecorator = func() winrm.Transporter {
			return winrm.NewClientKerberos(settings)
		}
	default:
		return nil, fmt.Errorf("provisioner: unsupported WinRM auth kind %q", auth.Kind)
	}

	client, err := winrm.NewClientWithParameters(endpoint, username, auth.Password, params)
	if err != nil {
		return nil, fmt.Errorf("provisioner: create winrm client for %q: %w", target.NodeID, err)
	}
	return client, nil
}

func formatWinRMUsername(auth ports.AuthConfig) string {
	user := strings.TrimSpace(auth.Username)
	dom := strings.TrimSpace(auth.Domain)
	if dom != "" && !strings.Contains(user, `\`) && !strings.Contains(user, "@") {
		return dom + `\` + user
	}
	return user
}

func psEscape(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}
