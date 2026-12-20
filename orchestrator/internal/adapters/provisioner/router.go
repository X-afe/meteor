// SPDX-License-Identifier: MPL-2.0

package provisioner

import (
	"context"
	"io/fs"
	"strings"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

var _ ports.ProvisionerPort = (*Router)(nil)

// Router dispatches ProvisionerPort calls to SSHAdapter (Linux) or WinRMAdapter (Windows).
type Router struct {
	ssh   *SSHAdapter
	winrm *WinRMAdapter
}

// NewRouter constructs a Router wrapping SSHAdapter and WinRMAdapter.
func NewRouter(ssh *SSHAdapter, winrm *WinRMAdapter) *Router {
	if ssh == nil {
		ssh = NewSSHAdapter()
	}
	if winrm == nil {
		winrm = NewWinRMAdapter()
	}
	return &Router{ssh: ssh, winrm: winrm}
}

func (r *Router) adapterFor(target ports.Target) ports.ProvisionerPort {
	if strings.EqualFold(strings.TrimSpace(target.OS), "windows") {
		return r.winrm
	}
	return r.ssh
}

// WaitReady delegates readiness polling to the OS-appropriate adapter.
func (r *Router) WaitReady(ctx context.Context, target ports.Target, timeout time.Duration) error {
	return r.adapterFor(target).WaitReady(ctx, target, timeout)
}

// Exec delegates remote command execution to the OS-appropriate adapter.
func (r *Router) Exec(ctx context.Context, target ports.Target, command string) (domain.ExecResult, error) {
	return r.adapterFor(target).Exec(ctx, target, command)
}

// Upload delegates encrypted file transfer to the OS-appropriate adapter.
func (r *Router) Upload(ctx context.Context, target ports.Target, localPath string, remotePath string, mode fs.FileMode) error {
	return r.adapterFor(target).Upload(ctx, target, localPath, remotePath, mode)
}

// RebootAndWait delegates reboot orchestration to the OS-appropriate adapter.
func (r *Router) RebootAndWait(ctx context.Context, target ports.Target, timeout time.Duration) error {
	return r.adapterFor(target).RebootAndWait(ctx, target, timeout)
}

// SwitchAuthContext updates credentials across both SSH and WinRM adapters.
func (r *Router) SwitchAuthContext(targetID string, auth ports.AuthConfig) error {
	if err := r.ssh.SwitchAuthContext(targetID, auth); err != nil {
		return err
	}
	return r.winrm.SwitchAuthContext(targetID, auth)
}

// SetPostRebootAuth stages Windows credentials to promote after the next reboot drop.
func (r *Router) SetPostRebootAuth(targetID string, auth ports.AuthConfig) error {
	return r.winrm.SetPostRebootAuth(targetID, auth)
}

// SetKrbConfigPath configures an explicit krb5.conf path on the WinRM adapter.
func (r *Router) SetKrbConfigPath(path string) {
	r.winrm.SetKrbConfigPath(path)
}

// SetKrbKDC configures the Kerberos KDC address for a realm on the WinRM adapter.
func (r *Router) SetKrbKDC(realm, kdcAddr string) {
	r.winrm.SetKrbKDC(realm, kdcAddr)
}

// SetKrbSPN configures an explicit Kerberos SPN override for targetID on the WinRM adapter.
func (r *Router) SetKrbSPN(targetID, spn string) {
	r.winrm.SetKrbSPN(targetID, spn)
}

// Close releases temporary resources owned by the underlying adapters (such as generated krb5.conf files).
func (r *Router) Close() error {
	return r.winrm.Close()
}
