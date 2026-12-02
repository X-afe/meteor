// SPDX-License-Identifier: MPL-2.0

package ports

import (
	"context"
	"io/fs"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
)

// AuthKind identifies the transport authentication mechanism for ProvisionerPort.
type AuthKind string

const (
	AuthSSHKey   AuthKind = "ssh_key"
	AuthNTLM     AuthKind = "ntlm"
	AuthKerberos AuthKind = "kerberos"
)

// AuthConfig holds credentials for SSH or WinRM sessions.
type AuthConfig struct {
	Kind       AuthKind
	Username   string
	Password   string
	PrivateKey []byte
	Domain     string
}

// Target identifies a managed node endpoint for provisioning.
type Target struct {
	NodeID string
	Host   string
	Port   int
	OS     string
	Auth   AuthConfig
}

// ProvisionerPort provides zero-dependency host configuration over SSH/SFTP and WinRM.
type ProvisionerPort interface {
	WaitReady(ctx context.Context, target Target, timeout time.Duration) error
	Exec(ctx context.Context, target Target, command string) (domain.ExecResult, error)
	Upload(ctx context.Context, target Target, localPath string, remotePath string, mode fs.FileMode) error
	RebootAndWait(ctx context.Context, target Target, timeout time.Duration) error
	SwitchAuthContext(targetID string, auth AuthConfig) error
}
