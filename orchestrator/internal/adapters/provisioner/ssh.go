// SPDX-License-Identifier: MPL-2.0

package provisioner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

var _ ports.ProvisionerPort = (*SSHAdapter)(nil)

// SSHAdapter implements ports.ProvisionerPort for Linux/Unix targets using pure-Go SSH and SFTP.
type SSHAdapter struct {
	mu              sync.RWMutex
	authOverrides   map[string]ports.AuthConfig
	hostKeys        map[string]string
	pollInterval    time.Duration
	rebootDropDelay time.Duration
	hostKeyCallback ssh.HostKeyCallback
}

// NewSSHAdapter creates an SSHAdapter using Trust-On-First-Use (TOFU) host key pinning.
func NewSSHAdapter() *SSHAdapter {
	ad := &SSHAdapter{
		authOverrides:   make(map[string]ports.AuthConfig),
		hostKeys:        make(map[string]string),
		pollInterval:    1 * time.Second,
		rebootDropDelay: 2 * time.Second,
	}
	ad.hostKeyCallback = ad.tofuHostKeyCallback
	return ad
}

// SetHostKeyCallback overrides the SSH host key verification callback.
func (a *SSHAdapter) SetHostKeyCallback(cb ssh.HostKeyCallback) {
	a.mu.Lock()
	a.hostKeyCallback = cb
	a.mu.Unlock()
}

func (a *SSHAdapter) tofuHostKeyCallback(hostname string, _ net.Addr, key ssh.PublicKey) error {
	fp := ssh.FingerprintSHA256(key)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.hostKeys == nil {
		a.hostKeys = make(map[string]string)
	}
	if pinned, ok := a.hostKeys[hostname]; ok {
		if pinned != fp {
			return fmt.Errorf("provisioner: ssh host key mismatch for %q: got %s, pinned %s", hostname, fp, pinned)
		}
		return nil
	}
	a.hostKeys[hostname] = fp
	return nil
}

// SwitchAuthContext updates the credentials used for subsequent operations on targetID.
func (a *SSHAdapter) SwitchAuthContext(targetID string, auth ports.AuthConfig) error {
	if strings.TrimSpace(targetID) == "" {
		return fmt.Errorf("provisioner: targetID must not be empty")
	}
	a.mu.Lock()
	a.authOverrides[targetID] = auth
	a.mu.Unlock()
	return nil
}

func (a *SSHAdapter) effectiveAuth(target ports.Target) ports.AuthConfig {
	a.mu.RLock()
	override, ok := a.authOverrides[target.NodeID]
	a.mu.RUnlock()
	if ok {
		return override
	}
	return target.Auth
}

// WaitReady polls the SSH endpoint until a session can be opened or timeout expires.
func (a *SSHAdapter) WaitReady(ctx context.Context, target ports.Target, timeout time.Duration) error {
	waitCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		waitCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	var lastErr error
	for {
		client, err := a.dialSSH(waitCtx, target)
		if err == nil {
			sess, sessErr := client.NewSession()
			if sessErr == nil {
				_ = sess.Close()
				_ = client.Close()
				return nil
			}
			_ = client.Close()
			lastErr = sessErr
		} else {
			lastErr = err
		}

		select {
		case <-waitCtx.Done():
			return fmt.Errorf("provisioner: ssh target %q (%s) not ready: %w (last error: %v)", target.NodeID, target.Host, waitCtx.Err(), lastErr)
		case <-time.After(a.pollInterval):
		}
	}
}

// Exec executes command over SSH and captures stdout, stderr, and exit code.
func (a *SSHAdapter) Exec(ctx context.Context, target ports.Target, command string) (domain.ExecResult, error) {
	client, err := a.dialSSH(ctx, target)
	if err != nil {
		return domain.ExecResult{}, err
	}
	defer func() { _ = client.Close() }()

	sess, err := client.NewSession()
	if err != nil {
		return domain.ExecResult{}, fmt.Errorf("provisioner: open ssh session on %q: %w", target.NodeID, err)
	}
	defer func() { _ = sess.Close() }()

	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(command)
	}()

	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		return domain.ExecResult{}, fmt.Errorf("provisioner: ssh command on %q canceled: %w", target.NodeID, ctx.Err())
	case runErr := <-done:
		res := domain.ExecResult{
			ExitCode: 0,
			Stdout:   stdout.String(),
			Stderr:   stderr.String(),
		}
		if runErr != nil {
			var exitErr *ssh.ExitError
			if errors.As(runErr, &exitErr) {
				res.ExitCode = exitErr.ExitStatus()
				return res, nil
			}
			return res, fmt.Errorf("provisioner: ssh exec on %q: %w", target.NodeID, runErr)
		}
		return res, nil
	}
}

// Upload transfers localPath to remotePath over SFTP and sets POSIX file permissions.
func (a *SSHAdapter) Upload(ctx context.Context, target ports.Target, localPath string, remotePath string, mode fs.FileMode) error {
	src, err := os.Open(localPath)
	if err != nil {
		return fmt.Errorf("provisioner: open local file %q: %w", localPath, err)
	}
	defer func() { _ = src.Close() }()

	client, err := a.dialSSH(ctx, target)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()

	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		return fmt.Errorf("provisioner: start sftp subsystem on %q: %w", target.NodeID, err)
	}
	defer func() { _ = sftpClient.Close() }()

	remoteDir := path.Dir(remotePath)
	if remoteDir != "" && remoteDir != "." && remoteDir != "/" {
		if err := sftpClient.MkdirAll(remoteDir); err != nil {
			return fmt.Errorf("provisioner: mkdir %q on %q: %w", remoteDir, target.NodeID, err)
		}
	}

	dst, err := sftpClient.OpenFile(remotePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("provisioner: create remote file %q on %q: %w", remotePath, target.NodeID, err)
	}
	// Restrict permissions to 0600 before writing payload bytes to eliminate any umask exposure window.
	if err := dst.Chmod(0o600); err != nil {
		_ = dst.Close()
		return fmt.Errorf("provisioner: chmod 0600 on %q before write: %w", remotePath, err)
	}

	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		return fmt.Errorf("provisioner: upload %q to %q: %w", localPath, remotePath, err)
	}
	if err := dst.Close(); err != nil {
		return fmt.Errorf("provisioner: close remote file %q: %w", remotePath, err)
	}

	if mode != 0 && mode.Perm() != 0o600 {
		if err := sftpClient.Chmod(remotePath, mode); err != nil {
			return fmt.Errorf("provisioner: chmod %o on %q: %w", mode, remotePath, err)
		}
	}
	return nil
}

// RebootAndWait triggers a reboot on the target, waits for transport drop (or boot_id change),
// and polls until SSH becomes ready again.
func (a *SSHAdapter) RebootAndWait(ctx context.Context, target ports.Target, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	prevBootID := ""
	if res, err := a.Exec(ctx, target, "cat /proc/sys/kernel/random/boot_id 2>/dev/null || true"); err == nil && res.ExitCode == 0 {
		prevBootID = strings.TrimSpace(res.Stdout)
	}

	// Ignore transport drops because sshd frequently terminates during reboot.
	_, _ = a.Exec(ctx, target, "sudo reboot || reboot")

	dropWait := a.rebootDropDelay
	if dropWait <= 0 {
		dropWait = 2 * time.Second
	}
	dropDeadline := time.Now().Add(dropWait)
	for time.Now().Before(dropDeadline) {
		if err := ctx.Err(); err != nil {
			return err
		}
		client, err := a.dialSSH(ctx, target)
		if err != nil {
			// Transport dropped cleanly; proceed to WaitReady.
			break
		}
		_ = client.Close()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(a.pollInterval):
		}
	}

	remaining := time.Until(deadline)
	if timeout > 0 && remaining <= 0 {
		return fmt.Errorf("provisioner: reboot timeout expired for %q", target.NodeID)
	}
	if err := a.WaitReady(ctx, target, remaining); err != nil {
		return err
	}

	// Verify Linux boot_id rotated when available (ignores mock/non-procfs outputs).
	if len(prevBootID) == 36 {
		for {
			res, err := a.Exec(ctx, target, "cat /proc/sys/kernel/random/boot_id 2>/dev/null || true")
			if err == nil {
				newBootID := strings.TrimSpace(res.Stdout)
				if newBootID != "" && newBootID != prevBootID {
					return nil
				}
			}
			remaining = time.Until(deadline)
			if timeout > 0 && remaining <= 0 {
				return fmt.Errorf("provisioner: ssh reboot verification timed out for %q (boot_id unchanged)", target.NodeID)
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

func (a *SSHAdapter) dialSSH(ctx context.Context, target ports.Target) (*ssh.Client, error) {
	if strings.TrimSpace(target.Host) == "" {
		return nil, fmt.Errorf("provisioner: target %q host must not be empty", target.NodeID)
	}

	port := target.Port
	if port <= 0 {
		port = 22
	}
	addr := net.JoinHostPort(target.Host, strconv.Itoa(port))

	auth := a.effectiveAuth(target)
	if strings.TrimSpace(auth.Username) == "" {
		return nil, fmt.Errorf("provisioner: ssh username for target %q must not be empty", target.NodeID)
	}

	methods, err := buildSSHAuthMethods(auth)
	if err != nil {
		return nil, fmt.Errorf("provisioner: target %q auth: %w", target.NodeID, err)
	}

	a.mu.RLock()
	cb := a.hostKeyCallback
	a.mu.RUnlock()

	cfg := &ssh.ClientConfig{
		User:            auth.Username,
		Auth:            methods,
		HostKeyCallback: cb,
		Timeout:         5 * time.Second,
	}

	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("provisioner: dial ssh %s: %w", addr, err)
	}

	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("provisioner: ssh handshake %s: %w", addr, err)
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func buildSSHAuthMethods(auth ports.AuthConfig) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if len(auth.PrivateKey) > 0 {
		var signer ssh.Signer
		var err error
		if auth.Password != "" {
			signer, err = ssh.ParsePrivateKey(auth.PrivateKey)
			if err != nil {
				signer, err = ssh.ParsePrivateKeyWithPassphrase(auth.PrivateKey, []byte(auth.Password))
			}
		} else {
			signer, err = ssh.ParsePrivateKey(auth.PrivateKey)
		}
		if err != nil {
			return nil, fmt.Errorf("parse private key: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if auth.Password != "" {
		methods = append(methods, ssh.Password(auth.Password))
	}
	if len(methods) == 0 {
		return nil, fmt.Errorf("no private key or password provided")
	}
	return methods, nil
}
