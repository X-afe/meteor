// SPDX-License-Identifier: MPL-2.0

package provisioner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

type testSSHServer struct {
	mu          sync.Mutex
	addr        string
	hostSigner  ssh.Signer
	allowedKeys map[string]struct{}
	listener    net.Listener
	closed      bool
	onReboot    func()
}

func generateED25519Keypair(t *testing.T) ([]byte, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("marshal openssh private key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	return pem.EncodeToMemory(block), sshPub
}

func startTestSSHServer(t *testing.T, addr string, hostSigner ssh.Signer, allowed ...ssh.PublicKey) *testSSHServer {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen ssh test server on %q: %v", addr, err)
	}

	srv := &testSSHServer{
		addr:        ln.Addr().String(),
		hostSigner:  hostSigner,
		allowedKeys: make(map[string]struct{}),
		listener:    ln,
	}
	for _, k := range allowed {
		srv.allowedKeys[string(k.Marshal())] = struct{}{}
	}

	go srv.serve()
	return srv
}

func (s *testSSHServer) stop() {
	s.mu.Lock()
	s.closed = true
	ln := s.listener
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

func (s *testSSHServer) serve() {
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			s.mu.Lock()
			_, ok := s.allowedKeys[string(key.Marshal())]
			s.mu.Unlock()
			if !ok {
				return nil, fmt.Errorf("unauthorized key for %s", conn.User())
			}
			return &ssh.Permissions{}, nil
		},
	}
	cfg.AddHostKey(s.hostSigner)

	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn, cfg)
	}
}

func (s *testSSHServer) handleConn(raw net.Conn, cfg *ssh.ServerConfig) {
	defer func() { _ = raw.Close() }()
	_, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)

	for newCh := range chans {
		if newCh.ChannelType() != "session" {
			_ = newCh.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}
		ch, requests, err := newCh.Accept()
		if err != nil {
			continue
		}
		go s.handleSession(ch, requests)
	}
}

func (s *testSSHServer) handleSession(ch ssh.Channel, requests <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	for req := range requests {
		switch req.Type {
		case "exec":
			var payload struct{ Command string }
			_ = ssh.Unmarshal(req.Payload, &payload)
			_ = req.Reply(true, nil)

			var exitStatus uint32
			switch {
			case strings.Contains(payload.Command, "reboot"):
				exitStatus = 0
				if s.onReboot != nil {
					go s.onReboot()
				}
			case payload.Command == "fail-42":
				_, _ = io.WriteString(ch, "out-line\n")
				_, _ = io.WriteString(ch.Stderr(), "err-line\n")
				exitStatus = 42
			default:
				_, _ = io.WriteString(ch, "hello:"+payload.Command)
				exitStatus = 0
			}

			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: exitStatus}))
			return

		case "subsystem":
			var payload struct{ Name string }
			_ = ssh.Unmarshal(req.Payload, &payload)
			if payload.Name != "sftp" {
				_ = req.Reply(false, nil)
				return
			}
			_ = req.Reply(true, nil)
			srv, err := sftp.NewServer(ch)
			if err != nil {
				return
			}
			_ = srv.Serve()
			return

		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func TestSSHAdapterLifecycleExecUploadSwitchAuthAndReboot(t *testing.T) {
	hostPEM, _ := generateED25519Keypair(t)
	hostSigner, err := ssh.ParsePrivateKey(hostPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKey(host): %v", err)
	}

	key1PEM, key1Pub := generateED25519Keypair(t)
	key2PEM, key2Pub := generateED25519Keypair(t)

	srv := startTestSSHServer(t, "127.0.0.1:0", hostSigner, key1Pub)
	defer func() { srv.stop() }()

	host, portStr, err := net.SplitHostPort(srv.addr)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	port, _ := strconv.Atoi(portStr)

	adapter := NewSSHAdapter()
	adapter.pollInterval = 25 * time.Millisecond
	adapter.rebootDropDelay = 50 * time.Millisecond

	target := ports.Target{
		NodeID: "attacker-bot",
		Host:   host,
		Port:   port,
		OS:     "linux",
		Auth: ports.AuthConfig{
			Kind:       ports.AuthSSHKey,
			Username:   "meteor",
			PrivateKey: key1PEM,
		},
	}

	ctx := context.Background()
	if err := adapter.WaitReady(ctx, target, 2*time.Second); err != nil {
		t.Fatalf("WaitReady failed: %v", err)
	}

	resOK, err := adapter.Exec(ctx, target, "uname -a")
	if err != nil {
		t.Fatalf("Exec(uname) failed: %v", err)
	}
	if resOK.ExitCode != 0 || resOK.Stdout != "hello:uname -a" {
		t.Fatalf("unexpected Exec result: %+v", resOK)
	}

	resFail, err := adapter.Exec(ctx, target, "fail-42")
	if err != nil {
		t.Fatalf("Exec(fail-42) should return nil transport error, got %v", err)
	}
	if resFail.ExitCode != 42 || resFail.Stdout != "out-line\n" || resFail.Stderr != "err-line\n" {
		t.Fatalf("unexpected non-zero Exec result: %+v", resFail)
	}

	// Test SFTP Upload + permissions.
	localSrc := filepath.Join(t.TempDir(), "node.key")
	secretData := []byte("PRIVATE-KEY-MATERIAL")
	if err := os.WriteFile(localSrc, secretData, 0o600); err != nil {
		t.Fatalf("write localSrc: %v", err)
	}
	remoteDst := filepath.Join(t.TempDir(), "nested", "certs", "node.key")
	if err := adapter.Upload(ctx, target, localSrc, remoteDst, 0o600); err != nil {
		t.Fatalf("Upload failed: %v", err)
	}
	gotBytes, err := os.ReadFile(remoteDst)
	if err != nil || !bytes.Equal(gotBytes, secretData) {
		t.Fatalf("uploaded content mismatch: got=%q err=%v", string(gotBytes), err)
	}
	info, err := os.Stat(remoteDst)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o err=%v", info.Mode().Perm(), err)
	}

	// Test SwitchAuthContext: rotate server key from key1Pub -> key2Pub.
	srv.mu.Lock()
	srv.allowedKeys = map[string]struct{}{string(key2Pub.Marshal()): {}}
	srv.mu.Unlock()

	if _, err := adapter.Exec(ctx, target, "should-fail"); err == nil {
		t.Fatalf("expected old key1 to fail after rotation")
	}

	if err := adapter.SwitchAuthContext("attacker-bot", ports.AuthConfig{
		Kind:       ports.AuthSSHKey,
		Username:   "meteor",
		PrivateKey: key2PEM,
	}); err != nil {
		t.Fatalf("SwitchAuthContext failed: %v", err)
	}
	resSwitched, err := adapter.Exec(ctx, target, "after-switch")
	if err != nil || resSwitched.Stdout != "hello:after-switch" {
		t.Fatalf("expected Exec after SwitchAuthContext to succeed, got %+v err=%v", resSwitched, err)
	}

	// Test RebootAndWait: stop listener on reboot and restart on the same port.
	var restartedSrv *testSSHServer
	var restartMu sync.Mutex
	srv.onReboot = func() {
		srv.stop()
		time.Sleep(80 * time.Millisecond)
		newSrv := startTestSSHServer(t, srv.addr, hostSigner, key2Pub)
		restartMu.Lock()
		restartedSrv = newSrv
		restartMu.Unlock()
	}

	if err := adapter.RebootAndWait(ctx, target, 3*time.Second); err != nil {
		t.Fatalf("RebootAndWait failed: %v", err)
	}
	restartMu.Lock()
	if restartedSrv != nil {
		restartedSrv.stop()
	}
	restartMu.Unlock()
}

func TestWinRMAdapterAndRouter(t *testing.T) {
	if got := formatWinRMUsername(ports.AuthConfig{Username: "Administrator"}); got != "Administrator" {
		t.Fatalf("workgroup username = %q, want Administrator", got)
	}
	if got := formatWinRMUsername(ports.AuthConfig{Username: "Administrator", Domain: "CORP"}); got != `CORP\Administrator` {
		t.Fatalf("domain username = %q, want CORP\\Administrator", got)
	}
	if got := formatWinRMUsername(ports.AuthConfig{Username: "admin@corp.local", Domain: "CORP"}); got != "admin@corp.local" {
		t.Fatalf("UPN username = %q, want admin@corp.local", got)
	}

	sshAd := NewSSHAdapter()
	winAd := NewWinRMAdapter()
	router := NewRouter(sshAd, winAd)

	if err := router.SwitchAuthContext("target-win01", ports.AuthConfig{
		Kind:     ports.AuthNTLM,
		Username: "Administrator",
		Password: "DomainPassword!",
		Domain:   "CORP",
	}); err != nil {
		t.Fatalf("Router.SwitchAuthContext failed: %v", err)
	}

	winTarget := ports.Target{
		NodeID: "target-win01",
		OS:     "windows",
		Auth:   ports.AuthConfig{Kind: ports.AuthNTLM, Username: "Administrator", Password: "WorkgroupPassword!"},
	}
	eff := winAd.effectiveAuth(winTarget)
	if eff.Domain != "CORP" || eff.Password != "DomainPassword!" {
		t.Fatalf("expected overridden WinRM auth context, got %+v", eff)
	}
	if _, ok := router.adapterFor(winTarget).(*WinRMAdapter); !ok {
		t.Fatalf("expected Router to select WinRMAdapter for windows OS")
	}
	if _, ok := router.adapterFor(ports.Target{NodeID: "bot", OS: "linux"}).(*SSHAdapter); !ok {
		t.Fatalf("expected Router to select SSHAdapter for linux OS")
	}
}
