// SPDX-License-Identifier: MPL-2.0

package provisioner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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
	remoteCert := filepath.Join(t.TempDir(), "nested", "certs", "ca.crt")
	if err := adapter.Upload(ctx, target, localSrc, remoteCert, 0o644); err != nil {
		t.Fatalf("Upload(0644) failed: %v", err)
	}
	certInfo, err := os.Stat(remoteCert)
	if err != nil || certInfo.Mode().Perm() != 0o644 {
		t.Fatalf("expected 0644 permissions, got %o err=%v", certInfo.Mode().Perm(), err)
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

	// Verify TOFU host key pinning rejects a changed host key on the same endpoint.
	rogueHostPEM, _ := generateED25519Keypair(t)
	rogueHostSigner, _ := ssh.ParsePrivateKey(rogueHostPEM)
	restartMu.Lock()
	if restartedSrv != nil {
		restartedSrv.stop()
	}
	restartMu.Unlock()

	rogueSrv := startTestSSHServer(t, srv.addr, rogueHostSigner, key2Pub)
	defer rogueSrv.stop()
	if _, err := adapter.Exec(ctx, target, "should-reject-host-key"); err == nil || !strings.Contains(err.Error(), "host key mismatch") {
		t.Fatalf("expected TOFU host key mismatch error, got: %v", err)
	}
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

func TestWinRMAdapterExecWaitReadyUploadAndReboot(t *testing.T) {
	var mu sync.Mutex
	var commands []string
	var downUntil time.Time

	mockWinRM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		isDown := time.Now().Before(downUntil)
		mu.Unlock()
		if isDown {
			http.Error(w, "rebooting", http.StatusServiceUnavailable)
			return
		}

		bodyBytes, _ := io.ReadAll(r.Body)
		reqBody := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")

		switch {
		case strings.Contains(reqBody, "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><x:ResourceCreated><a:Address>http://127.0.0.1/wsman</a:Address><a:ReferenceParameters><w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI><w:SelectorSet><w:Selector Name="ShellId">67A74734-DD32-4F10-89DE-49A060483810</w:Selector></w:SelectorSet></a:ReferenceParameters></x:ResourceCreated><rsp:Shell><rsp:ShellId>67A74734-DD32-4F10-89DE-49A060483810</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case strings.Contains(reqBody, "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command"):
			mu.Lock()
			commands = append(commands, reqBody)
			if strings.Contains(reqBody, "shutdown /r") {
				downUntil = time.Now().Add(80 * time.Millisecond)
			}
			mu.Unlock()
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>1A6DEE6B-EC68-4DD6-87E9-030C0048ECC4</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`)
		case strings.Contains(reqBody, "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive"):
			outB64 := base64.StdEncoding.EncodeToString([]byte("winrm-ok"))
			_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="1A6DEE6B-EC68-4DD6-87E9-030C0048ECC4">%s</rsp:Stream><rsp:CommandState CommandId="1A6DEE6B-EC68-4DD6-87E9-030C0048ECC4" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`, outB64)
		default:
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"></s:Envelope>`)
		}
	}))
	defer mockWinRM.Close()

	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(mockWinRM.URL, "http://"))
	port, _ := strconv.Atoi(portStr)

	winAd := NewWinRMAdapter()
	winAd.pollInterval = 20 * time.Millisecond
	winAd.rebootDropDelay = 40 * time.Millisecond
	winAd.useBasicInTest = true
	winAd.SetHTTPS(false, true)
	winAd.SetKrbConfigPath("/etc/krb5.conf")

	target := ports.Target{
		NodeID: "target-win01",
		Host:   host,
		Port:   port,
		OS:     "windows",
		Auth:   ports.AuthConfig{Kind: ports.AuthNTLM, Username: "Administrator", Password: "WinPassword!"},
	}

	ctx := context.Background()
	if err := winAd.WaitReady(ctx, target, 2*time.Second); err != nil {
		t.Fatalf("WinRM WaitReady failed: %v", err)
	}
	res, err := winAd.Exec(ctx, target, "whoami")
	if err != nil || res.ExitCode != 0 || res.Stdout != "winrm-ok" {
		t.Fatalf("WinRM Exec unexpected result: %+v err=%v", res, err)
	}

	localKey := filepath.Join(t.TempDir(), "node.key")
	if err := os.WriteFile(localKey, []byte("KEYDATA"), 0o600); err != nil {
		t.Fatalf("write localKey: %v", err)
	}
	if err := winAd.Upload(ctx, target, localKey, `C:\ProgramData\meteor\node.key`, 0o600); err != nil {
		t.Fatalf("WinRM Upload failed: %v", err)
	}

	mu.Lock()
	joined := strings.Join(commands, "\n")
	mu.Unlock()
	if !strings.Contains(joined, "icacls") || !strings.Contains(joined, "*S-1-5-32-544:F") || !strings.Contains(joined, "$LASTEXITCODE") {
		t.Fatalf("expected WinRM Upload with 0600 mode to apply locale-safe SID icacls restriction and exit code check")
	}

	if err := winAd.RebootAndWait(ctx, target, 2*time.Second); err != nil {
		t.Fatalf("WinRM RebootAndWait failed: %v", err)
	}
}

func TestWinRMAdapterHTTPSAndAuthClients(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		reqBody := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(reqBody, "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><x:ResourceCreated><a:Address>https://127.0.0.1/wsman</a:Address><a:ReferenceParameters><w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI><w:SelectorSet><w:Selector Name="ShellId">67A74734-DD32-4F10-89DE-49A060483810</w:Selector></w:SelectorSet></a:ReferenceParameters></x:ResourceCreated><rsp:Shell><rsp:ShellId>67A74734-DD32-4F10-89DE-49A060483810</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case strings.Contains(reqBody, "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>1A6DEE6B-EC68-4DD6-87E9-030C0048ECC4</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`)
		case strings.Contains(reqBody, "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive"):
			outB64 := base64.StdEncoding.EncodeToString([]byte("https-ok"))
			_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="1A6DEE6B-EC68-4DD6-87E9-030C0048ECC4">%s</rsp:Stream><rsp:CommandState CommandId="1A6DEE6B-EC68-4DD6-87E9-030C0048ECC4" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`, outB64)
		default:
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"></s:Envelope>`)
		}
	}))
	defer tlsSrv.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(tlsSrv.URL, "https://"))
	port, _ := strconv.Atoi(portStr)

	winAd := NewWinRMAdapter()
	winAd.SetHTTPS(true, false)
	winAd.SetCACert(caPEM)
	winAd.mu.Lock()
	winAd.useBasicInTest = true
	winAd.mu.Unlock()

	target := ports.Target{
		NodeID: "win-https",
		Host:   host,
		Port:   port,
		OS:     "windows",
		Auth:   ports.AuthConfig{Kind: ports.AuthNTLM, Username: "Administrator", Password: "Secret"},
	}
	res, err := winAd.Exec(context.Background(), target, "hostname")
	if err != nil || res.Stdout != "https-ok" {
		t.Fatalf("WinRM HTTPS with custom CA failed: res=%+v err=%v", res, err)
	}

	// Verify NTLM and Kerberos client construction paths without panic or race.
	winAd.mu.Lock()
	winAd.useBasicInTest = false
	winAd.mu.Unlock()
	if _, err := winAd.newClient(target); err != nil {
		t.Fatalf("newClient(NTLM): %v", err)
	}
	winAd.SetKrbKDC("corp.local", "10.250.0.10")
	defer func() { _ = winAd.Close() }()
	krbTarget := target
	krbTarget.Auth.Kind = ports.AuthKerberos
	krbTarget.Auth.Domain = "corp.local"
	if _, err := winAd.newClient(krbTarget); err != nil {
		t.Fatalf("newClient(Kerberos): %v", err)
	}
}

func TestWinRMAdapterSetPostRebootAuthSwitchesBeforeWaitReady(t *testing.T) {
	var mu sync.Mutex
	var rebooted bool
	var downUntil time.Time
	var lastCommand string
	var authUsers []string

	mockDC := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _, hasBasic := r.BasicAuth()
		mu.Lock()
		isDown := time.Now().Before(downUntil)
		isRebooted := rebooted
		if hasBasic {
			authUsers = append(authUsers, user)
		}
		mu.Unlock()

		if isDown {
			http.Error(w, "rebooting", http.StatusServiceUnavailable)
			return
		}
		if !isRebooted {
			if user != "Administrator" {
				http.Error(w, "workgroup auth required before promotion", http.StatusUnauthorized)
				return
			}
		} else if user != `corp.local\Administrator` {
			http.Error(w, "domain auth required on promoted DC", http.StatusUnauthorized)
			return
		}

		bodyBytes, _ := io.ReadAll(r.Body)
		reqBody := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")

		switch {
		case strings.Contains(reqBody, "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"):
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header><s:Body><x:ResourceCreated><a:Address>http://127.0.0.1/wsman</a:Address><a:ReferenceParameters><w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI><w:SelectorSet><w:Selector Name="ShellId">67A74734-DD32-4F10-89DE-49A060483810</w:Selector></w:SelectorSet></a:ReferenceParameters></x:ResourceCreated><rsp:Shell><rsp:ShellId>67A74734-DD32-4F10-89DE-49A060483810</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case strings.Contains(reqBody, "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command"):
			mu.Lock()
			lastCommand = reqBody
			if strings.Contains(reqBody, "shutdown /r") {
				rebooted = true
				downUntil = time.Now().Add(60 * time.Millisecond)
			}
			mu.Unlock()
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action></s:Header><s:Body><rsp:CommandResponse><rsp:CommandId>1A6DEE6B-EC68-4DD6-87E9-030C0048ECC4</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`)
		case strings.Contains(reqBody, "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive"):
			mu.Lock()
			cmdSnapshot := lastCommand
			afterReboot := rebooted
			mu.Unlock()
			outText := "winrm-ok"
			if strings.Contains(cmdSnapshot, "LastBootUpTime") {
				if afterReboot {
					outText = "2026-12-03T12:05:00Z"
				} else {
					outText = "2026-12-03T12:00:00Z"
				}
			}
			outB64 := base64.StdEncoding.EncodeToString([]byte(outText))
			_, _ = fmt.Fprintf(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action></s:Header><s:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="1A6DEE6B-EC68-4DD6-87E9-030C0048ECC4">%s</rsp:Stream><rsp:CommandState CommandId="1A6DEE6B-EC68-4DD6-87E9-030C0048ECC4" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`, outB64)
		default:
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"></s:Envelope>`)
		}
	}))
	defer mockDC.Close()

	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(mockDC.URL, "http://"))
	port, _ := strconv.Atoi(portStr)

	winAd := NewWinRMAdapter()
	winAd.pollInterval = 20 * time.Millisecond
	winAd.rebootDropDelay = 40 * time.Millisecond
	winAd.useBasicInTest = true
	winAd.SetHTTPS(false, true)
	router := NewRouter(nil, winAd)

	target := ports.Target{
		NodeID: "ad-dc01",
		Host:   host,
		Port:   port,
		OS:     "windows",
		Auth:   ports.AuthConfig{Kind: ports.AuthNTLM, Username: "Administrator", Password: "WinPassword!"},
	}

	if err := router.SetPostRebootAuth("ad-dc01", ports.AuthConfig{
		Kind:     ports.AuthNTLM,
		Username: "Administrator",
		Password: "WinPassword!",
		Domain:   "corp.local",
	}); err != nil {
		t.Fatalf("SetPostRebootAuth failed: %v", err)
	}

	if err := router.RebootAndWait(context.Background(), target, 3*time.Second); err != nil {
		t.Fatalf("RebootAndWait with SetPostRebootAuth failed: %v", err)
	}

	mu.Lock()
	users := append([]string(nil), authUsers...)
	mu.Unlock()
	var sawWorkgroup, sawDomain bool
	for _, u := range users {
		if u == "Administrator" {
			sawWorkgroup = true
		}
		if u == `corp.local\Administrator` {
			sawDomain = true
		}
	}
	if !sawWorkgroup || !sawDomain {
		t.Fatalf("expected both workgroup and domain auth transitions, saw users=%v", users)
	}
}

func TestWinRMAdapterNTLMWireAuthHeader(t *testing.T) {
	var mu sync.Mutex
	var authHeaders []string

	mockWinRM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr := r.Header.Get("Authorization")
		mu.Lock()
		authHeaders = append(authHeaders, hdr)
		mu.Unlock()
		if hdr == "" {
			w.Header().Set("WWW-Authenticate", "NTLM")
			http.Error(w, "ntlm auth required", http.StatusUnauthorized)
			return
		}
		// Reject after capturing the real NTLM Type 1 Negotiate wire header.
		http.Error(w, "challenge stopped in unit test", http.StatusUnauthorized)
	}))
	defer mockWinRM.Close()

	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(mockWinRM.URL, "http://"))
	port, _ := strconv.Atoi(portStr)

	winAd := NewWinRMAdapter()
	winAd.SetHTTPS(false, true)
	// Keep useBasicInTest=false to exercise real winrm.ClientNTLM wire transport.

	target := ports.Target{
		NodeID: "target-win01",
		Host:   host,
		Port:   port,
		OS:     "windows",
		Auth: ports.AuthConfig{
			Kind:     ports.AuthNTLM,
			Username: "Administrator",
			Password: "WinPassword!",
			Domain:   "CORP",
		},
	}

	_, _ = winAd.Exec(context.Background(), target, "whoami")

	mu.Lock()
	headers := append([]string(nil), authHeaders...)
	mu.Unlock()

	var sawNTLMNegotiate bool
	for _, h := range headers {
		if strings.HasPrefix(h, "Basic ") {
			t.Fatalf("NTLM transport must never send Basic auth header, saw %q", h)
		}
		var b64 string
		switch {
		case strings.HasPrefix(h, "NTLM "):
			b64 = strings.TrimSpace(strings.TrimPrefix(h, "NTLM "))
		case strings.HasPrefix(h, "Negotiate "):
			b64 = strings.TrimSpace(strings.TrimPrefix(h, "Negotiate "))
		default:
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		// Verify NTLMSSP signature ("NTLMSSP\x00") and Type 1 Negotiate message type (LE uint32 = 1).
		if err == nil && len(raw) >= 12 && string(raw[:8]) == "NTLMSSP\x00" && raw[8] == 1 && raw[9] == 0 && raw[10] == 0 && raw[11] == 0 {
			sawNTLMNegotiate = true
			break
		}
	}
	if !sawNTLMNegotiate {
		t.Fatalf("expected wire NTLM/Negotiate header with NTLMSSP Type 1 token, saw headers=%v", headers)
	}
}

func TestWinRMAdapterKerberosSettingsKrb5ConfAndWireKDC(t *testing.T) {
	// Start a local TCP listener to act as a mock KDC endpoint so we verify gokrb5
	// parses our auto-generated krb5.conf and actually dials the configured KDC IP:port.
	kdcConnCh := make(chan struct{}, 2)
	kdcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock KDC: %v", err)
	}
	defer func() { _ = kdcLn.Close() }()
	go func() {
		for {
			conn, acceptErr := kdcLn.Accept()
			if acceptErr != nil {
				return
			}
			select {
			case kdcConnCh <- struct{}{}:
			default:
			}
			_ = conn.Close()
		}
	}()

	winRMServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unexpected unauthenticated winrm call", http.StatusUnauthorized)
	}))
	defer winRMServer.Close()
	winHost, winPortStr, _ := net.SplitHostPort(strings.TrimPrefix(winRMServer.URL, "http://"))
	winPort, _ := strconv.Atoi(winPortStr)

	tmpDir := t.TempDir()
	winAd := NewWinRMAdapter()
	winAd.SetHTTPS(false, true)
	winAd.SetKrbTempDir(tmpDir)
	winAd.SetKrbKDC("corp.local", kdcLn.Addr().String())

	// (a) Verify bare username + uppercased realm even if DOMAIN\User or UPN is passed.
	for _, tc := range []struct {
		name      string
		auth      ports.AuthConfig
		wantUser  string
		wantRealm string
	}{
		{
			name:      "bare user with domain",
			auth:      ports.AuthConfig{Kind: ports.AuthKerberos, Username: "Administrator", Password: "Secret!", Domain: "corp.local"},
			wantUser:  "Administrator",
			wantRealm: "CORP.LOCAL",
		},
		{
			name:      "down-level DOMAIN\\User stripped to bare username",
			auth:      ports.AuthConfig{Kind: ports.AuthKerberos, Username: `corp.local\Administrator`, Password: "Secret!", Domain: "corp.local"},
			wantUser:  "Administrator",
			wantRealm: "CORP.LOCAL",
		},
		{
			name:      "UPN user@domain stripped to bare username and realm",
			auth:      ports.AuthConfig{Kind: ports.AuthKerberos, Username: "svc_winrm@corp.local", Password: "Secret!"},
			wantUser:  "svc_winrm",
			wantRealm: "CORP.LOCAL",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := ports.Target{
				NodeID: "ad-dc01",
				Host:   winHost,
				Port:   winPort,
				OS:     "windows",
				Auth:   tc.auth,
			}
			settings, err := winAd.buildKerberosSettings(target, tc.auth, winPort, "http", true)
			if err != nil {
				t.Fatalf("buildKerberosSettings: %v", err)
			}
			if settings.WinRMUsername != tc.wantUser {
				t.Fatalf("WinRMUsername = %q, want %q", settings.WinRMUsername, tc.wantUser)
			}
			if strings.Contains(settings.WinRMUsername, `\`) || strings.Contains(settings.WinRMUsername, "@") {
				t.Fatalf("Kerberos WinRMUsername must be bare principal without domain/realm, got %q", settings.WinRMUsername)
			}
			if settings.KrbRealm != tc.wantRealm {
				t.Fatalf("KrbRealm = %q, want %q", settings.KrbRealm, tc.wantRealm)
			}
			if settings.KrbSpn != "HTTP/ad-dc01.corp.local" {
				t.Fatalf("KrbSpn = %q, want HTTP/ad-dc01.corp.local", settings.KrbSpn)
			}
			if settings.KrbConfig == "" {
				t.Fatalf("KrbConfig must not be empty")
			}
			rawCfg, err := os.ReadFile(settings.KrbConfig)
			if err != nil {
				t.Fatalf("read generated krb5.conf %q: %v", settings.KrbConfig, err)
			}
			cfgText := string(rawCfg)
			for _, needle := range []string{"default_realm = CORP.LOCAL", "kdc = " + kdcLn.Addr().String(), ".corp.local = CORP.LOCAL"} {
				if !strings.Contains(cfgText, needle) {
					t.Fatalf("generated krb5.conf missing %q:\n%s", needle, cfgText)
				}
			}
		})
	}

	// (b) Explicit SPN override and FQDN target host derivation.
	winAd.SetKrbSPN("ad-dc01", "HTTP/custom-dc.corp.local")
	krbTarget := ports.Target{
		NodeID: "ad-dc01",
		Host:   winHost,
		Port:   winPort,
		OS:     "windows",
		Auth:   ports.AuthConfig{Kind: ports.AuthKerberos, Username: "Administrator", Password: "Secret!", Domain: "corp.local"},
	}
	settingsOverride, err := winAd.buildKerberosSettings(krbTarget, krbTarget.Auth, winPort, "http", true)
	if err != nil {
		t.Fatalf("buildKerberosSettings(SPN override): %v", err)
	}
	if settingsOverride.KrbSpn != "HTTP/custom-dc.corp.local" {
		t.Fatalf("explicit KrbSpn = %q, want HTTP/custom-dc.corp.local", settingsOverride.KrbSpn)
	}
	generatedPath := settingsOverride.KrbConfig

	// (c) Exercise real ClientKerberos.Post path: must load generated krb5.conf cleanly
	// (no config.Load error) and dial our mock KDC endpoint.
	_, execErr := winAd.Exec(context.Background(), krbTarget, "whoami")
	if execErr == nil {
		t.Fatalf("expected error from mock KDC closing connection")
	}
	if strings.Contains(execErr.Error(), "load Kerberos configuration") {
		t.Fatalf("gokrb5 failed to parse generated krb5.conf: %v", execErr)
	}
	select {
	case <-kdcConnCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected gokrb5 ClientKerberos to dial configured KDC %s using generated krb5.conf (err=%v)", kdcLn.Addr().String(), execErr)
	}

	// (d) Close() must remove auto-generated temp krb5.conf.
	if err := winAd.Close(); err != nil {
		t.Fatalf("WinRMAdapter.Close: %v", err)
	}
	if _, err := os.Stat(generatedPath); !os.IsNotExist(err) {
		t.Fatalf("expected generated krb5.conf %q to be removed on Close(), stat err=%v", generatedPath, err)
	}

	// (e) Missing realm must fail cleanly before calling gokrb5.
	noRealmTarget := krbTarget
	noRealmTarget.Auth.Domain = ""
	if _, err := winAd.newClient(noRealmTarget); err == nil || !strings.Contains(err.Error(), "domain/realm") {
		t.Fatalf("expected missing domain/realm error, got: %v", err)
	}
}
