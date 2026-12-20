// SPDX-License-Identifier: MPL-2.0

package pki

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"io/fs"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

func TestRangePKIMTLSHandshakeAndCrossCARejection(t *testing.T) {
	rangePKI, err := NewRangePKI("lab-01", time.Hour)
	if err != nil {
		t.Fatalf("NewRangePKI failed: %v", err)
	}

	loopback := net.ParseIP("127.0.0.1")
	srvBundle, err := rangePKI.IssueServerCert("meteor-c2", []string{"localhost"}, []net.IP{loopback})
	if err != nil {
		t.Fatalf("IssueServerCert failed: %v", err)
	}
	nodeBundle, err := rangePKI.IssueNodeCert("attacker-bot", []net.IP{loopback})
	if err != nil {
		t.Fatalf("IssueNodeCert failed: %v", err)
	}

	srvTLS, err := rangePKI.ServerTLSConfig(srvBundle)
	if err != nil {
		t.Fatalf("ServerTLSConfig failed: %v", err)
	}
	cliTLS, err := rangePKI.ClientTLSConfig(nodeBundle, "localhost")
	if err != nil {
		t.Fatalf("ClientTLSConfig failed: %v", err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("tls.Listen failed: %v", err)
	}
	defer func() { _ = ln.Close() }()

	peerCNCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				tc := c.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					errCh <- err
					return
				}
				state := tc.ConnectionState()
				if len(state.PeerCertificates) > 0 {
					peerCNCh <- state.PeerCertificates[0].Subject.CommonName
				}
				_, _ = io.WriteString(c, "ok")
			}(conn)
		}
	}()

	conn, err := tls.Dial("tcp", ln.Addr().String(), cliTLS)
	if err != nil {
		t.Fatalf("mTLS Dial failed: %v", err)
	}
	state := conn.ConnectionState()
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got 0x%x", state.Version)
	}
	buf, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || string(buf) != "ok" {
		t.Fatalf("expected 'ok' over mTLS, got %q err=%v", string(buf), err)
	}

	select {
	case cn := <-peerCNCh:
		if cn != "attacker-bot" {
			t.Fatalf("expected peer CN attacker-bot, got %q", cn)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for server peer CN")
	}

	// Verify a client cert issued by an unrelated RangePKI is rejected.
	roguePKI, err := NewRangePKI("rogue-range", time.Hour)
	if err != nil {
		t.Fatalf("rogue NewRangePKI failed: %v", err)
	}
	rogueNode, err := roguePKI.IssueNodeCert("rogue-bot", []net.IP{loopback})
	if err != nil {
		t.Fatalf("rogue IssueNodeCert failed: %v", err)
	}
	rogueTLS, err := rangePKI.ClientTLSConfig(rogueNode, "localhost")
	if err != nil {
		t.Fatalf("rogue ClientTLSConfig failed: %v", err)
	}

	badConn, err := tls.Dial("tcp", ln.Addr().String(), rogueTLS)
	if err == nil {
		_, readErr := io.ReadAll(badConn)
		_ = badConn.Close()
		if readErr == nil {
			t.Fatalf("expected rogue client certificate to be rejected")
		}
	}
}

type fakeCertProvisioner struct {
	uploads map[string]uploadedFile
}

type uploadedFile struct {
	data []byte
	mode fs.FileMode
}

func (f *fakeCertProvisioner) WaitReady(_ context.Context, _ ports.Target, _ time.Duration) error {
	return nil
}

func (f *fakeCertProvisioner) Exec(_ context.Context, _ ports.Target, _ string) (domain.ExecResult, error) {
	return domain.ExecResult{}, nil
}

func (f *fakeCertProvisioner) Upload(_ context.Context, _ ports.Target, localPath string, remotePath string, mode fs.FileMode) error {
	raw, err := os.ReadFile(localPath)
	if err != nil {
		return err
	}
	f.uploads[remotePath] = uploadedFile{data: raw, mode: mode}
	return nil
}

func (f *fakeCertProvisioner) RebootAndWait(_ context.Context, _ ports.Target, _ time.Duration) error {
	return nil
}

func (f *fakeCertProvisioner) SwitchAuthContext(_ string, _ ports.AuthConfig) error {
	return nil
}

func TestDeployNodeCerts(t *testing.T) {
	rangePKI, err := NewRangePKI("lab-02", time.Hour)
	if err != nil {
		t.Fatalf("NewRangePKI failed: %v", err)
	}
	bundle, err := rangePKI.IssueNodeCert("attacker-bot", []net.IP{net.ParseIP("10.250.0.30")})
	if err != nil {
		t.Fatalf("IssueNodeCert failed: %v", err)
	}

	prov := &fakeCertProvisioner{uploads: make(map[string]uploadedFile)}
	target := ports.Target{NodeID: "attacker-bot", Host: "10.250.0.30", Port: 22, OS: "linux"}

	if err := DeployNodeCerts(context.Background(), prov, target, bundle, "/etc/meteor/certs"); err != nil {
		t.Fatalf("DeployNodeCerts failed: %v", err)
	}

	ca := prov.uploads["/etc/meteor/certs/ca.crt"]
	cert := prov.uploads["/etc/meteor/certs/node.crt"]
	key := prov.uploads["/etc/meteor/certs/node.key"]

	if !bytes.Equal(ca.data, bundle.CAPEM) || ca.mode != 0o644 {
		t.Fatalf("unexpected ca.crt upload: len=%d mode=%o", len(ca.data), ca.mode)
	}
	if !bytes.Equal(cert.data, bundle.CertPEM) || cert.mode != 0o644 {
		t.Fatalf("unexpected node.crt upload: len=%d mode=%o", len(cert.data), cert.mode)
	}
	if !bytes.Equal(key.data, bundle.KeyPEM) || key.mode != 0o600 {
		t.Fatalf("unexpected node.key upload: len=%d mode=%o", len(key.data), key.mode)
	}

	// Verify Windows path separator handling too.
	winProv := &fakeCertProvisioner{uploads: make(map[string]uploadedFile)}
	winTarget := ports.Target{NodeID: "target-win01", OS: "windows"}
	if err := DeployNodeCerts(context.Background(), winProv, winTarget, bundle, `C:\ProgramData\Meteor\certs`); err != nil {
		t.Fatalf("DeployNodeCerts(windows) failed: %v", err)
	}
	if _, ok := winProv.uploads[`C:\ProgramData\Meteor\certs\node.key`]; !ok {
		t.Fatalf("expected Windows backslash remote path, got keys: %v", winProv.uploads)
	}
	for k := range winProv.uploads {
		if strings.Contains(k, "/") {
			t.Fatalf("unexpected forward slash in Windows path %q", k)
		}
	}
}

func TestRangePKIExportAndLoadRoundtrip(t *testing.T) {
	orig, err := NewRangePKI("persist-lab", time.Hour)
	if err != nil {
		t.Fatalf("NewRangePKI: %v", err)
	}
	caCert, caKey, err := orig.ExportCA()
	if err != nil {
		t.Fatalf("ExportCA: %v", err)
	}

	reloaded, err := LoadRangePKI("persist-lab", time.Hour, caCert, caKey)
	if err != nil {
		t.Fatalf("LoadRangePKI: %v", err)
	}

	nodeCert, err := orig.IssueNodeCert("attacker-bot", []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueNodeCert: %v", err)
	}
	srvCert, err := reloaded.IssueServerCert("meteor-core", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueServerCert(reloaded): %v", err)
	}

	srvTLS, err := reloaded.ServerTLSConfig(srvCert)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	cliTLS, err := orig.ClientTLSConfig(nodeCert, "localhost")
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()

	conn, err := tls.Dial("tcp", ln.Addr().String(), cliTLS)
	if err != nil {
		t.Fatalf("mTLS Dial across exported/reloaded CA failed: %v", err)
	}
	_ = conn.Close()

	whTLS, err := reloaded.WebhookTLSConfig(srvCert)
	if err != nil {
		t.Fatalf("WebhookTLSConfig: %v", err)
	}
	if whTLS.MinVersion != tls.VersionTLS13 || whTLS.ClientAuth != tls.NoClientCert {
		t.Fatalf("unexpected WebhookTLSConfig: min=%x clientAuth=%v", whTLS.MinVersion, whTLS.ClientAuth)
	}
}
