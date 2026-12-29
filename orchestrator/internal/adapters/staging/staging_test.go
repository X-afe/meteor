// SPDX-License-Identifier: MPL-2.0

package staging

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestArtifactCachePutGetListAndSecurityGuards(t *testing.T) {
	homeDir := filepath.Join(t.TempDir(), "meteor-home")
	cache := NewArtifactCache(homeDir)

	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "wazuh-agent.deb")
	payload := []byte("fake-non-secret-installer-payload")
	if err := os.WriteFile(srcFile, payload, 0o600); err != nil {
		t.Fatalf("write source file: %v", err)
	}
	sum := sha256.Sum256(payload)
	goodSHA := hex.EncodeToString(sum[:])

	ctx := context.Background()

	// Reject secret-bearing filenames, extensions, and reserved manifest.json.
	for _, secretName := range []string{"manifest.json", "node.key", "ca.pem", "bundle.pfx", "tls.crt", ".env", ".env.local", ".env.production", "id_ed25519", "vpn.ovpn", "vault.kdbx", "putty.ppk"} {
		if _, err := cache.Put(ctx, secretName, srcFile, ""); err == nil {
			t.Fatalf("expected secret/reserved artifact %q to be rejected", secretName)
		}
	}

	// Reject SHA-256 mismatch.
	if _, err := cache.Put(ctx, "wazuh-agent.deb", srcFile, strings.Repeat("a", 64)); err == nil {
		t.Fatalf("expected sha256 mismatch error")
	}

	art, err := cache.Put(ctx, "wazuh-agent.deb", srcFile, goodSHA)
	if err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	if art.SHA256 != goodSHA || art.SizeBytes != int64(len(payload)) {
		t.Fatalf("unexpected Artifact metadata: %+v", art)
	}

	got, err := cache.Get("wazuh-agent.deb")
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if got.SHA256 != goodSHA {
		t.Fatalf("Get SHA256 = %q, want %q", got.SHA256, goodSHA)
	}

	list, err := cache.List()
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(list) != 1 || list[0].Name != "wazuh-agent.deb" {
		t.Fatalf("unexpected List output: %+v", list)
	}
}

func TestEphemeralServerAuthAndTeardown(t *testing.T) {
	homeDir := filepath.Join(t.TempDir(), "meteor-home")
	cache := NewArtifactCache(homeDir)

	srcFile := filepath.Join(t.TempDir(), "sysmon64.exe")
	payload := []byte("MZ-sysmon-installer-binary-content")
	if err := os.WriteFile(srcFile, payload, 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}

	art, err := cache.Put(context.Background(), "sysmon64.exe", srcFile, "")
	if err != nil {
		t.Fatalf("Put failed: %v", err)
	}

	// Reject wildcard and empty bind IPs.
	for _, badBind := range []string{"", "0.0.0.0", "::"} {
		if _, err := StartEphemeralServer(badBind, []Artifact{art}); err == nil {
			t.Fatalf("expected bind IP %q to be rejected", badBind)
		}
	}

	srv, err := StartEphemeralServer("127.0.0.1", []Artifact{art})
	if err != nil {
		t.Fatalf("StartEphemeralServer failed: %v", err)
	}

	url, err := srv.ArtifactURL("sysmon64.exe")
	if err != nil {
		t.Fatalf("ArtifactURL failed: %v", err)
	}

	// Missing token -> 401.
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET without token failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// Wrong token -> 401.
	reqBad, _ := http.NewRequest(http.MethodGet, url, nil)
	reqBad.Header.Set("Authorization", "Bearer wrong-token")
	respBad, err := http.DefaultClient.Do(reqBad)
	if err != nil {
		t.Fatalf("GET with wrong token failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, respBad.Body)
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", respBad.StatusCode)
	}

	// Valid bearer token -> 200 + exact bytes + SHA-256 header.
	reqGood, _ := http.NewRequest(http.MethodGet, url, nil)
	reqGood.Header.Set("Authorization", "Bearer "+srv.Token())
	respGood, err := http.DefaultClient.Do(reqGood)
	if err != nil {
		t.Fatalf("GET with valid token failed: %v", err)
	}
	body, err := io.ReadAll(respGood.Body)
	_ = respGood.Body.Close()
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if respGood.StatusCode != http.StatusOK || string(body) != string(payload) {
		t.Fatalf("unexpected response: status=%d body=%q", respGood.StatusCode, string(body))
	}
	if respGood.Header.Get("X-Meteor-SHA256") != art.SHA256 {
		t.Fatalf("expected X-Meteor-SHA256=%q, got %q", art.SHA256, respGood.Header.Get("X-Meteor-SHA256"))
	}

	// Unregistered artifact -> 404.
	reqMissing, _ := http.NewRequest(http.MethodGet, srv.BaseURL()+"/artifacts/missing.bin", nil)
	reqMissing.Header.Set("Authorization", "Bearer "+srv.Token())
	respMissing, err := http.DefaultClient.Do(reqMissing)
	if err != nil {
		t.Fatalf("GET missing artifact failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, respMissing.Body)
	_ = respMissing.Body.Close()
	if respMissing.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unregistered artifact, got %d", respMissing.StatusCode)
	}

	// Tampered file on disk -> 500.
	if err := os.WriteFile(art.Path, []byte("tampered"), 0o600); err != nil {
		t.Fatalf("tamper artifact: %v", err)
	}
	reqTampered, _ := http.NewRequest(http.MethodGet, url, nil)
	reqTampered.Header.Set("Authorization", "Bearer "+srv.Token())
	respTampered, err := http.DefaultClient.Do(reqTampered)
	if err != nil {
		t.Fatalf("GET tampered artifact failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, respTampered.Body)
	_ = respTampered.Body.Close()
	if respTampered.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 for tampered artifact, got %d", respTampered.StatusCode)
	}

	// Immediate teardown.
	ctxShut, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := srv.Close(ctxShut); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if _, err := http.Get(url); err == nil {
		t.Fatalf("expected request after Close to fail")
	}
}

func TestArtifactCacheManifestIntegrityAndFailClosedServe(t *testing.T) {
	homeDir := filepath.Join(t.TempDir(), "meteor-home")
	cache := NewArtifactCache(homeDir)

	srcFile := filepath.Join(t.TempDir(), "meteor-bot-linux-amd64")
	payload := []byte("ELF-VALID-AGENT-BINARY")
	if err := os.WriteFile(srcFile, payload, 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}

	art, err := cache.Put(context.Background(), "meteor-bot-linux-amd64", srcFile, "")
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	// Verify manifest.json was created and records the artifact SHA-256.
	manifestRaw, err := os.ReadFile(cache.ManifestPath())
	if err != nil {
		t.Fatalf("read manifest.json: %v", err)
	}
	if !strings.Contains(string(manifestRaw), art.SHA256) {
		t.Fatalf("manifest.json missing expected sha256 %q:\n%s", art.SHA256, string(manifestRaw))
	}

	// Tamper with the cached file on disk -> Get() and List() must fail closed against manifest.json.
	tamperedBytes := []byte("ELF-TAMPERED-BINARY")
	if err := os.WriteFile(art.Path, tamperedBytes, 0o640); err != nil {
		t.Fatalf("tamper file: %v", err)
	}
	if _, err := cache.Get("meteor-bot-linux-amd64"); err == nil || !strings.Contains(err.Error(), "manifest sha256 mismatch") {
		t.Fatalf("expected Get to fail closed on manifest mismatch, got: %v", err)
	}
	if _, err := cache.List(); err == nil || !strings.Contains(err.Error(), "manifest sha256 mismatch") {
		t.Fatalf("expected List to fail closed on manifest mismatch, got: %v", err)
	}

	// Even if a caller passes an Artifact struct matching the tampered bytes on disk,
	// EphemeralServer must check manifest.json on serve and fail closed with HTTP 500.
	tamperedSum := sha256.Sum256(tamperedBytes)
	tamperedArt := Artifact{
		Name:      "meteor-bot-linux-amd64",
		Path:      art.Path,
		SHA256:    hex.EncodeToString(tamperedSum[:]),
		SizeBytes: int64(len(tamperedBytes)),
	}
	srv, err := StartEphemeralServer("127.0.0.1", []Artifact{tamperedArt})
	if err != nil {
		t.Fatalf("StartEphemeralServer: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Close(ctx)
	}()

	gotSHA, err := srv.ArtifactSHA256("meteor-bot-linux-amd64")
	if err != nil || gotSHA != tamperedArt.SHA256 {
		t.Fatalf("ArtifactSHA256 = %q err=%v, want %q", gotSHA, err, tamperedArt.SHA256)
	}
	dlURL, err := srv.ArtifactURL("meteor-bot-linux-amd64")
	if err != nil {
		t.Fatalf("ArtifactURL: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, dlURL, nil)
	req.Header.Set("Authorization", "Bearer "+srv.Token())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET tampered artifact: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected HTTP 500 when file conflicts with manifest.json, got %d", resp.StatusCode)
	}

	// Corrupt manifest.json must also fail closed on List() and serve.
	if err := os.WriteFile(cache.ManifestPath(), []byte("{corrupt-json"), 0o640); err != nil {
		t.Fatalf("corrupt manifest.json: %v", err)
	}
	if _, err := cache.List(); err == nil || !strings.Contains(err.Error(), "parse artifact manifest") {
		t.Fatalf("expected parse error for corrupt manifest.json, got: %v", err)
	}
	reqCorrupt, _ := http.NewRequest(http.MethodGet, dlURL, nil)
	reqCorrupt.Header.Set("Authorization", "Bearer "+srv.Token())
	respCorrupt, err := http.DefaultClient.Do(reqCorrupt)
	if err != nil {
		t.Fatalf("GET with corrupt manifest: %v", err)
	}
	_, _ = io.Copy(io.Discard, respCorrupt.Body)
	_ = respCorrupt.Body.Close()
	if respCorrupt.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected HTTP 500 when manifest.json is corrupt, got %d", respCorrupt.StatusCode)
	}
}

func TestCheckLocalBindIP(t *testing.T) {
	orig := listLocalInterfaceAddrs
	t.Cleanup(func() { listLocalInterfaceAddrs = orig })

	listLocalInterfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)},
			&net.IPNet{IP: net.ParseIP("10.10.0.5"), Mask: net.CIDRMask(24, 32)},
		}, nil
	}

	if err := CheckLocalBindIP("127.0.0.1"); err != nil {
		t.Fatalf("expected loopback IP to pass, got: %v", err)
	}
	if err := CheckLocalBindIP("10.10.0.5"); err != nil {
		t.Fatalf("expected assigned local IP to pass, got: %v", err)
	}
	if err := CheckLocalBindIP("192.0.2.99"); !errors.Is(err, ErrNonLocalBindIP) {
		t.Fatalf("expected ErrNonLocalBindIP for non-local IP, got: %v", err)
	}
	if err := CheckLocalBindIP("0.0.0.0"); err == nil {
		t.Fatalf("expected wildcard bind IP to be rejected")
	}
}

func TestStartEphemeralServerWithOptionsTLSAndAdvertiseAddr(t *testing.T) {
	homeDir := filepath.Join(t.TempDir(), "meteor-home")
	cache := NewArtifactCache(homeDir)

	srcFile := filepath.Join(t.TempDir(), "meteor-bot-linux-amd64")
	payload := []byte("ELF-TLS-AGENT")
	if err := os.WriteFile(srcFile, payload, 0o600); err != nil {
		t.Fatalf("write source: %v", err)
	}
	art, err := cache.Put(context.Background(), "meteor-bot-linux-amd64", srcFile, "")
	if err != nil {
		t.Fatalf("Put: %v", err)
	}

	// Build a self-signed TLS 1.3 cert valid for 127.0.0.1 and meteor.lab.internal.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "meteor-staging"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"meteor.lab.internal"},
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	srv, err := StartEphemeralServerWithOptions(ServerOptions{
		BindIP:        "127.0.0.1",
		AdvertiseAddr: "meteor.lab.internal",
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		},
	}, []Artifact{art})
	if err != nil {
		t.Fatalf("StartEphemeralServerWithOptions: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Close(ctx)
	}()

	if !srv.IsTLS() {
		t.Fatalf("expected IsTLS() == true")
	}
	if srv.AdvertiseAddr() != "meteor.lab.internal" {
		t.Fatalf("expected AdvertiseAddr() == meteor.lab.internal, got %q", srv.AdvertiseAddr())
	}
	if !strings.HasPrefix(srv.BaseURL(), "https://meteor.lab.internal:") {
		t.Fatalf("expected BaseURL with https://meteor.lab.internal:, got %q", srv.BaseURL())
	}

	// Perform a real TLS 1.3 download against the bound loopback address.
	_, port, err := net.SplitHostPort(srv.Addr())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS13,
			},
		},
	}
	req, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+port+"/artifacts/meteor-bot-linux-amd64", nil)
	req.Header.Set("Authorization", "Bearer "+srv.Token())
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != string(payload) {
		t.Fatalf("unexpected HTTPS response: status=%d body=%q", resp.StatusCode, string(body))
	}
	if resp.Header.Get("X-Meteor-SHA256") != art.SHA256 {
		t.Fatalf("X-Meteor-SHA256 = %q, want %q", resp.Header.Get("X-Meteor-SHA256"), art.SHA256)
	}
}

func TestStartEphemeralServerWithOptionsRejectsInvalidAdvertiseAddr(t *testing.T) {
	for _, bad := range []string{"10.10.0.5:50051", "user@orch.lab.internal", "[127.0.0.1]"} {
		if _, err := StartEphemeralServerWithOptions(ServerOptions{
			BindIP:        "127.0.0.1",
			AdvertiseAddr: bad,
		}, nil); err == nil {
			t.Fatalf("expected advertise address %q to be rejected", bad)
		}
	}
}
