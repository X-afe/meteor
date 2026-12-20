// SPDX-License-Identifier: MPL-2.0

package staging

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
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

	// Reject secret-bearing filenames and extensions.
	for _, secretName := range []string{"node.key", "ca.pem", "bundle.pfx", "tls.crt", ".env", ".env.local", ".env.production", "id_ed25519", "vpn.ovpn", "vault.kdbx", "putty.ppk"} {
		if _, err := cache.Put(ctx, secretName, srcFile, ""); err == nil {
			t.Fatalf("expected secret artifact %q to be rejected", secretName)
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
