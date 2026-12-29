// SPDX-License-Identifier: MPL-2.0

package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

func TestSecurityMiddlewareBlocksCSRFAndDNSRebinding(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "local-lab",
		Name:    "local-lab",
		Status:  "running",
		Topology: domain.Topology{
			Metadata: domain.Metadata{Name: "local-lab", License: "MIT"},
		},
	}); err != nil {
		t.Fatalf("SaveRange: %v", err)
	}

	srv, err := NewServer(store, Config{
		ListenAddr:         "127.0.0.1:8080",
		AuthRequired:       false,
		AllowedHosts:       []string{"meteor.lab.internal"},
		CORSAllowedOrigins: []string{"https://console.lab.internal"},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	h := srv.Handler()

	send := func(method, target, host, origin, contentType, secFetchSite, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, target, bytes.NewBufferString(body))
		req.Host = host
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if secFetchSite != "" {
			req.Header.Set("Sec-Fetch-Site", secFetchSite)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Exact reproduction: DNS rebinding + cross-site text/plain POST to mint admin token.
	repro := send(
		http.MethodPost,
		"/api/v1/auth/tokens",
		"evil.example:8080",
		"http://evil.example:8080",
		"text/plain",
		"",
		`{"username":"mallory","role":"admin"}`,
	)
	if repro.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for CSRF/DNS-rebinding token mint, got %d body=%s", repro.Code, repro.Body.String())
	}
	if _, err := store.GetUserByUsername(ctx, "mallory"); err == nil {
		t.Fatalf("expected attacker user mallory not to be created")
	}

	// 2. DNS rebinding GETs and WebSocket upgrades rejected.
	for _, path := range []string{"/api/v1/health", "/api/v1/ranges", "/ws/events"} {
		rec := send(http.MethodGet, path, "evil.example:8080", "http://evil.example:8080", "", "", "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for DNS rebinding GET %s, got %d", path, rec.Code)
		}
	}

	// 3. Cross-site mutating requests with valid Host rejected across all mutating endpoints.
	mutatingCases := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/auth/tokens", `{"username":"mallory","role":"admin"}`},
		{http.MethodPost, "/api/v1/ranges/local-lab/triage", `{"task_id":"t1","analyst":"x"}`},
		{http.MethodPost, "/api/v1/ranges/local-lab/contain", `{"task_id":"t1","analyst":"x"}`},
		{http.MethodPost, "/api/v1/ranges/local-lab/c2/control", `{"action":"kill_all"}`},
		{http.MethodPatch, "/api/v1/ranges/local-lab/owner", `{"username":"alice"}`},
	}
	for _, tc := range mutatingCases {
		rec := send(tc.method, tc.path, "127.0.0.1:8080", "http://evil.example:8080", "text/plain", "", tc.body)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for cross-site %s %s, got %d", tc.method, tc.path, rec.Code)
		}
	}

	// 4. Origin: null and Sec-Fetch-Site: cross-site rejected.
	if rec := send(http.MethodPost, "/api/v1/auth/tokens", "127.0.0.1:8080", "null", "application/json", "", `{"username":"n","role":"viewer"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Origin: null, got %d", rec.Code)
	}
	if rec := send(http.MethodPost, "/api/v1/auth/tokens", "127.0.0.1:8080", "", "application/json", "cross-site", `{"username":"s","role":"viewer"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Sec-Fetch-Site: cross-site, got %d", rec.Code)
	}

	// 5. text/plain and missing Content-Type rejected with 415 on mutating /api/ routes.
	if rec := send(http.MethodPost, "/api/v1/auth/tokens", "127.0.0.1:8080", "", "text/plain", "", `{"username":"t","role":"viewer"}`); rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for text/plain POST, got %d", rec.Code)
	}
	if rec := send(http.MethodPost, "/api/v1/auth/tokens", "127.0.0.1:8080", "", "", "", `{"username":"m","role":"viewer"}`); rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for missing Content-Type POST, got %d", rec.Code)
	}

	// 6. Legitimate same-origin browser, loopback Host variants, AllowedHosts, CORS origin, and non-browser JSON clients succeed.
	if rec := send(http.MethodPost, "/api/v1/auth/tokens", "127.0.0.1:8080", "http://127.0.0.1:8080", "application/json", "same-origin", `{"username":"local-ui","role":"viewer"}`); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for same-origin browser POST, got %d body=%s", rec.Code, rec.Body.String())
	}
	for _, host := range []string{"localhost:8080", "[::1]:8080", "meteor.lab.internal:8080"} {
		if rec := send(http.MethodGet, "/api/v1/health", host, "", "", "", ""); rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for allowed host %q, got %d", host, rec.Code)
		}
	}
	if rec := send(http.MethodPost, "/api/v1/auth/tokens", "127.0.0.1:8080", "https://console.lab.internal", "application/json", "cross-site", `{"username":"cors-user","role":"viewer"}`); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for allowed CORS origin POST, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := send(http.MethodPost, "/api/v1/auth/tokens", "127.0.0.1:8080", "", "application/json", "", `{"username":"cli-user","role":"viewer"}`); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for non-browser JSON POST, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 7. Vite dev proxy aligned Host + Origin succeeds on loopback while mismatched Origin is rejected.
	if rec := send(http.MethodPost, "/api/v1/auth/tokens", "localhost:5173", "http://localhost:5173", "application/json", "same-origin", `{"username":"vite-dev","role":"viewer"}`); rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 for aligned Vite dev proxy POST, got %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := send(http.MethodPost, "/api/v1/auth/tokens", "127.0.0.1:8080", "http://localhost:5173", "application/json", "same-site", `{"username":"vite-mismatch","role":"viewer"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for mismatched Vite Host/Origin, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 8. Malformed Host headers (bracketed non-IPv6, empty trailing ports, non-digit/leading-zero ports, bare IPv6, invalid DNS chars/labels) rejected.
	malformedHosts := []string{
		"[localhost]",
		"[localhost]:8080",
		"[127.0.0.1]",
		"[127.0.0.1]:8080",
		"127.0.0.1:",
		"localhost:",
		"[::1]:",
		"127.0.0.1:+8080",
		"127.0.0.1:0",
		"127.0.0.1:08080",
		"127.0.0.1:70000",
		"::1",
		"*.internal",
		"a.internal,b.internal",
		"foo;bar",
		"foo%20bar",
		"foo<script>",
		"..",
		".localhost",
		"localhost.",
		"foo..bar",
		"-bad.internal",
		"bad-.internal",
	}
	for _, badHost := range malformedHosts {
		if rec := send(http.MethodGet, "/api/v1/health", badHost, "", "", "", ""); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for malformed Host %q, got %d", badHost, rec.Code)
		}
	}
}

func TestNewServerRejectsInvalidAllowedHosts(t *testing.T) {
	store, err := state.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	invalidCases := [][]string{
		{"https://meteor.internal"},
		{"*.internal"},
		{""},
		{"   "},
		{"127.0.0.1:"},
		{"[::1]:"},
		{"[localhost]"},
		{"[127.0.0.1]"},
		{"fe80::1%eth0"},
		{"a.internal,b.internal"},
		{"foo;bar"},
		{"foo%20bar"},
		{"foo<script>"},
		{".."},
		{"-bad.internal"},
		{"bad-.internal"},
		{"127.0.0.1:08080"},
		{"meteor.internal", "https://bad.example"},
	}
	for _, hosts := range invalidCases {
		_, err := NewServer(store, Config{
			ListenAddr:   "0.0.0.0:8443",
			AuthRequired: true,
			AllowedHosts: hosts,
		})
		if err == nil {
			t.Fatalf("expected NewServer to reject invalid AllowedHosts %v", hosts)
		}
	}

	// Wildcard bind without AllowedHosts still rejects syntactically malformed Host headers.
	openWildcardSrv, err := NewServer(store, Config{
		ListenAddr:   "0.0.0.0:8443",
		AuthRequired: true,
	})
	if err != nil {
		t.Fatalf("NewServer wildcard without AllowedHosts: %v", err)
	}
	for _, badHost := range []string{"foo;bar", "foo%20bar", "a.internal,b.internal", "..", "127.0.0.1:08080"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
		req.Host = badHost
		rec := httptest.NewRecorder()
		openWildcardSrv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for malformed Host %q on wildcard bind, got %d", badHost, rec.Code)
		}
	}

	// Valid AllowedHosts on wildcard bind enforces the allowlist (including bare IPv6 entries).
	srv, err := NewServer(store, Config{
		ListenAddr:   "0.0.0.0:8443",
		AuthRequired: true,
		AllowedHosts: []string{"meteor.internal", "2001:db8::1", "10.10.0.5:8443"},
	})
	if err != nil {
		t.Fatalf("expected valid AllowedHosts to succeed, got %v", err)
	}
	h := srv.Handler()

	for _, host := range []string{"meteor.internal:8443", "[2001:db8::1]:8443", "10.10.0.5:8443"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for allowed wildcard-bind host %q, got %d", host, rec.Code)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	req.Host = "evil.example:8443"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed wildcard-bind host, got %d", rec.Code)
	}
}
