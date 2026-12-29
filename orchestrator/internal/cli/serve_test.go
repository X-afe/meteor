// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func reserveFreeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitForHealthHost(t *testing.T, addr, host string, expectedStatus int) {
	t.Helper()
	client := &http.Client{Timeout: 500 * time.Millisecond}
	deadline := time.Now().Add(3 * time.Second)
	var lastErr error
	var lastCode int
	for time.Now().Before(deadline) {
		req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://%s/api/v1/health", addr), nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Host = host
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(25 * time.Millisecond)
			continue
		}
		lastCode = resp.StatusCode
		_ = resp.Body.Close()
		if resp.StatusCode == expectedStatus {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for status %d on %s (Host=%s): lastCode=%d lastErr=%v", expectedStatus, addr, host, lastCode, lastErr)
}

func TestServeAllowedHostsFlagAndViperConfig(t *testing.T) {
	t.Setenv("METEOR_SERVE_ALLOWED_HOSTS", "")
	// 1. Invalid --allowed-hosts flag fails closed on startup.
	t.Run("flag rejects invalid entry", func(t *testing.T) {
		t.Chdir(t.TempDir())
		tmp := t.TempDir()
		root := NewRootCmd("test")
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs([]string{
			"--home-dir", tmp,
			"--state-db", filepath.Join(tmp, "state.db"),
			"serve",
			"--listen", "0.0.0.0:18439",
			"--auth-required=true",
			"--allowed-hosts", "https://meteor.internal",
		})
		err := root.Execute()
		if err == nil || !strings.Contains(err.Error(), "invalid allowed host") {
			t.Fatalf("expected invalid allowed host error, got %v", err)
		}
	})

	// 2. Invalid serve.allowed-hosts in .meteor.yaml fails closed on startup.
	t.Run("viper config rejects invalid entry", func(t *testing.T) {
		t.Chdir(t.TempDir())
		tmp := t.TempDir()
		cfgYAML := "serve:\n  allowed-hosts:\n    - \"*.internal\"\n"
		if err := os.WriteFile(filepath.Join(tmp, ".meteor.yaml"), []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write .meteor.yaml: %v", err)
		}
		root := NewRootCmd("test")
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs([]string{
			"--home-dir", tmp,
			"--state-db", filepath.Join(tmp, "state.db"),
			"serve",
			"--listen", "0.0.0.0:18439",
			"--auth-required=true",
		})
		err := root.Execute()
		if err == nil || !strings.Contains(err.Error(), "invalid allowed host") {
			t.Fatalf("expected invalid allowed host error, got %v", err)
		}
	})

	// 3. serve.allowed-hosts from .meteor.yaml is honored via Viper binding.
	t.Run("viper config binding", func(t *testing.T) {
		t.Chdir(t.TempDir())
		tmp := t.TempDir()
		cfgYAML := "serve:\n  allowed-hosts:\n    - from-config.internal\n"
		if err := os.WriteFile(filepath.Join(tmp, ".meteor.yaml"), []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write .meteor.yaml: %v", err)
		}

		addr := reserveFreeLoopbackAddr(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		root := NewRootCmd("test")
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs([]string{
			"--home-dir", tmp,
			"--state-db", filepath.Join(tmp, "state.db"),
			"serve",
			"--listen", addr,
		})

		done := make(chan error, 1)
		go func() {
			done <- root.ExecuteContext(ctx)
		}()

		waitForHealthHost(t, addr, "from-config.internal", http.StatusOK)
		waitForHealthHost(t, addr, "evil.example", http.StatusForbidden)

		cancel()
		if err := <-done; err != nil {
			t.Fatalf("serve exited with error: %v", err)
		}
	})

	// 4. Explicit --allowed-hosts flag overrides serve.allowed-hosts in .meteor.yaml.
	t.Run("flag overrides viper config", func(t *testing.T) {
		t.Chdir(t.TempDir())
		tmp := t.TempDir()
		cfgYAML := "serve:\n  allowed-hosts:\n    - from-config.internal\n"
		if err := os.WriteFile(filepath.Join(tmp, ".meteor.yaml"), []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write .meteor.yaml: %v", err)
		}

		addr := reserveFreeLoopbackAddr(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		root := NewRootCmd("test")
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs([]string{
			"--home-dir", tmp,
			"--state-db", filepath.Join(tmp, "state.db"),
			"serve",
			"--listen", addr,
			"--allowed-hosts", "from-flag.internal",
		})

		done := make(chan error, 1)
		go func() {
			done <- root.ExecuteContext(ctx)
		}()

		waitForHealthHost(t, addr, "from-flag.internal", http.StatusOK)
		waitForHealthHost(t, addr, "from-config.internal", http.StatusForbidden)

		cancel()
		if err := <-done; err != nil {
			t.Fatalf("serve exited with error: %v", err)
		}
	})

	// 5. METEOR_SERVE_ALLOWED_HOSTS supports comma-separated values and overrides YAML config.
	t.Run("env comma-separated allowed hosts", func(t *testing.T) {
		t.Chdir(t.TempDir())
		tmp := t.TempDir()
		cfgYAML := "serve:\n  allowed-hosts:\n    - from-config.internal\n"
		if err := os.WriteFile(filepath.Join(tmp, ".meteor.yaml"), []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write .meteor.yaml: %v", err)
		}
		t.Setenv("METEOR_SERVE_ALLOWED_HOSTS", "env-a.internal, env-b.internal")

		addr := reserveFreeLoopbackAddr(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		root := NewRootCmd("test")
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs([]string{
			"--home-dir", tmp,
			"--state-db", filepath.Join(tmp, "state.db"),
			"serve",
			"--listen", addr,
		})

		done := make(chan error, 1)
		go func() {
			done <- root.ExecuteContext(ctx)
		}()

		waitForHealthHost(t, addr, "env-a.internal", http.StatusOK)
		waitForHealthHost(t, addr, "env-b.internal", http.StatusOK)
		waitForHealthHost(t, addr, "from-config.internal", http.StatusForbidden)
		waitForHealthHost(t, addr, "env-a.internal,env-b.internal", http.StatusForbidden)

		cancel()
		if err := <-done; err != nil {
			t.Fatalf("serve exited with error: %v", err)
		}
	})

	// 6. Invalid or whitespace-only METEOR_SERVE_ALLOWED_HOSTS fails closed on startup.
	t.Run("env rejects invalid or empty entries", func(t *testing.T) {
		for _, badEnv := range []string{"   ", "a.internal,,b.internal", "a.internal,https://bad.example"} {
			t.Chdir(t.TempDir())
			tmp := t.TempDir()
			t.Setenv("METEOR_SERVE_ALLOWED_HOSTS", badEnv)
			root := NewRootCmd("test")
			var out bytes.Buffer
			root.SetOut(&out)
			root.SetErr(&out)
			root.SetArgs([]string{
				"--home-dir", tmp,
				"--state-db", filepath.Join(tmp, "state.db"),
				"serve",
				"--listen", "0.0.0.0:18439",
				"--auth-required=true",
			})
			err := root.Execute()
			if err == nil || !strings.Contains(err.Error(), "invalid allowed host") {
				t.Fatalf("expected invalid allowed host error for env %q, got %v", badEnv, err)
			}
		}
	})
}
