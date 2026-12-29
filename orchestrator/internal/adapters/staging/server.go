// SPDX-License-Identifier: MPL-2.0

package staging

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ErrNonLocalBindIP is returned when a requested staging bind IP is not assigned to any local interface.
var ErrNonLocalBindIP = errors.New("staging: bind IP is not assigned to any local network interface")

var listLocalInterfaceAddrs = net.InterfaceAddrs

// ServerOptions configures an ephemeral staging server listener, advertised host, and optional TLS 1.3 config.
type ServerOptions struct {
	BindIP        string
	AdvertiseAddr string
	TLSConfig     *tls.Config
}

// EphemeralServer serves SHA-256 verified non-secret installers over HTTP or HTTPS (TLS 1.3)
// bound strictly to a specific local unicast or loopback IP, on a random high port, protected
// by a per-deploy bearer token.
type EphemeralServer struct {
	httpServer    *http.Server
	listener      net.Listener
	token         string
	bindIP        string
	advertiseHost string
	scheme        string
	useTLS        bool
	artifacts     map[string]Artifact
}

// CheckLocalBindIP validates that bindIP is a specific unicast or loopback IP assigned to a local interface.
func CheckLocalBindIP(bindIP string) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(bindIP))
	if err != nil {
		return fmt.Errorf("staging: invalid bind IP %q: %w", bindIP, err)
	}
	if addr.IsUnspecified() || addr.IsMulticast() {
		return fmt.Errorf("staging: bind IP %q must be a specific unicast or loopback address (wildcard forbidden)", bindIP)
	}
	target := addr.Unmap()

	ifAddrs, err := listLocalInterfaceAddrs()
	if err != nil {
		return fmt.Errorf("staging: list local interface addresses: %w", err)
	}
	for _, ifAddr := range ifAddrs {
		var ip net.IP
		switch v := ifAddr.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		local, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		local = local.Unmap()
		if local == target {
			return nil
		}
		if target.IsLoopback() && local.IsLoopback() && target.Is4() == local.Is4() {
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrNonLocalBindIP, target.String())
}

// StartEphemeralServer binds an ephemeral HTTP staging server to bindIP (rejecting unspecified
// addresses such as 0.0.0.0 or ::) and serves only the registered non-secret artifacts.
func StartEphemeralServer(bindIP string, artifacts []Artifact) (*EphemeralServer, error) {
	return StartEphemeralServerWithOptions(ServerOptions{BindIP: bindIP}, artifacts)
}

// StartEphemeralServerWithOptions binds an ephemeral staging server using opts, validating that
// BindIP belongs to a local interface and enabling TLS 1.3 when opts.TLSConfig is provided.
func StartEphemeralServerWithOptions(opts ServerOptions, artifacts []Artifact) (*EphemeralServer, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(opts.BindIP))
	if err != nil {
		return nil, fmt.Errorf("staging: invalid bind IP %q: %w", opts.BindIP, err)
	}
	if addr.IsUnspecified() || addr.IsMulticast() {
		return nil, fmt.Errorf("staging: bind IP %q must be a specific unicast or loopback address (wildcard forbidden)", opts.BindIP)
	}
	if err := CheckLocalBindIP(addr.Unmap().String()); err != nil {
		return nil, err
	}

	advertiseHost := strings.TrimSpace(opts.AdvertiseAddr)
	if advertiseHost == "" {
		advertiseHost = addr.Unmap().String()
	} else {
		if strings.ContainsAny(advertiseHost, " \t\r\n/?#@") || strings.Contains(advertiseHost, "://") {
			return nil, fmt.Errorf("staging: invalid advertise address %q", opts.AdvertiseAddr)
		}
		if advIP, parseErr := netip.ParseAddr(advertiseHost); parseErr == nil {
			if advIP.IsUnspecified() || advIP.IsMulticast() {
				return nil, fmt.Errorf("staging: advertise IP %q must be a specific unicast or loopback address (wildcard forbidden)", opts.AdvertiseAddr)
			}
			advertiseHost = advIP.Unmap().String()
		} else if strings.ContainsAny(advertiseHost, ":[]") {
			return nil, fmt.Errorf("staging: invalid advertise hostname %q (must not include port or brackets)", opts.AdvertiseAddr)
		}
	}

	reg := make(map[string]Artifact, len(artifacts))
	for _, a := range artifacts {
		if err := validateArtifactName(a.Name); err != nil {
			return nil, err
		}
		if strings.TrimSpace(a.SHA256) == "" {
			return nil, fmt.Errorf("staging: artifact %q must have a non-empty SHA256 digest", a.Name)
		}
		info, err := os.Stat(a.Path)
		if err != nil || info.IsDir() {
			return nil, fmt.Errorf("staging: artifact %q path %q unavailable", a.Name, a.Path)
		}
		reg[a.Name] = a
	}

	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, fmt.Errorf("staging: generate bearer token: %w", err)
	}
	token := hex.EncodeToString(tokenBytes)

	ln, err := net.Listen("tcp", net.JoinHostPort(addr.Unmap().String(), "0"))
	if err != nil {
		return nil, fmt.Errorf("staging: listen on %s: %w", addr.Unmap().String(), err)
	}

	scheme := "http"
	useTLS := false
	if opts.TLSConfig != nil {
		tlsCfg := opts.TLSConfig.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS13 {
			tlsCfg.MinVersion = tls.VersionTLS13
		}
		ln = tls.NewListener(ln, tlsCfg)
		scheme = "https"
		useTLS = true
	}

	srv := &EphemeralServer{
		listener:      ln,
		token:         token,
		bindIP:        addr.Unmap().String(),
		advertiseHost: advertiseHost,
		scheme:        scheme,
		useTLS:        useTLS,
		artifacts:     reg,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/artifacts/", srv.handleArtifact)

	srv.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	srv.httpServer.SetKeepAlivesEnabled(false)

	go func() {
		if err := srv.httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = ln.Close()
		}
	}()

	return srv, nil
}

// Addr returns the host:port address the staging server is listening on.
func (s *EphemeralServer) Addr() string {
	return s.listener.Addr().String()
}

// AdvertiseAddr returns the host or IP advertised in generated artifact URLs.
func (s *EphemeralServer) AdvertiseAddr() string {
	return s.advertiseHost
}

// IsTLS reports whether the staging server is serving over TLS 1.3.
func (s *EphemeralServer) IsTLS() bool {
	return s.useTLS
}

// BaseURL returns the http(s)://host:port base URL of the staging server.
func (s *EphemeralServer) BaseURL() string {
	_, port, err := net.SplitHostPort(s.Addr())
	if err != nil {
		return s.scheme + "://" + s.Addr()
	}
	return fmt.Sprintf("%s://%s", s.scheme, net.JoinHostPort(s.advertiseHost, port))
}

// Token returns the per-deploy bearer token required for artifact downloads.
func (s *EphemeralServer) Token() string {
	return s.token
}

// ArtifactURL returns the download URL for a registered artifact name.
func (s *EphemeralServer) ArtifactURL(name string) (string, error) {
	if _, ok := s.artifacts[name]; !ok {
		return "", fmt.Errorf("staging: artifact %q is not registered", name)
	}
	return s.BaseURL() + "/artifacts/" + name, nil
}

// Artifact returns the registered metadata for an artifact name.
func (s *EphemeralServer) Artifact(name string) (Artifact, error) {
	art, ok := s.artifacts[name]
	if !ok {
		return Artifact{}, fmt.Errorf("staging: artifact %q is not registered", name)
	}
	return art, nil
}

// ArtifactSHA256 returns the expected lowercase SHA-256 hex digest for a registered artifact name.
func (s *EphemeralServer) ArtifactSHA256(name string) (string, error) {
	art, ok := s.artifacts[name]
	if !ok {
		return "", fmt.Errorf("staging: artifact %q is not registered", name)
	}
	return strings.ToLower(strings.TrimSpace(art.SHA256)), nil
}

// Close tears down the ephemeral staging server immediately, forcing socket closure if Shutdown times out.
func (s *EphemeralServer) Close(ctx context.Context) error {
	if s == nil || s.httpServer == nil {
		return nil
	}
	s.httpServer.SetKeepAlivesEnabled(false)
	if err := s.httpServer.Shutdown(ctx); err != nil {
		_ = s.httpServer.Close()
		return err
	}
	return nil
}

func (s *EphemeralServer) handleArtifact(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if !s.authorized(r.Header.Get("Authorization")) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="meteor-staging"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	name := strings.TrimPrefix(r.URL.Path, "/artifacts/")
	if name == "" || strings.Contains(name, "/") {
		http.NotFound(w, r)
		return
	}

	art, ok := s.artifacts[name]
	if !ok {
		http.NotFound(w, r)
		return
	}

	f, err := os.Open(art.Path)
	if err != nil {
		http.Error(w, "artifact unavailable", http.StatusInternalServerError)
		return
	}
	defer func() { _ = f.Close() }()

	// Re-verify SHA-256 on serve against both registered metadata and manifest.json (if present).
	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		http.Error(w, "artifact verification failed", http.StatusInternalServerError)
		return
	}
	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(actualSHA, art.SHA256) {
		http.Error(w, "artifact integrity mismatch", http.StatusInternalServerError)
		return
	}
	manifest, hasManifest, err := loadArtifactManifest(filepath.Dir(art.Path))
	if err != nil {
		http.Error(w, "artifact manifest verification failed", http.StatusInternalServerError)
		return
	}
	if hasManifest {
		if err := verifyAgainstManifest(manifest, art.Name, actualSHA); err != nil {
			http.Error(w, "artifact manifest integrity mismatch", http.StatusInternalServerError)
			return
		}
		if err := verifyAgainstManifest(manifest, art.Name, art.SHA256); err != nil {
			http.Error(w, "artifact manifest integrity mismatch", http.StatusInternalServerError)
			return
		}
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		http.Error(w, "artifact unavailable", http.StatusInternalServerError)
		return
	}

	info, err := f.Stat()
	if err != nil {
		http.Error(w, "artifact unavailable", http.StatusInternalServerError)
		return
	}

	w.Header().Set("X-Meteor-SHA256", art.SHA256)
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, art.Name, info.ModTime(), f)
}

func (s *EphemeralServer) authorized(authHeader string) bool {
	const prefix = "Bearer "
	if !strings.HasPrefix(authHeader, prefix) {
		return false
	}
	provided := strings.TrimPrefix(authHeader, prefix)
	return subtle.ConstantTimeCompare([]byte(provided), []byte(s.token)) == 1
}
