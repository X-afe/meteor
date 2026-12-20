// SPDX-License-Identifier: MPL-2.0

package fakeinet

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/pki"
)

const (
	maxBodyCaptureBytes = 1 << 20 // 1 MiB cap per request body
	maxSNICertCache     = 256
	defaultServerHeader = "nginx/1.24.0"
)

// minimalBenignMZStub is a minimal valid DOS MZ header stub (non-executable benign payload)
// matching INetSim's fake binary responder behavior for .exe downloads.
var minimalBenignMZStub = func() []byte {
	buf := make([]byte, 128)
	buf[0] = 'M'
	buf[1] = 'Z'
	buf[2] = 0x80 // bytes on last page
	buf[4] = 0x01 // pages in file
	buf[8] = 0x04 // header size in paragraphs
	copy(buf[64:], "METEOR FakeInet benign MZ stub\r\n")
	return buf
}()

// minimalICOStub is a minimal valid 1x1 32-bit ICO file header for .ico requests.
var minimalICOStub = []byte{
	0x00, 0x00, 0x01, 0x00, 0x01, 0x00, // ICONDIR: reserved, type=1 (ICO), count=1
	0x01, 0x01, 0x00, 0x00, 0x01, 0x00, // ICONDIRENTRY: 1x1, 0 colors, 1 plane
	0x20, 0x00, 0x30, 0x00, 0x00, 0x00, // 32 bpp, size=48 bytes
	0x16, 0x00, 0x00, 0x00, // offset=22
	// 40-byte BITMAPINFOHEADER + 4-byte BGRA pixel + 4-byte AND mask
	0x28, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
}

// RouteRule defines a custom HTTP/HTTPS responder rule matching host, method, and path.
type RouteRule struct {
	Host       string            `yaml:"host,omitempty" json:"host,omitempty"`
	Method     string            `yaml:"method,omitempty" json:"method,omitempty"`
	Path       string            `yaml:"path" json:"path"`
	StatusCode int               `yaml:"status_code,omitempty" json:"status_code,omitempty"`
	Headers    map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	Body       string            `yaml:"body,omitempty" json:"body,omitempty"`
}

// HTTPConfig configures the INetSim-compatible HTTP and HTTPS responders.
type HTTPConfig struct {
	// HTTPAddr is the host:port for plaintext HTTP (empty disables HTTP).
	HTTPAddr string `yaml:"http_addr,omitempty" json:"http_addr,omitempty"`
	// HTTPSAddr is the host:port for TLS 1.2/1.3 HTTPS (empty disables HTTPS).
	HTTPSAddr string `yaml:"https_addr,omitempty" json:"https_addr,omitempty"`
	// AllowWildcard permits binding to 0.0.0.0 or :: when explicitly opted in.
	AllowWildcard bool `yaml:"allow_wildcard,omitempty" json:"allow_wildcard,omitempty"`
	// ServerHeader overrides the HTTP Server response header (defaults to nginx/1.24.0).
	ServerHeader string `yaml:"server_header,omitempty" json:"server_header,omitempty"`
	// Routes defines ordered custom responders evaluated before INetSim extension defaults.
	Routes []RouteRule `yaml:"routes,omitempty" json:"routes,omitempty"`
	// TLSDNSNames adds extra DNS SANs to the generated HTTPS certificate.
	TLSDNSNames []string `yaml:"tls_dns_names,omitempty" json:"tls_dns_names,omitempty"`
	// TLSIPs adds extra IP SANs to the generated HTTPS certificate.
	TLSIPs []string `yaml:"tls_ips,omitempty" json:"tls_ips,omitempty"`
	// RangePKI optionally signs the HTTPS server and dynamic SNI certificates using the Range CA.
	RangePKI *pki.RangePKI `yaml:"-" json:"-"`
	// TLSConfig optionally overrides automatic ephemeral certificate generation.
	TLSConfig *tls.Config `yaml:"-" json:"-"`
	// OnEvent receives a live callback for every captured HTTP/HTTPS request.
	OnEvent func(Event) `yaml:"-" json:"-"`
}

// HTTPEvent captures structured telemetry for a single HTTP or HTTPS request.
type HTTPEvent struct {
	Timestamp     time.Time `json:"timestamp"`
	Scheme        string    `json:"scheme"`
	ClientIP      string    `json:"client_ip"`
	Host          string    `json:"host"`
	Method        string    `json:"method"`
	Path          string    `json:"path"`
	Query         string    `json:"query,omitempty"`
	UserAgent     string    `json:"user_agent"`
	StatusCode    int       `json:"status_code"`
	BodySHA256    string    `json:"body_sha256,omitempty"`
	BodySize      int64     `json:"body_size"`
	BodyTruncated bool      `json:"body_truncated,omitempty"`
}

// HTTPStats holds thread-safe request counters for HTTPServer.
type HTTPStats struct {
	TotalRequests int64            `json:"total_requests"`
	HTTPRequests  int64            `json:"http_requests"`
	HTTPSRequests int64            `json:"https_requests"`
	ByMethod      map[string]int64 `json:"by_method"`
	ByStatus      map[int]int64    `json:"by_status"`
}

// HTTPServer runs INetSim-compatible HTTP and HTTPS responders with structured telemetry capture.
type HTTPServer struct {
	cfg          HTTPConfig
	serverHeader string

	httpLn   net.Listener
	httpSrv  *http.Server
	httpsLn  net.Listener
	httpsSrv *http.Server

	certAuthority *pki.RangePKI
	caPEM         []byte
	defaultCert   tls.Certificate
	defaultCertPM []byte
	sniMu         sync.RWMutex
	sniCache      map[string]*tls.Certificate

	mu     sync.RWMutex
	events []HTTPEvent
	stats  HTTPStats
}

// NewHTTPServer validates cfg and constructs an HTTPServer ready to Start.
func NewHTTPServer(cfg HTTPConfig) (*HTTPServer, error) {
	if strings.TrimSpace(cfg.HTTPAddr) == "" && strings.TrimSpace(cfg.HTTPSAddr) == "" {
		return nil, fmt.Errorf("fakeinet http: at least one of http_addr or https_addr is required")
	}
	if strings.TrimSpace(cfg.HTTPAddr) != "" {
		if _, _, err := validateBindListenAddr(cfg.HTTPAddr, cfg.AllowWildcard); err != nil {
			return nil, fmt.Errorf("fakeinet http: %w", err)
		}
	}
	if strings.TrimSpace(cfg.HTTPSAddr) != "" {
		if _, _, err := validateBindListenAddr(cfg.HTTPSAddr, cfg.AllowWildcard); err != nil {
			return nil, fmt.Errorf("fakeinet https: %w", err)
		}
	}

	serverHdr := strings.TrimSpace(cfg.ServerHeader)
	if serverHdr == "" {
		serverHdr = defaultServerHeader
	}

	return &HTTPServer{
		cfg:          cfg,
		serverHeader: serverHdr,
		sniCache:     make(map[string]*tls.Certificate),
		stats: HTTPStats{
			ByMethod: make(map[string]int64),
			ByStatus: make(map[int]int64),
		},
	}, nil
}

// Start binds HTTP and/or HTTPS listeners and begins serving requests.
func (s *HTTPServer) Start() error {
	if strings.TrimSpace(s.cfg.HTTPAddr) != "" {
		ln, err := net.Listen("tcp", s.cfg.HTTPAddr)
		if err != nil {
			return fmt.Errorf("fakeinet http: listen %s: %w", s.cfg.HTTPAddr, err)
		}
		srv := &http.Server{
			Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serveRequest("http", w, r) }),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		s.httpLn = ln
		s.httpSrv = srv
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				_ = ln.Close()
			}
		}()
	}

	if strings.TrimSpace(s.cfg.HTTPSAddr) != "" {
		tlsCfg, err := s.prepareTLSConfig()
		if err != nil {
			_ = s.Close(context.Background())
			return fmt.Errorf("fakeinet https: %w", err)
		}

		rawLn, err := net.Listen("tcp", s.cfg.HTTPSAddr)
		if err != nil {
			_ = s.Close(context.Background())
			return fmt.Errorf("fakeinet https: listen %s: %w", s.cfg.HTTPSAddr, err)
		}
		tlsLn := tls.NewListener(rawLn, tlsCfg)
		srv := &http.Server{
			Handler:           http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serveRequest("https", w, r) }),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		s.httpsLn = tlsLn
		s.httpsSrv = srv
		go func() {
			if err := srv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				_ = tlsLn.Close()
			}
		}()
	}

	return nil
}

func (s *HTTPServer) prepareTLSConfig() (*tls.Config, error) {
	if s.cfg.TLSConfig != nil {
		cloned := s.cfg.TLSConfig.Clone()
		if cloned.MinVersion == 0 {
			cloned.MinVersion = tls.VersionTLS12
		}
		return cloned, nil
	}

	ca := s.cfg.RangePKI
	if ca == nil {
		var err error
		ca, err = pki.NewRangePKI("fakeinet", 24*time.Hour)
		if err != nil {
			return nil, fmt.Errorf("create ephemeral CA: %w", err)
		}
	}
	s.certAuthority = ca
	s.caPEM = ca.CAPEM()

	dnsNames := []string{"localhost", "*.local", "*.meteor.test", "*"}
	seenDNS := make(map[string]struct{}, len(dnsNames))
	for _, n := range dnsNames {
		seenDNS[n] = struct{}{}
	}
	addDNS := func(name string) {
		clean := strings.ToLower(strings.TrimSpace(name))
		if clean == "" {
			return
		}
		if _, ok := seenDNS[clean]; !ok {
			seenDNS[clean] = struct{}{}
			dnsNames = append(dnsNames, clean)
		}
	}
	for _, n := range s.cfg.TLSDNSNames {
		addDNS(n)
	}
	for _, rule := range s.cfg.Routes {
		if h := stripPort(rule.Host); h != "" && net.ParseIP(h) == nil {
			addDNS(h)
		}
	}

	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	seenIP := map[string]struct{}{"127.0.0.1": {}, "::1": {}}
	addIP := func(raw string) {
		addr, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			return
		}
		addr = addr.Unmap()
		if addr.IsUnspecified() {
			return
		}
		norm := addr.String()
		if _, ok := seenIP[norm]; !ok {
			seenIP[norm] = struct{}{}
			ips = append(ips, net.IP(addr.AsSlice()))
		}
	}
	if host, _, err := net.SplitHostPort(s.cfg.HTTPSAddr); err == nil {
		addIP(host)
	}
	for _, rawIP := range s.cfg.TLSIPs {
		addIP(rawIP)
	}

	bundle, err := ca.IssueServerCert("meteor-fakeinet", dnsNames, ips)
	if err != nil {
		return nil, fmt.Errorf("issue default server cert: %w", err)
	}
	pair, err := tls.X509KeyPair(bundle.CertPEM, bundle.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("load default server keypair: %w", err)
	}
	s.defaultCert = pair
	s.defaultCertPM = append([]byte(nil), bundle.CertPEM...)

	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.certificateForSNI(hello)
		},
	}, nil
}

func (s *HTTPServer) certificateForSNI(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello == nil || strings.TrimSpace(hello.ServerName) == "" || s.certAuthority == nil {
		return &s.defaultCert, nil
	}

	serverName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hello.ServerName), "."))
	if serverName == "" || net.ParseIP(serverName) != nil {
		return &s.defaultCert, nil
	}

	s.sniMu.RLock()
	if cached, ok := s.sniCache[serverName]; ok {
		s.sniMu.RUnlock()
		return cached, nil
	}
	s.sniMu.RUnlock()

	sanNames := []string{serverName}
	if parts := strings.Split(serverName, "."); len(parts) >= 2 {
		sanNames = append(sanNames, "*."+strings.Join(parts[1:], "."))
	}

	bundle, err := s.certAuthority.IssueServerCert(serverName, sanNames, nil)
	if err != nil {
		return &s.defaultCert, nil
	}
	pair, err := tls.X509KeyPair(bundle.CertPEM, bundle.KeyPEM)
	if err != nil {
		return &s.defaultCert, nil
	}

	s.sniMu.Lock()
	if len(s.sniCache) >= maxSNICertCache {
		// Evict cache cleanly to stay bounded under high-cardinality C2 DGA scans.
		s.sniCache = make(map[string]*tls.Certificate)
	}
	s.sniCache[serverName] = &pair
	s.sniMu.Unlock()

	return &pair, nil
}

// HTTPAddr returns the bound HTTP host:port address, or empty if HTTP is disabled.
func (s *HTTPServer) HTTPAddr() string {
	if s.httpLn == nil {
		return ""
	}
	return s.httpLn.Addr().String()
}

// HTTPSAddr returns the bound HTTPS host:port address, or empty if HTTPS is disabled.
func (s *HTTPServer) HTTPSAddr() string {
	if s.httpsLn == nil {
		return ""
	}
	return s.httpsLn.Addr().String()
}

// CAPEM returns the PEM-encoded CA certificate signing HTTPS responder certificates.
func (s *HTTPServer) CAPEM() []byte {
	if len(s.caPEM) == 0 {
		return nil
	}
	out := make([]byte, len(s.caPEM))
	copy(out, s.caPEM)
	return out
}

// CertPEM returns the PEM-encoded default HTTPS server leaf certificate.
func (s *HTTPServer) CertPEM() []byte {
	if len(s.defaultCertPM) == 0 {
		return nil
	}
	out := make([]byte, len(s.defaultCertPM))
	copy(out, s.defaultCertPM)
	return out
}

// Close gracefully shuts down HTTP and HTTPS listeners.
func (s *HTTPServer) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var errs []error
	if s.httpSrv != nil {
		s.httpSrv.SetKeepAlivesEnabled(false)
		if err := s.httpSrv.Shutdown(shutdownCtx); err != nil {
			_ = s.httpSrv.Close()
			errs = append(errs, err)
		}
	}
	if s.httpsSrv != nil {
		s.httpsSrv.SetKeepAlivesEnabled(false)
		if err := s.httpsSrv.Shutdown(shutdownCtx); err != nil {
			_ = s.httpsSrv.Close()
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Events returns a thread-safe copy of all captured HTTP/HTTPS events.
func (s *HTTPServer) Events() []HTTPEvent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]HTTPEvent, len(s.events))
	copy(out, s.events)
	return out
}

// Stats returns a thread-safe snapshot of HTTP/HTTPS responder statistics.
func (s *HTTPServer) Stats() HTTPStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	byMethod := make(map[string]int64, len(s.stats.ByMethod))
	for k, v := range s.stats.ByMethod {
		byMethod[k] = v
	}
	byStatus := make(map[int]int64, len(s.stats.ByStatus))
	for k, v := range s.stats.ByStatus {
		byStatus[k] = v
	}
	return HTTPStats{
		TotalRequests: s.stats.TotalRequests,
		HTTPRequests:  s.stats.HTTPRequests,
		HTTPSRequests: s.stats.HTTPSRequests,
		ByMethod:      byMethod,
		ByStatus:      byStatus,
	}
}

func (s *HTTPServer) serveRequest(scheme string, w http.ResponseWriter, r *http.Request) {
	var bodySHA string
	var bodySize int64
	var truncated bool

	if r.Body != nil {
		limited := io.LimitReader(r.Body, maxBodyCaptureBytes+1)
		data, err := io.ReadAll(limited)
		_ = r.Body.Close()
		if err == nil && len(data) > 0 {
			if int64(len(data)) > maxBodyCaptureBytes {
				truncated = true
				data = data[:maxBodyCaptureBytes]
			}
			bodySize = int64(len(data))
			sum := sha256.Sum256(data)
			bodySHA = hex.EncodeToString(sum[:])
		}
	}

	statusCode, headers, payload := s.matchResponse(r)

	w.Header().Set("Server", s.serverHeader)
	for k, v := range headers {
		w.Header().Set(k, v)
	}
	w.WriteHeader(statusCode)
	if r.Method != http.MethodHead && len(payload) > 0 {
		_, _ = w.Write(payload)
	}

	ev := HTTPEvent{
		Timestamp:     time.Now().UTC(),
		Scheme:        scheme,
		ClientIP:      stripPort(r.RemoteAddr),
		Host:          r.Host,
		Method:        r.Method,
		Path:          r.URL.Path,
		Query:         r.URL.RawQuery,
		UserAgent:     r.UserAgent(),
		StatusCode:    statusCode,
		BodySHA256:    bodySHA,
		BodySize:      bodySize,
		BodyTruncated: truncated,
	}
	s.recordEvent(ev)
}

func (s *HTTPServer) recordEvent(ev HTTPEvent) {
	s.mu.Lock()
	s.events = append(s.events, ev)
	s.stats.TotalRequests++
	if ev.Scheme == "https" {
		s.stats.HTTPSRequests++
	} else {
		s.stats.HTTPRequests++
	}
	s.stats.ByMethod[ev.Method]++
	s.stats.ByStatus[ev.StatusCode]++
	cb := s.cfg.OnEvent
	s.mu.Unlock()

	if cb != nil {
		evCopy := ev
		cb(Event{
			Kind:      EventKindHTTP,
			Timestamp: ev.Timestamp,
			HTTP:      &evCopy,
		})
	}
}

func (s *HTTPServer) matchResponse(r *http.Request) (int, map[string]string, []byte) {
	reqHost := strings.ToLower(stripPort(r.Host))
	for _, rule := range s.cfg.Routes {
		if !matchRoute(rule, reqHost, r.Method, r.URL.Path) {
			continue
		}
		status := rule.StatusCode
		if status <= 0 {
			status = http.StatusOK
		}
		hdrs := make(map[string]string, len(rule.Headers)+1)
		hasContentType := false
		for k, v := range rule.Headers {
			hdrs[k] = v
			if strings.EqualFold(k, "Content-Type") {
				hasContentType = true
			}
		}
		if !hasContentType {
			hdrs["Content-Type"] = "text/plain; charset=utf-8"
		}
		return status, hdrs, []byte(rule.Body)
	}

	return defaultINetSimResponse(r.URL.Path)
}

func matchRoute(rule RouteRule, reqHost, reqMethod, reqPath string) bool {
	if hostPattern := strings.ToLower(stripPort(rule.Host)); hostPattern != "" && hostPattern != "*" {
		if strings.HasPrefix(hostPattern, "*.") {
			suffix := hostPattern[1:] // ".example.com"
			if !strings.HasSuffix(reqHost, suffix) || len(reqHost) <= len(suffix) {
				return false
			}
		} else if reqHost != hostPattern {
			return false
		}
	}

	if methodPattern := strings.TrimSpace(rule.Method); methodPattern != "" && methodPattern != "*" {
		if !strings.EqualFold(reqMethod, methodPattern) {
			return false
		}
	}

	pathPattern := strings.TrimSpace(rule.Path)
	if pathPattern == "" || pathPattern == "*" {
		return true
	}
	if strings.HasSuffix(pathPattern, "*") {
		prefix := strings.TrimSuffix(pathPattern, "*")
		return strings.HasPrefix(reqPath, prefix)
	}
	return reqPath == pathPattern
}

func defaultINetSimResponse(urlPath string) (int, map[string]string, []byte) {
	ext := strings.ToLower(path.Ext(urlPath))
	switch ext {
	case ".exe":
		body := make([]byte, len(minimalBenignMZStub))
		copy(body, minimalBenignMZStub)
		return http.StatusOK, map[string]string{
			"Content-Type": "application/octet-stream",
		}, body
	case ".ps1":
		return http.StatusOK, map[string]string{
			"Content-Type": "text/plain; charset=utf-8",
		}, []byte("Write-Output \"METEOR FakeInet PowerShell responder\"\r\n")
	case ".sh":
		return http.StatusOK, map[string]string{
			"Content-Type": "text/x-shellscript; charset=utf-8",
		}, []byte("#!/bin/sh\necho \"METEOR FakeInet shell responder\"\n")
	case ".json":
		return http.StatusOK, map[string]string{
			"Content-Type": "application/json; charset=utf-8",
		}, []byte(`{"status":"ok","service":"meteor-fakeinet"}`)
	case ".xml":
		return http.StatusOK, map[string]string{
			"Content-Type": "application/xml; charset=utf-8",
		}, []byte(`<?xml version="1.0" encoding="UTF-8"?><response><status>ok</status><service>meteor-fakeinet</service></response>`)
	case ".txt":
		return http.StatusOK, map[string]string{
			"Content-Type": "text/plain; charset=utf-8",
		}, []byte("METEOR FakeInet text responder\n")
	case ".js":
		return http.StatusOK, map[string]string{
			"Content-Type": "application/javascript; charset=utf-8",
		}, []byte("// METEOR FakeInet JS responder\n(function(){return \"ok\";})();\n")
	case ".ico":
		body := make([]byte, len(minimalICOStub))
		copy(body, minimalICOStub)
		return http.StatusOK, map[string]string{
			"Content-Type": "image/x-icon",
		}, body
	case ".html", ".htm":
		return http.StatusOK, map[string]string{
			"Content-Type": "text/html; charset=utf-8",
		}, []byte("<!DOCTYPE html><html><head><title>METEOR FakeInet</title></head><body><h1>OK</h1><p>METEOR FakeInet HTTP Responder</p></body></html>\n")
	default:
		return http.StatusOK, map[string]string{
			"Content-Type": "text/html; charset=utf-8",
		}, []byte("<!DOCTYPE html><html><head><title>METEOR FakeInet</title></head><body><h1>OK</h1><p>METEOR FakeInet HTTP Responder</p></body></html>\n")
	}
}

func stripPort(hostPort string) string {
	trimmed := strings.TrimSpace(hostPort)
	if trimmed == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(trimmed)
	if err != nil {
		return strings.Trim(trimmed, "[]")
	}
	return host
}
