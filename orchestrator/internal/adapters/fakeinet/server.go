// SPDX-License-Identifier: MPL-2.0

package fakeinet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/pki"
)

// EventKind identifies the protocol source of a FakeInternet telemetry event.
type EventKind string

const (
	EventKindDNS  EventKind = "dns"
	EventKindHTTP EventKind = "http"
)

// Event is the unified structured telemetry record emitted by DNS and HTTP/HTTPS responders.
type Event struct {
	Kind      EventKind   `json:"kind"`
	Timestamp time.Time   `json:"timestamp"`
	DNS       *QueryEvent `json:"dns,omitempty"`
	HTTP      *HTTPEvent  `json:"http,omitempty"`
}

// Stats aggregates DNS and HTTP/HTTPS counters across FakeInternet.
type Stats struct {
	DNS         DNSStats  `json:"dns"`
	HTTP        HTTPStats `json:"http"`
	TotalEvents int64     `json:"total_events"`
}

// Config configures the combined FakeInternet node (DNS UDP/TCP + HTTP + HTTPS).
type Config struct {
	// BindIP is the specific unicast or loopback IP to bind services on when explicit ListenAddr/HTTPAddr/HTTPSAddr are omitted.
	BindIP string `yaml:"bind_ip,omitempty" json:"bind_ip,omitempty"`
	// AllowWildcard explicitly permits binding to 0.0.0.0 or :: (rejected by default).
	AllowWildcard bool `yaml:"allow_wildcard,omitempty" json:"allow_wildcard,omitempty"`
	// DNSPort is the port for UDP+TCP DNS (0 selects an ephemeral port; negative disables DNS).
	DNSPort int `yaml:"dns_port,omitempty" json:"dns_port,omitempty"`
	// HTTPPort is the port for HTTP (0 selects an ephemeral port; negative disables HTTP).
	HTTPPort int `yaml:"http_port,omitempty" json:"http_port,omitempty"`
	// HTTPSPort is the port for HTTPS (0 selects an ephemeral port; negative disables HTTPS).
	HTTPSPort int `yaml:"https_port,omitempty" json:"https_port,omitempty"`
	// SinkholeIP is the catch-all IPv4 address for unmatched DNS A queries (defaults to BindIP if IPv4).
	SinkholeIP string `yaml:"sinkhole_ip,omitempty" json:"sinkhole_ip,omitempty"`
	// SinkholeIPv6 is the optional catch-all IPv6 address for unmatched DNS AAAA queries.
	SinkholeIPv6 string `yaml:"sinkhole_ipv6,omitempty" json:"sinkhole_ipv6,omitempty"`
	// LogFile optionally writes every Event as JSONL to disk.
	LogFile string `yaml:"log_file,omitempty" json:"log_file,omitempty"`
	// DNS configures custom DNS records, TTLs, and address overrides.
	DNS DNSConfig `yaml:"dns,omitempty" json:"dns,omitempty"`
	// HTTP configures custom HTTP/HTTPS routes, headers, and TLS options.
	HTTP HTTPConfig `yaml:"http,omitempty" json:"http,omitempty"`
	// RangePKI optionally provides a Range CA to sign HTTPS certificates.
	RangePKI *pki.RangePKI `yaml:"-" json:"-"`
	// OnEvent receives live telemetry events from all active responders.
	OnEvent func(Event) `yaml:"-" json:"-"`
}

// LoadConfigFile parses a YAML or JSON FakeInternet configuration file.
func LoadConfigFile(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("fakeinet: read config %q: %w", path, err)
	}
	var cfg Config
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".json" {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return Config{}, fmt.Errorf("fakeinet: decode JSON config %q: %w", path, err)
		}
		return cfg, nil
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("fakeinet: decode YAML config %q: %w", path, err)
	}
	return cfg, nil
}

// FakeInternet manages the atomic lifecycle of the DNS (UDP+TCP), HTTP, and HTTPS responders
// along with unified event capture and optional JSONL audit logging.
type FakeInternet struct {
	cfg     Config
	dnsSrv  *DNSServer
	httpSrv *HTTPServer

	mu          sync.RWMutex
	events      []Event
	lifecycleMu sync.Mutex
	started     bool
	closed      bool
	stopCtx     chan struct{}
	logMu       sync.Mutex
	logFile     *os.File
	closeOnce   sync.Once
	closeErr    error
}

// New validates cfg and prepares a FakeInternet instance without binding sockets yet.
func New(cfg Config) (*FakeInternet, error) {
	normalized, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}

	f := &FakeInternet{
		cfg: normalized,
	}

	if normalized.DNS.ListenAddr != "" {
		dnsCfg := normalized.DNS
		dnsCfg.OnEvent = f.handleEvent
		dnsSrv, err := NewDNSServer(dnsCfg)
		if err != nil {
			return nil, err
		}
		f.dnsSrv = dnsSrv
	}

	if normalized.HTTP.HTTPAddr != "" || normalized.HTTP.HTTPSAddr != "" {
		httpCfg := normalized.HTTP
		httpCfg.OnEvent = f.handleEvent
		httpSrv, err := NewHTTPServer(httpCfg)
		if err != nil {
			return nil, err
		}
		f.httpSrv = httpSrv
	}

	if f.dnsSrv == nil && f.httpSrv == nil {
		return nil, fmt.Errorf("fakeinet: at least one responder (DNS, HTTP, or HTTPS) must be enabled")
	}

	return f, nil
}

func normalizeConfig(cfg Config) (Config, error) {
	bindIP := strings.TrimSpace(cfg.BindIP)
	if bindIP != "" {
		addr, err := validateBindIP(bindIP, cfg.AllowWildcard)
		if err != nil {
			return Config{}, fmt.Errorf("fakeinet: %w", err)
		}
		bindIP = addr.String()
		cfg.BindIP = bindIP
	}

	if cfg.AllowWildcard {
		cfg.DNS.AllowWildcard = true
		cfg.HTTP.AllowWildcard = true
	}

	if cfg.DNS.ListenAddr == "" && cfg.DNSPort >= 0 && bindIP != "" {
		cfg.DNS.ListenAddr = net.JoinHostPort(bindIP, strconv.Itoa(cfg.DNSPort))
	}
	if cfg.DNS.DefaultIPv4 == "" {
		if strings.TrimSpace(cfg.SinkholeIP) != "" {
			cfg.DNS.DefaultIPv4 = strings.TrimSpace(cfg.SinkholeIP)
		} else if bindIP != "" {
			if addr, err := netip.ParseAddr(bindIP); err == nil && addr.Is4() && !addr.IsUnspecified() {
				cfg.DNS.DefaultIPv4 = bindIP
			}
		}
	}
	if cfg.DNS.DefaultIPv6 == "" && strings.TrimSpace(cfg.SinkholeIPv6) != "" {
		cfg.DNS.DefaultIPv6 = strings.TrimSpace(cfg.SinkholeIPv6)
	}

	if cfg.HTTP.HTTPAddr == "" && cfg.HTTPPort >= 0 && bindIP != "" {
		cfg.HTTP.HTTPAddr = net.JoinHostPort(bindIP, strconv.Itoa(cfg.HTTPPort))
	}
	if cfg.HTTP.HTTPSAddr == "" && cfg.HTTPSPort >= 0 && bindIP != "" {
		cfg.HTTP.HTTPSAddr = net.JoinHostPort(bindIP, strconv.Itoa(cfg.HTTPSPort))
	}
	if cfg.HTTP.RangePKI == nil && cfg.RangePKI != nil {
		cfg.HTTP.RangePKI = cfg.RangePKI
	}

	return cfg, nil
}

// Start opens the optional JSONL log file and atomically starts all configured responders.
// If any listener fails to bind, already-started resources are torn down before returning an error.
func (f *FakeInternet) Start(ctx context.Context) error {
	f.lifecycleMu.Lock()
	defer f.lifecycleMu.Unlock()

	if f.started {
		return fmt.Errorf("fakeinet: server already started")
	}
	if f.closed {
		return fmt.Errorf("fakeinet: server already closed")
	}

	if logPath := strings.TrimSpace(f.cfg.LogFile); logPath != "" {
		if dir := filepath.Dir(logPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return fmt.Errorf("fakeinet: create log directory %q: %w", dir, err)
			}
		}
		lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return fmt.Errorf("fakeinet: open audit log %q: %w", logPath, err)
		}
		f.logMu.Lock()
		f.logFile = lf
		f.logMu.Unlock()
	}

	cleanupOnFail := func() {
		if f.httpSrv != nil {
			_ = f.httpSrv.Close(context.Background())
		}
		if f.dnsSrv != nil {
			_ = f.dnsSrv.Close()
		}
		_ = f.closeLogFile()
	}

	if f.dnsSrv != nil {
		if err := f.dnsSrv.Start(); err != nil {
			cleanupOnFail()
			return err
		}
	}

	if f.httpSrv != nil {
		if err := f.httpSrv.Start(); err != nil {
			cleanupOnFail()
			return err
		}
	}

	stopCh := make(chan struct{})
	f.started = true
	f.stopCtx = stopCh

	if ctx != nil && ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = f.Close()
			case <-stopCh:
			}
		}()
	}

	return nil
}

// Close stops all active responders and flushes/closes the JSONL audit log idempotently.
// Concurrent callers block until teardown finishes and receive the same final error.
func (f *FakeInternet) Close() error {
	if f == nil {
		return nil
	}

	f.closeOnce.Do(func() {
		f.lifecycleMu.Lock()
		defer f.lifecycleMu.Unlock()

		f.closed = true
		if f.stopCtx != nil {
			close(f.stopCtx)
			f.stopCtx = nil
		}

		var errs []error
		if f.httpSrv != nil {
			if err := f.httpSrv.Close(context.Background()); err != nil {
				errs = append(errs, err)
			}
		}
		if f.dnsSrv != nil {
			if err := f.dnsSrv.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		if err := f.closeLogFile(); err != nil {
			errs = append(errs, err)
		}

		f.closeErr = errors.Join(errs...)
	})

	return f.closeErr
}

func (f *FakeInternet) closeLogFile() error {
	f.logMu.Lock()
	defer f.logMu.Unlock()
	if f.logFile == nil {
		return nil
	}
	err := f.logFile.Close()
	f.logFile = nil
	return err
}

func (f *FakeInternet) handleEvent(ev Event) {
	f.mu.Lock()
	f.events = append(f.events, ev)
	cb := f.cfg.OnEvent
	f.mu.Unlock()

	f.writeAuditLog(ev)

	if cb != nil {
		cb(ev)
	}
}

func (f *FakeInternet) writeAuditLog(ev Event) {
	f.logMu.Lock()
	defer f.logMu.Unlock()
	if f.logFile == nil {
		return
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	line = append(line, '\n')
	_, _ = f.logFile.Write(line)
}

// SnapshotEvents returns a thread-safe chronological copy of all captured DNS and HTTP/HTTPS events.
func (f *FakeInternet) SnapshotEvents() []Event {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]Event, len(f.events))
	copy(out, f.events)
	return out
}

// Stats returns aggregated counters across DNS and HTTP/HTTPS responders.
func (f *FakeInternet) Stats() Stats {
	var st Stats
	if f.dnsSrv != nil {
		st.DNS = f.dnsSrv.Stats()
	}
	if f.httpSrv != nil {
		st.HTTP = f.httpSrv.Stats()
	}
	f.mu.RLock()
	st.TotalEvents = int64(len(f.events))
	f.mu.RUnlock()
	return st
}

// DNSServer returns the underlying DNSServer (nil if disabled).
func (f *FakeInternet) DNSServer() *DNSServer { return f.dnsSrv }

// HTTPServer returns the underlying HTTPServer (nil if disabled).
func (f *FakeInternet) HTTPServer() *HTTPServer { return f.httpSrv }

// DNSUDPAddr returns the bound DNS UDP host:port address, or empty if disabled.
func (f *FakeInternet) DNSUDPAddr() string {
	if f.dnsSrv == nil {
		return ""
	}
	return f.dnsSrv.UDPAddr()
}

// DNSTCPAddr returns the bound DNS TCP host:port address, or empty if disabled.
func (f *FakeInternet) DNSTCPAddr() string {
	if f.dnsSrv == nil {
		return ""
	}
	return f.dnsSrv.TCPAddr()
}

// HTTPAddr returns the bound HTTP host:port address, or empty if disabled.
func (f *FakeInternet) HTTPAddr() string {
	if f.httpSrv == nil {
		return ""
	}
	return f.httpSrv.HTTPAddr()
}

// HTTPSAddr returns the bound HTTPS host:port address, or empty if disabled.
func (f *FakeInternet) HTTPSAddr() string {
	if f.httpSrv == nil {
		return ""
	}
	return f.httpSrv.HTTPSAddr()
}

// CAPEM returns the PEM-encoded CA certificate for verifying HTTPS responder connections.
func (f *FakeInternet) CAPEM() []byte {
	if f.httpSrv == nil {
		return nil
	}
	return f.httpSrv.CAPEM()
}

func validateBindIP(rawIP string, allowWildcard bool) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid bind IP %q: %w", rawIP, err)
	}
	addr = addr.Unmap()
	if addr.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("bind IP %q must not be multicast", rawIP)
	}
	if addr.IsUnspecified() && !allowWildcard {
		return netip.Addr{}, fmt.Errorf("bind IP %q must be a specific unicast or loopback address (wildcard forbidden without explicit opt-in)", rawIP)
	}
	return addr, nil
}

func validateBindListenAddr(listenAddr string, allowWildcard bool) (string, string, error) {
	trimmed := strings.TrimSpace(listenAddr)
	if trimmed == "" {
		return "", "", fmt.Errorf("listen address must not be empty")
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("invalid listen address %q: %w", listenAddr, err)
	}
	if strings.TrimSpace(host) == "" {
		if !allowWildcard {
			return "", "", fmt.Errorf("listen address %q must specify a concrete unicast or loopback IP (wildcard forbidden without explicit opt-in)", listenAddr)
		}
		return host, port, nil
	}
	addr, err := validateBindIP(host, allowWildcard)
	if err != nil {
		return "", "", err
	}
	return addr.String(), port, nil
}
