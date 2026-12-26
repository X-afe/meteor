// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

const (
	defaultRangeAccessCacheTTL = 5 * time.Second
	maxRangeAccessCacheEntries = 1024
)

type cachedRangeOwner struct {
	ownerID   string
	exists    bool
	expiresAt time.Time
}

// Config controls the METEOR HTTP REST + WebSocket API server.
type Config struct {
	ListenAddr         string
	AuthRequired       bool
	CORSAllowedOrigins []string
	WebDir             string
	TLSCertFile        string
	TLSKeyFile         string
	C2Resolver         func(ctx context.Context, rangeID string) ports.AgentC2Port
}

// Server exposes the multi-user METEOR REST API, RFC 6455 WebSocket event stream,
// and optional static SPA dashboard.
type Server struct {
	store ports.StatePort
	cfg   Config
	hub   *EventHub

	c2Mu      sync.RWMutex
	c2Clients map[string]ports.AgentC2Port

	rangeAccessMu       sync.RWMutex
	rangeAccessCacheTTL time.Duration
	rangeAccessCache    map[string]cachedRangeOwner

	srvMu      sync.Mutex
	httpServer *http.Server
	listener   net.Listener
	handler    http.Handler
}

// NewServer constructs a configured METEOR API Server backed by store.
func NewServer(store ports.StatePort, cfg Config) (*Server, error) {
	if store == nil {
		return nil, fmt.Errorf("api: StatePort must not be nil")
	}
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = "127.0.0.1:8080"
	}
	if (cfg.TLSCertFile == "") != (cfg.TLSKeyFile == "") {
		return nil, fmt.Errorf("api: both tls-cert and tls-key must be set together")
	}
	if cfg.WebDir != "" {
		info, err := os.Stat(cfg.WebDir)
		if err != nil {
			return nil, fmt.Errorf("api: stat web-dir %q: %w", cfg.WebDir, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("api: web-dir %q is not a directory", cfg.WebDir)
		}
	}

	s := &Server{
		store:               store,
		cfg:                 cfg,
		hub:                 NewEventHub(),
		c2Clients:           make(map[string]ports.AgentC2Port),
		rangeAccessCacheTTL: defaultRangeAccessCacheTTL,
		rangeAccessCache:    make(map[string]cachedRangeOwner),
	}
	s.hub.setRangeAccessChecker(s.checkHubRangeAccess)
	s.handler = s.buildHandler()
	return s, nil
}

func (s *Server) setRangeAccessCacheTTL(ttl time.Duration) {
	s.rangeAccessMu.Lock()
	s.rangeAccessCacheTTL = ttl
	s.rangeAccessCache = make(map[string]cachedRangeOwner)
	s.rangeAccessMu.Unlock()
}

func (s *Server) invalidateRangeAccessCache(rangeID string) {
	s.rangeAccessMu.Lock()
	delete(s.rangeAccessCache, rangeID)
	s.rangeAccessMu.Unlock()
}

func (s *Server) setCachedRangeOwnerLocked(now time.Time, rangeID string, entry cachedRangeOwner) {
	if _, exists := s.rangeAccessCache[rangeID]; !exists && len(s.rangeAccessCache) >= maxRangeAccessCacheEntries {
		for k, v := range s.rangeAccessCache {
			if !now.Before(v.expiresAt) {
				delete(s.rangeAccessCache, k)
			}
		}
		if len(s.rangeAccessCache) >= maxRangeAccessCacheEntries {
			clear(s.rangeAccessCache)
		}
	}
	s.rangeAccessCache[rangeID] = entry
}

func (s *Server) checkHubRangeAccess(ctx context.Context, user *domain.UserRecord, rangeID string) bool {
	if !s.cfg.AuthRequired {
		return true
	}
	if user == nil {
		return false
	}
	if user.Role == domain.RoleAdmin {
		return true
	}

	now := time.Now()
	s.rangeAccessMu.RLock()
	ttl := s.rangeAccessCacheTTL
	entry, ok := s.rangeAccessCache[rangeID]
	s.rangeAccessMu.RUnlock()
	if ok && now.Before(entry.expiresAt) {
		return entry.exists && entry.ownerID != "" && entry.ownerID == user.ID
	}

	rs, err := s.store.GetRange(ctx, rangeID)
	if err != nil {
		if errors.Is(err, ports.ErrNotFound) {
			s.rangeAccessMu.Lock()
			s.setCachedRangeOwnerLocked(now, rangeID, cachedRangeOwner{
				exists:    false,
				expiresAt: now.Add(ttl),
			})
			s.rangeAccessMu.Unlock()
		}
		return false
	}

	s.rangeAccessMu.Lock()
	s.setCachedRangeOwnerLocked(now, rangeID, cachedRangeOwner{
		ownerID:   rs.OwnerID,
		exists:    true,
		expiresAt: now.Add(ttl),
	})
	s.rangeAccessMu.Unlock()
	return rs.OwnerID != "" && rs.OwnerID == user.ID
}

// Hub returns the server's WebSocket EventHub for publishing real-time range events.
func (s *Server) Hub() *EventHub {
	return s.hub
}

// Handler returns the configured root http.Handler (suitable for net/http/httptest).
func (s *Server) Handler() http.Handler {
	return s.handler
}

// AttachC2 binds a live AgentC2Port to rangeID so control and agent status endpoints can query it.
func (s *Server) AttachC2(rangeID string, c2Port ports.AgentC2Port) {
	s.c2Mu.Lock()
	if c2Port == nil {
		delete(s.c2Clients, rangeID)
	} else {
		s.c2Clients[rangeID] = c2Port
	}
	s.c2Mu.Unlock()
}

// DetachC2 removes any explicitly attached AgentC2Port for rangeID.
func (s *Server) DetachC2(rangeID string) {
	s.c2Mu.Lock()
	delete(s.c2Clients, rangeID)
	s.c2Mu.Unlock()
}

func (s *Server) resolveC2(ctx context.Context, rangeID string) ports.AgentC2Port {
	s.c2Mu.RLock()
	attached := s.c2Clients[rangeID]
	s.c2Mu.RUnlock()
	if attached != nil {
		return attached
	}
	if s.cfg.C2Resolver != nil {
		return s.cfg.C2Resolver(ctx, rangeID)
	}
	return nil
}

// Start binds the configured TCP address and begins serving HTTP (or TLS 1.3 HTTPS) in a background goroutine.
func (s *Server) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.srvMu.Lock()
	if s.httpServer != nil {
		s.srvMu.Unlock()
		return fmt.Errorf("api: server already started")
	}
	s.srvMu.Unlock()

	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("api: listen %q: %w", s.cfg.ListenAddr, err)
	}

	httpSrv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}

	if s.cfg.TLSCertFile != "" {
		cert, err := tls.LoadX509KeyPair(s.cfg.TLSCertFile, s.cfg.TLSKeyFile)
		if err != nil {
			_ = ln.Close()
			return fmt.Errorf("api: load TLS certificate: %w", err)
		}
		httpSrv.TLSConfig = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
		}
		ln = tls.NewListener(ln, httpSrv.TLSConfig)
	}

	s.srvMu.Lock()
	if s.httpServer != nil {
		s.srvMu.Unlock()
		_ = ln.Close()
		return fmt.Errorf("api: server already started")
	}
	s.listener = ln
	s.httpServer = httpSrv
	s.srvMu.Unlock()

	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = err
		}
	}()
	return nil
}

// Addr returns the bound listener address after Start, or ListenAddr if not yet started.
func (s *Server) Addr() string {
	s.srvMu.Lock()
	defer s.srvMu.Unlock()
	if s.listener != nil {
		return s.listener.Addr().String()
	}
	return s.cfg.ListenAddr
}

// Shutdown gracefully closes active WebSocket streams, drains HTTP requests, and closes the listener.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.hub != nil {
		s.hub.Close()
	}
	s.srvMu.Lock()
	srv := s.httpServer
	s.srvMu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()

	// Unauthenticated health probe (enables UI AuthGate discovery).
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)

	// Authenticated identity and admin token management.
	mux.HandleFunc("GET /api/v1/auth/me", s.requireRole(domain.RoleViewer, s.handleAuthMe))
	mux.HandleFunc("POST /api/v1/auth/tokens", s.requireRole(domain.RoleAdmin, s.handleCreateToken))

	// Range inspection (viewer+, owner-scoped for non-admins).
	mux.HandleFunc("GET /api/v1/ranges", s.requireRole(domain.RoleViewer, s.handleListRanges))
	mux.HandleFunc("GET /api/v1/ranges/{id}", s.requireRole(domain.RoleViewer, s.handleGetRange))
	mux.HandleFunc("GET /api/v1/ranges/{id}/topology", s.requireRole(domain.RoleViewer, s.handleGetTopology))
	mux.HandleFunc("GET /api/v1/ranges/{id}/mttd", s.requireRole(domain.RoleViewer, s.handleGetMTTD))
	mux.HandleFunc("GET /api/v1/ranges/{id}/logs", s.requireRole(domain.RoleViewer, s.handleGetLogs))

	// Purple Team scoring mutations, live C2 control, and admin ownership management.
	mux.HandleFunc("POST /api/v1/ranges/{id}/triage", s.requireRole(domain.RoleOperator, s.handleRecordTriage))
	mux.HandleFunc("POST /api/v1/ranges/{id}/contain", s.requireRole(domain.RoleOperator, s.handleRecordContain))
	mux.HandleFunc("POST /api/v1/ranges/{id}/c2/control", s.requireRole(domain.RoleOperator, s.handleC2Control))
	mux.HandleFunc("PATCH /api/v1/ranges/{id}/owner", s.requireRole(domain.RoleAdmin, s.handleSetRangeOwner))

	// Real-time RFC 6455 WebSocket stream.
	mux.HandleFunc("GET /ws/events", s.handleWSEvents)

	// Return structured JSON 404 for unknown API or WS paths so SPA fallback never shadows them.
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		writeJSONError(w, http.StatusNotFound, "api endpoint not found")
	})
	mux.HandleFunc("/ws/", func(w http.ResponseWriter, _ *http.Request) {
		writeJSONError(w, http.StatusNotFound, "websocket endpoint not found")
	})

	if strings.TrimSpace(s.cfg.WebDir) != "" {
		mux.Handle("/", newSPAHandler(s.cfg.WebDir))
	}

	return s.securityAndCORSMiddleware(mux)
}

func (s *Server) securityAndCORSMiddleware(next http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(s.cfg.CORSAllowedOrigins))
	for _, origin := range s.cfg.CORSAllowedOrigins {
		norm := strings.TrimRight(strings.TrimSpace(origin), "/")
		// Refuse any wildcard origin pattern so Bearer credentials are never exposed broadly cross-origin.
		if norm == "" || strings.Contains(norm, "*") {
			continue
		}
		allowed[norm] = struct{}{}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")

		origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
		if origin != "" {
			if _, ok := allowed[origin]; ok {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, OPTIONS")
				if r.Method == http.MethodOptions {
					w.WriteHeader(http.StatusNoContent)
					return
				}
			} else if r.Method == http.MethodOptions {
				writeJSONError(w, http.StatusForbidden, "origin not allowed")
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func newSPAHandler(webDir string) http.Handler {
	absRoot, err := filepath.Abs(webDir)
	if err != nil {
		absRoot = filepath.Clean(webDir)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/ws/") {
			writeJSONError(w, http.StatusNotFound, "endpoint not found")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if hasDotDotSegment(r.URL.Path) {
			writeJSONError(w, http.StatusForbidden, "invalid asset path")
			return
		}

		root, err := os.OpenRoot(absRoot)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "dashboard directory unavailable")
			return
		}
		defer func() { _ = root.Close() }()

		cleanURLPath := path.Clean("/" + r.URL.Path)
		relPath := strings.TrimPrefix(cleanURLPath, "/")

		if relPath != "" && relPath != "." {
			f, openErr := root.Open(relPath)
			if openErr == nil {
				info, statErr := f.Stat()
				if statErr == nil && !info.IsDir() {
					http.ServeContent(w, r, info.Name(), info.ModTime(), f)
					_ = f.Close()
					return
				}
				_ = f.Close()
			} else if !errors.Is(openErr, os.ErrNotExist) {
				// Reject symlink escapes or unreadable paths rather than falling back to index.html.
				writeJSONError(w, http.StatusForbidden, "invalid asset path")
				return
			}
		}

		idx, err := root.Open("index.html")
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				writeJSONError(w, http.StatusNotFound, "dashboard index.html not found")
				return
			}
			writeJSONError(w, http.StatusForbidden, "dashboard index.html unavailable")
			return
		}
		defer func() { _ = idx.Close() }()
		info, err := idx.Stat()
		if err != nil || info.IsDir() {
			writeJSONError(w, http.StatusNotFound, "dashboard index.html not found")
			return
		}
		http.ServeContent(w, r, "index.html", info.ModTime(), idx)
	})
}

func hasDotDotSegment(rawPath string) bool {
	for _, seg := range strings.Split(strings.ReplaceAll(rawPath, "\\", "/"), "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}
