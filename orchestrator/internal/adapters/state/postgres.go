// SPDX-License-Identifier: MPL-2.0

package state

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zalando/go-keyring"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

var _ ports.StatePort = (*PostgresStore)(nil)

const (
	defaultPGMaxOpenConns    = 25
	defaultPGMaxIdleConns    = 10
	defaultPGConnMaxLifetime = 30 * time.Minute
	defaultPGConnMaxIdleTime = 5 * time.Minute
	envStateSecretsKey       = "METEOR_STATE_KEY"
)

// PostgresOptions configures PostgreSQL connection pooling and secrets encryption key sourcing.
type PostgresOptions struct {
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
	ConnMaxIdleTime time.Duration
	SecretsKeyPath  string
	SecretsKey      []byte
}

func (o PostgresOptions) withDefaults() PostgresOptions {
	if o.MaxOpenConns <= 0 {
		o.MaxOpenConns = defaultPGMaxOpenConns
	}
	if o.MaxIdleConns <= 0 {
		o.MaxIdleConns = defaultPGMaxIdleConns
	}
	if o.MaxIdleConns > o.MaxOpenConns {
		o.MaxIdleConns = o.MaxOpenConns
	}
	if o.ConnMaxLifetime <= 0 {
		o.ConnMaxLifetime = defaultPGConnMaxLifetime
	}
	if o.ConnMaxIdleTime <= 0 {
		o.ConnMaxIdleTime = defaultPGConnMaxIdleTime
	}
	return o
}

// PostgresDSNInfo holds non-sensitive parsed metadata from a PostgreSQL DSN.
type PostgresDSNInfo struct {
	Host     string
	Port     string
	Database string
	SSLMode  string
}

// PostgresStore implements ports.StatePort using GORM and the pure-Go pgx/v5 PostgreSQL driver.
type PostgresStore struct {
	*gormStore
	db     *gorm.DB
	dsn    PostgresDSNInfo
	encKey []byte
	opts   PostgresOptions
}

// IsPostgresDSN reports whether dsnOrPath looks like a PostgreSQL connection URL or libpq DSN.
func IsPostgresDSN(dsnOrPath string) bool {
	trimmed := strings.TrimSpace(dsnOrPath)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
		return true
	}
	return strings.Contains(lower, "host=") && strings.Contains(lower, "dbname=")
}

// ParsePostgresDSN validates a PostgreSQL URL or libpq key=value DSN and extracts non-secret metadata.
func ParsePostgresDSN(dsn string) (PostgresDSNInfo, error) {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return PostgresDSNInfo{}, fmt.Errorf("state: postgres DSN must not be empty")
	}

	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			// Never embed raw DSN text (which may contain credentials) in returned errors.
			var urlErr *url.Error
			if errors.As(err, &urlErr) && urlErr.Err != nil {
				return PostgresDSNInfo{}, fmt.Errorf("state: invalid postgres DSN URL: %s", urlErr.Err.Error())
			}
			return PostgresDSNInfo{}, fmt.Errorf("state: invalid postgres DSN URL")
		}
		if u.Hostname() == "" {
			return PostgresDSNInfo{}, fmt.Errorf("state: postgres DSN URL must include a host")
		}
		dbName := strings.TrimPrefix(u.Path, "/")
		if dbName == "" {
			return PostgresDSNInfo{}, fmt.Errorf("state: postgres DSN URL must include a database name")
		}
		port := u.Port()
		if port == "" {
			port = "5432"
		}
		sslMode := u.Query().Get("sslmode")
		if sslMode == "" {
			sslMode = "prefer"
		}
		return PostgresDSNInfo{
			Host:     u.Hostname(),
			Port:     port,
			Database: dbName,
			SSLMode:  sslMode,
		}, nil
	}

	fields := strings.Fields(trimmed)
	kv := make(map[string]string, len(fields))
	for _, f := range fields {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			continue
		}
		kv[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), "'\"")
	}
	if kv["host"] == "" || kv["dbname"] == "" {
		return PostgresDSNInfo{}, fmt.Errorf("state: postgres DSN must be a postgres:// URL or contain host= and dbname=")
	}
	port := kv["port"]
	if port == "" {
		port = "5432"
	}
	sslMode := kv["sslmode"]
	if sslMode == "" {
		sslMode = "prefer"
	}
	return PostgresDSNInfo{
		Host:     kv["host"],
		Port:     port,
		Database: kv["dbname"],
		SSLMode:  sslMode,
	}, nil
}

// OpenPostgres connects to PostgreSQL via the pure-Go pgx/v5 driver, configures connection pooling,
// applies AutoMigrate schema migrations, and loads the AES-256-GCM secrets master key.
func OpenPostgres(dsn string, opts PostgresOptions) (*PostgresStore, error) {
	info, err := ParsePostgresDSN(dsn)
	if err != nil {
		return nil, err
	}
	return openPostgresWithDialector(postgres.Open(strings.TrimSpace(dsn)), info, opts)
}

func openPostgresWithDialector(dialector gorm.Dialector, info PostgresDSNInfo, opts PostgresOptions) (*PostgresStore, error) {
	opts = opts.withDefaults()

	db, err := gorm.Open(dialector, &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return nil, fmt.Errorf("state: open postgres (%s:%s/%s): %w", info.Host, info.Port, info.Database, err)
	}

	sqlDB, err := db.DB()
	if err != nil {
		return nil, fmt.Errorf("state: unwrap postgres sql.DB: %w", err)
	}
	sqlDB.SetMaxOpenConns(opts.MaxOpenConns)
	sqlDB.SetMaxIdleConns(opts.MaxIdleConns)
	sqlDB.SetConnMaxLifetime(opts.ConnMaxLifetime)
	sqlDB.SetConnMaxIdleTime(opts.ConnMaxIdleTime)

	if err := autoMigrateAll(db); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("state: auto-migrate postgres schema: %w", err)
	}

	encKey, err := resolvePostgresSecretsKey(db, info, opts)
	if err != nil {
		_ = sqlDB.Close()
		return nil, err
	}

	gs := &gormStore{
		db:     db,
		encKey: encKey,
		mode:   "postgres",
	}

	return &PostgresStore{
		gormStore: gs,
		db:        db,
		dsn:       info,
		encKey:    encKey,
		opts:      opts,
	}, nil
}

// Mode returns the storage backend mode identifier ("postgres").
func (s *PostgresStore) Mode() string {
	return "postgres"
}

// Options returns the effective connection pooling options configured on this PostgresStore.
func (s *PostgresStore) Options() PostgresOptions {
	if s == nil {
		return PostgresOptions{}
	}
	return s.opts
}

// Close closes the underlying PostgreSQL connection pool.
func (s *PostgresStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	sqlDB, err := s.db.DB()
	if err != nil {
		return fmt.Errorf("state: unwrap postgres sql.DB for close: %w", err)
	}
	return sqlDB.Close()
}

// OpenStore opens either a PostgreSQL store (when dsnOrPath is a postgres:// or postgresql:// DSN)
// or a pure-Go SQLite store (when dsnOrPath is a local path or :memory:).
func OpenStore(dsnOrPath string, keyPath string) (ports.StatePort, error) {
	trimmed := strings.TrimSpace(dsnOrPath)
	if trimmed == "" {
		return nil, fmt.Errorf("state: dsn or path must not be empty")
	}
	if IsPostgresDSN(trimmed) {
		return OpenPostgres(trimmed, PostgresOptions{
			SecretsKeyPath: strings.TrimSpace(keyPath),
		})
	}
	return OpenSQLiteWithKeyPath(trimmed, strings.TrimSpace(keyPath))
}

// StoreMode reports "postgres" or "sqlite" for an active StatePort implementation.
func StoreMode(store ports.StatePort) string {
	type modeReporter interface {
		Mode() string
	}
	if mr, ok := store.(modeReporter); ok {
		return mr.Mode()
	}
	return "sqlite"
}

func resolvePostgresSecretsKey(db *gorm.DB, info PostgresDSNInfo, opts PostgresOptions) ([]byte, error) {
	if len(opts.SecretsKey) > 0 {
		if len(opts.SecretsKey) != 32 {
			return nil, fmt.Errorf("state: postgres SecretsKey must be 32 bytes (got %d)", len(opts.SecretsKey))
		}
		return append([]byte(nil), opts.SecretsKey...), nil
	}

	if kp := strings.TrimSpace(opts.SecretsKeyPath); kp != "" {
		return loadOrCreateExplicitKeyFile(kp)
	}

	if envVal := strings.TrimSpace(os.Getenv(envStateSecretsKey)); envVal != "" {
		key, err := decodeMasterKeyString(envVal)
		if err != nil {
			return nil, fmt.Errorf("state: invalid %s: %w", envStateSecretsKey, err)
		}
		return key, nil
	}

	account := keyringAccountForPostgres(info)
	fallbackPath := defaultPostgresKeyPath(account)

	if raw, err := os.ReadFile(fallbackPath); err == nil {
		if len(raw) != 32 {
			return nil, fmt.Errorf("state: invalid encryption key length in %q (%d bytes, expected 32)", fallbackPath, len(raw))
		}
		if chmodErr := os.Chmod(fallbackPath, 0o600); chmodErr != nil {
			return nil, fmt.Errorf("state: chmod encryption key %q: %w", fallbackPath, chmodErr)
		}
		return raw, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("state: read encryption key %q: %w", fallbackPath, err)
	}

	hasRanges, hasSecrets, err := hasExistingState(db)
	if err != nil {
		return nil, err
	}

	kr := currentKeyring()
	if encoded, err := kr.Get(secretsKeyringService, account); err == nil {
		raw, decErr := base64.StdEncoding.DecodeString(encoded)
		if decErr == nil && len(raw) == 32 {
			return raw, nil
		}
		return nil, fmt.Errorf("state: invalid encryption key stored in OS keyring for %q", account)
	} else if errors.Is(err, keyring.ErrNotFound) {
		if hasSecrets {
			return nil, fmt.Errorf(
				"state: existing encrypted range_secrets in postgres %s/%s cannot be decrypted because master key is missing",
				info.Host,
				info.Database,
			)
		}
		key := make([]byte, 32)
		if _, randErr := io.ReadFull(rand.Reader, key); randErr != nil {
			return nil, fmt.Errorf("state: generate encryption key: %w", randErr)
		}
		if setErr := kr.Set(secretsKeyringService, account, base64.StdEncoding.EncodeToString(key)); setErr == nil {
			return key, nil
		} else if hasRanges || hasSecrets {
			return nil, fmt.Errorf("state: OS keyring unavailable (%w) for existing postgres state", setErr)
		} else {
			warnHeadlessKeyFallback(fallbackPath, setErr)
			return loadOrCreateExplicitKeyFileWithMaterial(fallbackPath, key)
		}
	} else if hasRanges || hasSecrets {
		return nil, fmt.Errorf("state: OS keyring unavailable (%w) for existing postgres state", err)
	} else {
		warnHeadlessKeyFallback(fallbackPath, err)
		return loadOrCreateExplicitKeyFile(fallbackPath)
	}
}

func loadOrCreateExplicitKeyFileWithMaterial(keyPath string, key []byte) ([]byte, error) {
	dir := filepath.Dir(keyPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("state: create encryption key directory %q: %w", dir, err)
		}
	}
	return writeFallbackKeyFile(keyPath, key)
}

func keyringAccountForPostgres(info PostgresDSNInfo) string {
	// Never include credentials in keyring identifiers.
	seed := fmt.Sprintf("pg:%s:%s/%s", strings.ToLower(info.Host), info.Port, info.Database)
	sum := sha256.Sum256([]byte(seed))
	return "pg-" + hex.EncodeToString(sum[:])[:24]
}

func defaultPostgresKeyPath(account string) string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ".meteor-" + account + ".key"
	}
	return filepath.Join(home, ".meteor", account+".key")
}

func decodeMasterKeyString(raw string) ([]byte, error) {
	if dec, err := hex.DecodeString(raw); err == nil && len(dec) == 32 {
		return dec, nil
	}
	if dec, err := base64.StdEncoding.DecodeString(raw); err == nil && len(dec) == 32 {
		return dec, nil
	}
	return nil, fmt.Errorf("expected 32-byte key encoded as 64-char hex or base64")
}
