// SPDX-License-Identifier: MPL-2.0

package state

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

// runStatePortComplianceSuite verifies all v0.2 StatePort multi-user RBAC, owner isolation,
// and Purple Team triage/containment contracts against any StatePort implementation.
func runStatePortComplianceSuite(t *testing.T, ctx context.Context, store ports.StatePort) {
	t.Helper()

	// 1. Multi-user upsert & lookup.
	alice := &domain.UserRecord{Username: "alice", Role: domain.RoleOperator}
	if err := store.UpsertUser(ctx, alice); err != nil {
		t.Fatalf("UpsertUser(alice): %v", err)
	}
	if alice.ID == "" {
		t.Fatalf("expected generated ID for alice")
	}

	bob := &domain.UserRecord{Username: "bob", Role: domain.RoleViewer}
	if err := store.UpsertUser(ctx, bob); err != nil {
		t.Fatalf("UpsertUser(bob): %v", err)
	}

	// Upsert existing user preserves ID and updates role.
	aliceUpdate := &domain.UserRecord{Username: "alice", Role: domain.RoleAdmin}
	if err := store.UpsertUser(ctx, aliceUpdate); err != nil {
		t.Fatalf("UpsertUser(alice update): %v", err)
	}
	if aliceUpdate.ID != alice.ID {
		t.Fatalf("expected UpsertUser to preserve ID %q, got %q", alice.ID, aliceUpdate.ID)
	}
	gotAlice, err := store.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUserByUsername(alice): %v", err)
	}
	if gotAlice.Role != domain.RoleAdmin {
		t.Fatalf("expected updated role=admin, got %q", gotAlice.Role)
	}
	if _, err := store.GetUserByUsername(ctx, "nobody"); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing user, got %v", err)
	}

	// 2. API token hashing guard & validation (valid, expired, revoked, disabled user).
	if err := store.CreateAPIToken(ctx, &domain.APITokenRecord{
		UserID:    alice.ID,
		TokenHash: "plaintext-not-a-sha256-digest",
		Role:      domain.RoleAdmin,
	}); err == nil {
		t.Fatalf("expected CreateAPIToken to reject non-SHA256 plaintext token")
	}

	rawTok := "mtr_super_secret_token_value"
	sum := sha256.Sum256([]byte(rawTok))
	tokHash := hex.EncodeToString(sum[:])

	future := time.Now().UTC().Add(1 * time.Hour)
	tokRec := &domain.APITokenRecord{
		UserID:    alice.ID,
		Label:     "ci-runner",
		TokenHash: tokHash,
		Role:      domain.RoleAdmin,
		ExpiresAt: &future,
	}
	if err := store.CreateAPIToken(ctx, tokRec); err != nil {
		t.Fatalf("CreateAPIToken(valid): %v", err)
	}

	valUser, valTok, err := store.ValidateAPIToken(ctx, tokHash)
	if err != nil {
		t.Fatalf("ValidateAPIToken(valid): %v", err)
	}
	if valUser.ID != alice.ID || valTok.ID != tokRec.ID || valTok.LastUsedAt == nil {
		t.Fatalf("unexpected ValidateAPIToken result: user=%+v tok=%+v", valUser, valTok)
	}

	// Expired token must fail.
	expSum := sha256.Sum256([]byte("expired-token"))
	past := time.Now().UTC().Add(-1 * time.Minute)
	if err := store.CreateAPIToken(ctx, &domain.APITokenRecord{
		UserID:    alice.ID,
		TokenHash: hex.EncodeToString(expSum[:]),
		Role:      domain.RoleAdmin,
		ExpiresAt: &past,
	}); err != nil {
		t.Fatalf("CreateAPIToken(expired): %v", err)
	}
	if _, _, err := store.ValidateAPIToken(ctx, hex.EncodeToString(expSum[:])); err == nil {
		t.Fatalf("expected expired token validation to fail")
	}

	// Revoked token must fail.
	revSum := sha256.Sum256([]byte("revoked-token"))
	revokedAt := time.Now().UTC()
	if err := store.CreateAPIToken(ctx, &domain.APITokenRecord{
		UserID:    alice.ID,
		TokenHash: hex.EncodeToString(revSum[:]),
		Role:      domain.RoleAdmin,
		RevokedAt: &revokedAt,
	}); err != nil {
		t.Fatalf("CreateAPIToken(revoked): %v", err)
	}
	if _, _, err := store.ValidateAPIToken(ctx, hex.EncodeToString(revSum[:])); err == nil {
		t.Fatalf("expected revoked token validation to fail")
	}

	// Disabled user token must fail.
	bobSum := sha256.Sum256([]byte("bob-token"))
	if err := store.CreateAPIToken(ctx, &domain.APITokenRecord{
		UserID:    bob.ID,
		TokenHash: hex.EncodeToString(bobSum[:]),
		Role:      domain.RoleViewer,
	}); err != nil {
		t.Fatalf("CreateAPIToken(bob): %v", err)
	}
	if err := store.UpsertUser(ctx, &domain.UserRecord{Username: "bob", Role: domain.RoleViewer, Disabled: true}); err != nil {
		t.Fatalf("UpsertUser(disable bob): %v", err)
	}
	if _, _, err := store.ValidateAPIToken(ctx, hex.EncodeToString(bobSum[:])); err == nil {
		t.Fatalf("expected disabled user token validation to fail")
	}

	// 3. Multi-user range owner isolation.
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:  "range-alice",
		Name:     "alice-lab",
		Status:   "running",
		OwnerID:  alice.ID,
		Topology: sampleTopology("alice-lab"),
	}); err != nil {
		t.Fatalf("SaveRange(alice): %v", err)
	}
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID:  "range-bob",
		Name:     "bob-lab",
		Status:   "running",
		OwnerID:  bob.ID,
		Topology: sampleTopology("bob-lab"),
	}); err != nil {
		t.Fatalf("SaveRange(bob): %v", err)
	}

	aliceRanges, err := store.ListRangesByOwner(ctx, alice.ID)
	if err != nil {
		t.Fatalf("ListRangesByOwner(alice): %v", err)
	}
	if len(aliceRanges) != 1 || aliceRanges[0].RangeID != "range-alice" || aliceRanges[0].OwnerID != alice.ID {
		t.Fatalf("unexpected alice ranges: %+v", aliceRanges)
	}
	bobRanges, err := store.ListRangesByOwner(ctx, bob.ID)
	if err != nil {
		t.Fatalf("ListRangesByOwner(bob): %v", err)
	}
	if len(bobRanges) != 1 || bobRanges[0].RangeID != "range-bob" {
		t.Fatalf("unexpected bob ranges: %+v", bobRanges)
	}

	// 4. Purple Team RecordTriage & RecordContainment timing and persistence.
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	alertedAt := t0.Add(10 * time.Second)
	if err := store.RecordMTTD(ctx, domain.MTTDRecord{
		RangeID:          "range-alice",
		TaskID:           "step-t1082",
		TargetHost:       "10.250.0.10",
		MitreTechniqueID: "T1082",
		CommandHash:      "sha256:cmd1",
		StartedAt:        t0,
		AlertedAt:        &alertedAt,
		SIEMProvider:     "wazuh",
	}); err != nil {
		t.Fatalf("RecordMTTD: %v", err)
	}

	triagedAt := alertedAt.Add(25 * time.Second)
	triaged, err := store.RecordTriage(ctx, "range-alice", "step-t1082", "soc-analyst-1", "Validated true positive", triagedAt)
	if err != nil {
		t.Fatalf("RecordTriage: %v", err)
	}
	if triaged.TriagedAt == nil || !triaged.TriagedAt.Equal(triagedAt) {
		t.Fatalf("unexpected TriagedAt: %+v", triaged)
	}
	if triaged.MTTTSec != 25.0 || triaged.TriageAnalyst != "soc-analyst-1" || triaged.TriageNotes != "Validated true positive" {
		t.Fatalf("unexpected triage fields: %+v", triaged)
	}
	if triaged.SIEMProvider != "wazuh" {
		t.Fatalf("expected SIEMProvider=wazuh preserved, got %q", triaged.SIEMProvider)
	}

	containedAt := alertedAt.Add(90 * time.Second)
	contained, err := store.RecordContainment(ctx, "range-alice", "step-t1082", "ir-lead", "isolated VLAN port", containedAt)
	if err != nil {
		t.Fatalf("RecordContainment: %v", err)
	}
	if contained.ContainedAt == nil || !contained.ContainedAt.Equal(containedAt) {
		t.Fatalf("unexpected ContainedAt: %+v", contained)
	}
	if contained.MTTCSec != 90.0 || contained.ContainmentAction != "isolated VLAN port" || contained.ContainmentAnalyst != "ir-lead" {
		t.Fatalf("unexpected containment fields: %+v", contained)
	}
	if contained.TriageAnalyst != "soc-analyst-1" {
		t.Fatalf("expected TriageAnalyst preserved independently from ContainmentAnalyst, got %q", contained.TriageAnalyst)
	}

	// Re-calling RecordMTTD with AlertedAt == nil must not wipe existing AlertedAt.
	if err := store.RecordMTTD(ctx, domain.MTTDRecord{
		RangeID:          "range-alice",
		TaskID:           "step-t1082",
		TargetHost:       "10.250.0.10",
		MitreTechniqueID: "T1082",
		CommandHash:      "sha256:cmd1",
		StartedAt:        t0,
	}); err != nil {
		t.Fatalf("RecordMTTD(nil AlertedAt upsert): %v", err)
	}
	afterReUpsert, err := store.ListMTTD(ctx, "range-alice")
	if err != nil || len(afterReUpsert) != 1 || afterReUpsert[0].AlertedAt == nil || !afterReUpsert[0].AlertedAt.Equal(alertedAt) {
		t.Fatalf("expected existing AlertedAt preserved on RecordMTTD upsert with nil AlertedAt, got %+v err=%v", afterReUpsert, err)
	}
	if afterReUpsert[0].ContainmentAnalyst != "ir-lead" || afterReUpsert[0].TriageAnalyst != "soc-analyst-1" {
		t.Fatalf("expected triage/containment analysts preserved, got %+v", afterReUpsert[0])
	}

	// Missing record must return ErrNotFound.
	if _, err := store.RecordTriage(ctx, "range-alice", "missing-task", "a", "n", triagedAt); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing triage task, got %v", err)
	}
	if _, err := store.RecordContainment(ctx, "range-alice", "missing-task", "a", "act", containedAt); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing containment task, got %v", err)
	}

	// Clean up test ranges.
	if err := store.DeleteRange(ctx, "range-alice"); err != nil {
		t.Fatalf("DeleteRange(range-alice): %v", err)
	}
	if err := store.DeleteRange(ctx, "range-bob"); err != nil {
		t.Fatalf("DeleteRange(range-bob): %v", err)
	}
}

func TestPostgresDSNParsingAndDetection(t *testing.T) {
	cases := []struct {
		name     string
		dsn      string
		isPG     bool
		wantErr  bool
		wantHost string
		wantPort string
		wantDB   string
		wantSSL  string
	}{
		{
			name:     "postgres url with explicit port and sslmode",
			dsn:      "postgres://meteor:supersecret@db.internal:5433/meteor_prod?sslmode=require",
			isPG:     true,
			wantHost: "db.internal",
			wantPort: "5433",
			wantDB:   "meteor_prod",
			wantSSL:  "require",
		},
		{
			name:     "postgresql url default port",
			dsn:      "postgresql://localhost/meteor",
			isPG:     true,
			wantHost: "localhost",
			wantPort: "5432",
			wantDB:   "meteor",
			wantSSL:  "prefer",
		},
		{
			name:     "libpq key value dsn",
			dsn:      "host=10.0.0.5 port=6432 user=meteor password=secret dbname=ranges sslmode=verify-full",
			isPG:     true,
			wantHost: "10.0.0.5",
			wantPort: "6432",
			wantDB:   "ranges",
			wantSSL:  "verify-full",
		},
		{
			name:    "sqlite file path",
			dsn:     "/var/lib/meteor/.meteor.db",
			isPG:    false,
			wantErr: true,
		},
		{
			name:    "missing database name in url",
			dsn:     "postgres://localhost:5432/",
			isPG:    true,
			wantErr: true,
		},
		{
			name:    "empty dsn",
			dsn:     "   ",
			isPG:    false,
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsPostgresDSN(tc.dsn); got != tc.isPG {
				t.Fatalf("IsPostgresDSN(%q)=%v, want %v", tc.dsn, got, tc.isPG)
			}
			info, err := ParsePostgresDSN(tc.dsn)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected ParsePostgresDSN(%q) error, got %+v", tc.dsn, info)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParsePostgresDSN(%q) unexpected error: %v", tc.dsn, err)
			}
			if info.Host != tc.wantHost || info.Port != tc.wantPort || info.Database != tc.wantDB || info.SSLMode != tc.wantSSL {
				t.Fatalf("unexpected parsed info: %+v", info)
			}
			// Verify keyring identifier never leaks plaintext passwords.
			acct := keyringAccountForPostgres(info)
			if strings.Contains(acct, "supersecret") || strings.Contains(acct, "secret") || !strings.HasPrefix(acct, "pg-") {
				t.Fatalf("unexpected keyring account %q", acct)
			}
		})
	}
}

func TestOpenStoreFactoryAndPostgresKeyResolution(t *testing.T) {
	// 1. OpenStore routes SQLite path with explicit key file.
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "factory.db")
	keyPath := filepath.Join(dir, "keys", "master.key")
	st, err := OpenStore(dbPath, keyPath)
	if err != nil {
		t.Fatalf("OpenStore(sqlite): %v", err)
	}
	if StoreMode(st) != "sqlite" {
		t.Fatalf("expected StoreMode=sqlite, got %q", StoreMode(st))
	}
	if closer, ok := st.(io.Closer); ok {
		_ = closer.Close()
	}
	if info, err := os.Stat(keyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 key file at %q, err=%v", keyPath, err)
	}

	// 2. OpenStore rejects empty DSN.
	if _, err := OpenStore("", ""); err == nil {
		t.Fatalf("expected error for empty DSN")
	}

	// 3. OpenPostgres rejects malformed DSN before dialing and never leaks plaintext passwords.
	if _, err := OpenPostgres("postgres://localhost/", PostgresOptions{}); err == nil {
		t.Fatalf("expected error for postgres DSN without dbname")
	}
	if _, err := ParsePostgresDSN("postgres://meteor:SuperSecretPass99!@bad host/meteor"); err == nil {
		t.Fatalf("expected error for malformed postgres DSN URL")
	} else if strings.Contains(err.Error(), "SuperSecretPass99!") {
		t.Fatalf("malformed DSN error leaked plaintext password: %q", err.Error())
	}

	// 4. resolvePostgresSecretsKey supports explicit key, key file, and METEOR_STATE_KEY env var.
	rawKey := make([]byte, 32)
	for i := range rawKey {
		rawKey[i] = byte(i + 1)
	}
	pgInfo := PostgresDSNInfo{Host: "localhost", Port: "5432", Database: "meteor", SSLMode: "disable"}

	gotExplicit, err := resolvePostgresSecretsKey(nil, pgInfo, PostgresOptions{SecretsKey: rawKey})
	if err != nil || len(gotExplicit) != 32 {
		t.Fatalf("resolvePostgresSecretsKey(explicit): err=%v len=%d", err, len(gotExplicit))
	}
	if _, err := resolvePostgresSecretsKey(nil, pgInfo, PostgresOptions{SecretsKey: []byte("too-short")}); err == nil {
		t.Fatalf("expected error for invalid SecretsKey length")
	}

	t.Setenv(envStateSecretsKey, base64.StdEncoding.EncodeToString(rawKey))
	gotEnv, err := resolvePostgresSecretsKey(nil, pgInfo, PostgresOptions{})
	if err != nil || hex.EncodeToString(gotEnv) != hex.EncodeToString(rawKey) {
		t.Fatalf("resolvePostgresSecretsKey(env base64): err=%v", err)
	}

	t.Setenv(envStateSecretsKey, hex.EncodeToString(rawKey))
	gotHex, err := resolvePostgresSecretsKey(nil, pgInfo, PostgresOptions{})
	if err != nil || hex.EncodeToString(gotHex) != hex.EncodeToString(rawKey) {
		t.Fatalf("resolvePostgresSecretsKey(env hex): err=%v", err)
	}
}

// recordingDriver is a lightweight pure-Go database/sql driver used to verify PostgreSQL GORM
// dialect SQL generation, schema migration DDL, and connection pool settings without CGO or a live daemon.
type recordingDriver struct {
	mu      sync.Mutex
	queries []string
}

func (d *recordingDriver) Open(_ string) (driver.Conn, error) {
	return &recordingConn{drv: d}, nil
}

type recordingConn struct{ drv *recordingDriver }

func (c *recordingConn) Prepare(query string) (driver.Stmt, error) {
	c.drv.mu.Lock()
	c.drv.queries = append(c.drv.queries, query)
	c.drv.mu.Unlock()
	return &recordingStmt{query: query}, nil
}
func (c *recordingConn) Close() error              { return nil }
func (c *recordingConn) Begin() (driver.Tx, error) { return &recordingTx{}, nil }

func (c *recordingConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.drv.mu.Lock()
	c.drv.queries = append(c.drv.queries, query)
	c.drv.mu.Unlock()
	return driver.RowsAffected(1), nil
}

func (c *recordingConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.drv.mu.Lock()
	c.drv.queries = append(c.drv.queries, query)
	c.drv.mu.Unlock()
	if strings.Contains(strings.ToUpper(query), "CURRENT_DATABASE()") {
		return &singleRow{cols: []string{"current_database"}, vals: []driver.Value{"meteor_test"}}, nil
	}
	if strings.Contains(strings.ToUpper(query), "COUNT(*)") {
		return &singleRow{cols: []string{"count"}, vals: []driver.Value{int64(0)}}, nil
	}
	return &emptyRows{}, nil
}

type recordingStmt struct{ query string }

func (s *recordingStmt) Close() error  { return nil }
func (s *recordingStmt) NumInput() int { return -1 }
func (s *recordingStmt) Exec(_ []driver.Value) (driver.Result, error) {
	return driver.RowsAffected(1), nil
}
func (s *recordingStmt) Query(_ []driver.Value) (driver.Rows, error) {
	return &emptyRows{}, nil
}

type recordingTx struct{}

func (t *recordingTx) Commit() error   { return nil }
func (t *recordingTx) Rollback() error { return nil }

type emptyRows struct{}

func (r *emptyRows) Columns() []string           { return []string{"col"} }
func (r *emptyRows) Close() error                { return nil }
func (r *emptyRows) Next(_ []driver.Value) error { return io.EOF }

type singleRow struct {
	cols []string
	vals []driver.Value
	done bool
}

func (r *singleRow) Columns() []string { return r.cols }
func (r *singleRow) Close() error      { return nil }
func (r *singleRow) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	copy(dest, r.vals)
	return nil
}

var (
	registerRecDriverOnce sync.Once
	sharedRecDriver       = &recordingDriver{}
)

func TestPostgresDialectMigrationAndPoolingSQL(t *testing.T) {
	registerRecDriverOnce.Do(func() {
		sql.Register("meteor_pg_recorder", sharedRecDriver)
	})
	sharedRecDriver.mu.Lock()
	sharedRecDriver.queries = nil
	sharedRecDriver.mu.Unlock()

	sqlDB, err := sql.Open("meteor_pg_recorder", "test")
	if err != nil {
		t.Fatalf("sql.Open recorder: %v", err)
	}
	defer func() { _ = sqlDB.Close() }()

	rawKey := make([]byte, 32)
	dialector := postgres.New(postgres.Config{
		Conn:                 sqlDB,
		PreferSimpleProtocol: true,
	})
	info := PostgresDSNInfo{Host: "pg.local", Port: "5432", Database: "meteor_test", SSLMode: "require"}
	pgStore, err := openPostgresWithDialector(dialector, info, PostgresOptions{
		MaxOpenConns:    40,
		MaxIdleConns:    15,
		ConnMaxLifetime: 20 * time.Minute,
		SecretsKey:      rawKey,
	})
	if err != nil {
		t.Fatalf("openPostgresWithDialector: %v", err)
	}
	defer func() { _ = pgStore.Close() }()

	if StoreMode(pgStore) != "postgres" {
		t.Fatalf("expected StoreMode=postgres, got %q", StoreMode(pgStore))
	}
	if opts := pgStore.Options(); opts.MaxOpenConns != 40 || opts.MaxIdleConns != 15 || opts.ConnMaxLifetime != 20*time.Minute {
		t.Fatalf("unexpected PostgresOptions: %+v", opts)
	}

	sharedRecDriver.mu.Lock()
	joined := strings.Join(sharedRecDriver.queries, "\n")
	sharedRecDriver.mu.Unlock()

	for _, table := range []string{"ranges", "mttd_records", "range_secrets", "execution_logs", "agent_heartbeats", "users", "api_tokens"} {
		if !strings.Contains(joined, table) {
			t.Fatalf("expected PostgreSQL AutoMigrate DDL to reference table %q, queries:\n%s", table, joined)
		}
	}
	// Verify range_secrets uses PostgreSQL bytea, never SQLite-specific blob.
	if strings.Contains(strings.ToLower(joined), " blob") {
		t.Fatalf("PostgreSQL DDL must not contain SQLite-only BLOB type:\n%s", joined)
	}
	if !strings.Contains(strings.ToLower(joined), "bytea") {
		t.Fatalf("expected PostgreSQL DDL to use bytea for binary secrets:\n%s", joined)
	}

	// Verify DryRun query generation uses PostgreSQL $1 placeholders for RBAC queries.
	dryDB, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{
		DryRun: true,
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("gorm DryRun open: %v", err)
	}
	stmt := dryDB.Where("owner_id = ?", "usr_123").Find(&[]rangeModel{}).Statement
	if !strings.Contains(stmt.SQL.String(), "$1") {
		t.Fatalf("expected PostgreSQL $1 parameter placeholder, got %q", stmt.SQL.String())
	}
}

func TestPostgresLiveIntegration(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("METEOR_TEST_POSTGRES_DSN"))
	if dsn == "" {
		t.Skip("METEOR_TEST_POSTGRES_DSN not set; skipping live PostgreSQL integration test")
	}
	keyPath := filepath.Join(t.TempDir(), "pg-test.key")
	store, err := OpenPostgres(dsn, PostgresOptions{
		MaxOpenConns:   10,
		MaxIdleConns:   5,
		SecretsKeyPath: keyPath,
	})
	if err != nil {
		t.Fatalf("OpenPostgres(live): %v", err)
	}
	defer func() { _ = store.Close() }()

	runStatePortComplianceSuite(t, context.Background(), store)
}
