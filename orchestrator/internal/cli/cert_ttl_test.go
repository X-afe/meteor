// SPDX-License-Identifier: MPL-2.0

package cli

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/adapters/pki"
	"github.com/X-afe/meteor/orchestrator/internal/adapters/state"
	"github.com/X-afe/meteor/orchestrator/internal/core/domain"
	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

func makeExpiredCAPEM(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "expired-range-ca"},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(-24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create expired cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestLoadRangePKIRejectsExpiredCA(t *testing.T) {
	certPEM, keyPEM := makeExpiredCAPEM(t)
	store := stubSecretsState{secrets: domain.RangeSecrets{CACertPEM: certPEM, CAKeyPEM: keyPEM}}
	_, _, err := loadRangePKI(context.Background(), store, "old-lab")
	if !errors.Is(err, pki.ErrCAExpired) {
		t.Fatalf("expected pki.ErrCAExpired, got %v", err)
	}
	if !strings.Contains(err.Error(), "meteor destroy --range old-lab") || !strings.Contains(err.Error(), "--cert-ttl") {
		t.Fatalf("expected actionable destroy + --cert-ttl guidance, got %v", err)
	}
}

func TestCLIStatusAndExpiredDoctorCheck(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "meteor.db")
	homeDir := filepath.Join(tmp, "meteor-home")
	store, err := state.OpenSQLite(dbPath)
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "valid-lab",
		Name:    "valid-lab",
		Status:  "running",
	}); err != nil {
		t.Fatalf("SaveRange valid: %v", err)
	}
	validPKI, err := pki.NewRangePKI("valid-lab", 72*time.Hour)
	if err != nil {
		t.Fatalf("NewRangePKI: %v", err)
	}
	vCert, vKey, _ := validPKI.ExportCA()
	if err := store.SaveRangeSecrets(ctx, domain.RangeSecrets{
		RangeID:   "valid-lab",
		CACertPEM: vCert,
		CAKeyPEM:  vKey,
	}); err != nil {
		t.Fatalf("SaveRangeSecrets valid: %v", err)
	}

	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "expiring-lab",
		Name:    "expiring-lab",
		Status:  "running",
	}); err != nil {
		t.Fatalf("SaveRange expiring: %v", err)
	}
	expiringPKI, err := pki.NewRangePKI("expiring-lab", 30*time.Minute)
	if err != nil {
		t.Fatalf("NewRangePKI expiring: %v", err)
	}
	xCert, xKey, _ := expiringPKI.ExportCA()
	if err := store.SaveRangeSecrets(ctx, domain.RangeSecrets{
		RangeID:   "expiring-lab",
		CACertPEM: xCert,
		CAKeyPEM:  xKey,
	}); err != nil {
		t.Fatalf("SaveRangeSecrets expiring: %v", err)
	}

	if err := store.SaveRange(ctx, ports.RangeState{
		RangeID: "expired-lab",
		Name:    "expired-lab",
		Status:  "running",
	}); err != nil {
		t.Fatalf("SaveRange expired: %v", err)
	}
	eCert, eKey := makeExpiredCAPEM(t)
	if err := store.SaveRangeSecrets(ctx, domain.RangeSecrets{
		RangeID:   "expired-lab",
		CACertPEM: eCert,
		CAKeyPEM:  eKey,
	}); err != nil {
		t.Fatalf("SaveRangeSecrets expired: %v", err)
	}

	out, err := executeCLI(t, "status", "--home-dir", homeDir, "--state-db", dbPath)
	if err != nil {
		t.Fatalf("status failed: %v", err)
	}
	if !strings.Contains(out, "valid-lab") || !strings.Contains(out, "valid until") {
		t.Fatalf("expected valid-lab CA status in output:\n%s", out)
	}
	if !strings.Contains(out, "expiring-lab") || !strings.Contains(out, "EXPIRING at") {
		t.Fatalf("expected expiring-lab CA status in output:\n%s", out)
	}
	if !strings.Contains(out, "expired-lab") || !strings.Contains(out, "EXPIRED at") {
		t.Fatalf("expected expired-lab CA status in output:\n%s", out)
	}

	allJSON, err := executeCLI(t, "status", "--home-dir", homeDir, "--state-db", dbPath, "--json")
	if err != nil {
		t.Fatalf("status --json failed: %v", err)
	}
	for _, want := range []string{`"ca_status": "valid"`, `"ca_status": "expiring"`, `"ca_status": "expired"`} {
		if !strings.Contains(allJSON, want) {
			t.Fatalf("expected %s in JSON output:\n%s", want, allJSON)
		}
	}

	doctorOut, doctorErr := executeCLI(t, "doctor", "--home-dir", homeDir, "--state-db", dbPath)
	if doctorErr == nil {
		t.Fatalf("expected doctor to fail when a range CA is expired:\n%s", doctorOut)
	}
	if !strings.Contains(doctorOut, "[PASS] pki:valid-lab") {
		t.Fatalf("expected [PASS] for pki:valid-lab in doctor output:\n%s", doctorOut)
	}
	if !strings.Contains(doctorOut, "[WARN] pki:expiring-lab") {
		t.Fatalf("expected [WARN] for pki:expiring-lab in doctor output:\n%s", doctorOut)
	}
	if !strings.Contains(doctorOut, "[FAIL] pki:expired-lab") || !strings.Contains(doctorOut, "CA expired at") || !strings.Contains(doctorOut, "meteor destroy --range expired-lab") {
		t.Fatalf("expected [FAIL] with remediation for pki:expired-lab in doctor output:\n%s", doctorOut)
	}
}

func TestApplyCertTTLBoundsAndStatusSubsecondPrecision(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "meteor.db")
	homeDir := filepath.Join(tmp, "meteor-home")
	topoPath := filepath.Join(tmp, "topology.yaml")

	for _, badTTL := range []string{"1m", "800h"} {
		_, err := executeCLI(t, "apply", "-t", topoPath, "--cert-ttl", badTTL, "--home-dir", homeDir, "--state-db", dbPath)
		if err == nil || !strings.Contains(err.Error(), "invalid --cert-ttl") {
			t.Fatalf("expected invalid --cert-ttl error for %s, got: %v", badTTL, err)
		}
	}

	now := time.Date(2026, 12, 29, 1, 0, 0, 900_000_000, time.UTC)
	exp := now.Add(200 * time.Millisecond)
	text := formatStatusCAText(rangeCAHealth{Status: "expiring", ExpiresAt: exp}, now)
	if !strings.Contains(text, "EXPIRING at") || !strings.Contains(text, "(0s)") || strings.Contains(text, "(-") {
		t.Fatalf("expected non-negative sub-second expiring text, got %q", text)
	}
}
