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
	if !strings.Contains(out, "expired-lab") || !strings.Contains(out, "EXPIRED at") {
		t.Fatalf("expected expired-lab CA status in output:\n%s", out)
	}

	jsonOut, err := executeCLI(t, "status", "--home-dir", homeDir, "--state-db", dbPath, "--range", "expired-lab", "--json")
	if err != nil {
		t.Fatalf("status --json failed: %v", err)
	}
	if !strings.Contains(jsonOut, `"ca_status": "expired"`) {
		t.Fatalf("expected expired ca_status in JSON output:\n%s", jsonOut)
	}
}
