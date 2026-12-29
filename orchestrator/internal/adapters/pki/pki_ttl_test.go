// SPDX-License-Identifier: MPL-2.0

package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestValidatePKITTLAndNewRangePKIBounds(t *testing.T) {
	if err := ValidatePKITTL(time.Minute); err == nil {
		t.Fatalf("expected TTL below MinPKITTL to fail")
	}
	if err := ValidatePKITTL(MinPKITTL); err != nil {
		t.Fatalf("expected MinPKITTL to pass, got %v", err)
	}
	if err := ValidatePKITTL(DefaultPKITTL); err != nil {
		t.Fatalf("expected DefaultPKITTL to pass, got %v", err)
	}
	if err := ValidatePKITTL(MaxPKITTL); err != nil {
		t.Fatalf("expected MaxPKITTL to pass, got %v", err)
	}
	if err := ValidatePKITTL(MaxPKITTL + time.Hour); err == nil {
		t.Fatalf("expected TTL above MaxPKITTL to fail")
	}

	if _, err := NewRangePKI("too-long", MaxPKITTL+time.Minute); err == nil {
		t.Fatalf("expected NewRangePKI to reject TTL > MaxPKITTL")
	}
	p, err := NewRangePKI("week-lab", 72*time.Hour)
	if err != nil {
		t.Fatalf("NewRangePKI(72h): %v", err)
	}
	rem := p.RemainingTTL(time.Now().UTC())
	if rem < 71*time.Hour || rem > 73*time.Hour {
		t.Fatalf("expected remaining TTL around 72h, got %s", rem)
	}
}

func makeExpiredTestCA(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "expired-ca"},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(-24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create expired CA: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestLoadRangePKIAndIssueLeafRejectExpiredCA(t *testing.T) {
	caCertPEM, caKeyPEM := makeExpiredTestCA(t)

	exp, err := ParseCACertExpiry(caCertPEM)
	if err != nil {
		t.Fatalf("ParseCACertExpiry: %v", err)
	}
	if !exp.Before(time.Now().UTC()) {
		t.Fatalf("expected expired CA NotAfter in the past, got %s", exp)
	}

	if _, err := LoadRangePKI("expired-lab", 0, caCertPEM, caKeyPEM); !errors.Is(err, ErrCAExpired) {
		t.Fatalf("expected ErrCAExpired from LoadRangePKI, got %v", err)
	}

	p, err := NewRangePKI("clock-lab", time.Hour)
	if err != nil {
		t.Fatalf("NewRangePKI: %v", err)
	}
	p.nowFn = func() time.Time { return p.CANotAfter().Add(time.Minute) }
	if _, err := p.IssueServerCert("meteor-core", []string{"localhost"}, nil); !errors.Is(err, ErrCAExpired) {
		t.Fatalf("expected ErrCAExpired from IssueServerCert, got %v", err)
	}
}
