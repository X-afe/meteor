// SPDX-License-Identifier: MPL-2.0

package pki

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/X-afe/meteor/orchestrator/internal/core/ports"
)

const (
	// DefaultPKITTL is the default lifetime for an ephemeral range Root CA and its leaf certificates.
	DefaultPKITTL = 24 * time.Hour
	// MinPKITTL is the minimum supported lifetime for a range Root CA.
	MinPKITTL = 5 * time.Minute
	// MaxPKITTL is the maximum supported lifetime for a range Root CA (30 days).
	MaxPKITTL = 30 * 24 * time.Hour
)

// ErrCAExpired is returned when loading or signing with a range Root CA whose NotAfter has passed.
var ErrCAExpired = errors.New("pki: range CA certificate has expired")

// ValidatePKITTL verifies that ttl falls within [MinPKITTL, MaxPKITTL].
func ValidatePKITTL(ttl time.Duration) error {
	if ttl < MinPKITTL || ttl > MaxPKITTL {
		return fmt.Errorf("pki: cert TTL %s must be between %s and %s", ttl, MinPKITTL, MaxPKITTL)
	}
	return nil
}

// ParseCACertExpiry parses a PEM-encoded CA certificate and returns its UTC NotAfter timestamp
// without rejecting expired certificates (for status and doctor reporting).
func ParseCACertExpiry(caCertPEM []byte) (time.Time, error) {
	block, _ := pem.Decode(caCertPEM)
	if block == nil {
		return time.Time{}, fmt.Errorf("pki: invalid CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, fmt.Errorf("pki: parse CA certificate: %w", err)
	}
	return cert.NotAfter.UTC(), nil
}

// CertBundle holds PEM-encoded CA, leaf certificate, and private key material.
type CertBundle struct {
	CAPEM      []byte
	CertPEM    []byte
	KeyPEM     []byte
	CommonName string
	NotAfter   time.Time
}

// RangePKI manages a disposable per-deployment Root CA and issues TLS 1.3 mTLS certificates.
type RangePKI struct {
	rangeID string
	ttl     time.Duration
	caCert  *x509.Certificate
	caKey   *ecdsa.PrivateKey
	caPEM   []byte
	nowFn   func() time.Time
}

func (p *RangePKI) now() time.Time {
	if p != nil && p.nowFn != nil {
		return p.nowFn().UTC()
	}
	return time.Now().UTC()
}

// CANotAfter returns the UTC expiration timestamp of the range Root CA.
func (p *RangePKI) CANotAfter() time.Time {
	if p == nil || p.caCert == nil {
		return time.Time{}
	}
	return p.caCert.NotAfter.UTC()
}

// RemainingTTL returns the remaining lifetime of the range Root CA relative to now (or current UTC time if zero).
func (p *RangePKI) RemainingTTL(now time.Time) time.Duration {
	if p == nil || p.caCert == nil {
		return 0
	}
	if now.IsZero() {
		now = p.now()
	}
	return p.caCert.NotAfter.UTC().Sub(now.UTC())
}

// CheckCAValid returns a wrapped ErrCAExpired if the range Root CA has expired at now.
func (p *RangePKI) CheckCAValid(now time.Time) error {
	if p == nil || p.caCert == nil {
		return fmt.Errorf("pki: range CA is uninitialized")
	}
	if now.IsZero() {
		now = p.now()
	}
	if !now.UTC().Before(p.caCert.NotAfter.UTC()) {
		return fmt.Errorf("%w: range %q expired_at=%s", ErrCAExpired, p.rangeID, p.caCert.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

// NewRangePKI creates an ephemeral ECDSA P-256 Root CA scoped to rangeID.
func NewRangePKI(rangeID string, ttl time.Duration) (*RangePKI, error) {
	if strings.TrimSpace(rangeID) == "" {
		return nil, fmt.Errorf("pki: rangeID must not be empty")
	}
	if ttl <= 0 {
		ttl = DefaultPKITTL
	}
	if ttl > MaxPKITTL {
		return nil, fmt.Errorf("pki: cert TTL %s exceeds maximum %s", ttl, MaxPKITTL)
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("pki: generate CA key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "meteor-range-ca-" + rangeID,
			Organization: []string{"METEOR Ephemeral Range PKI"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}

	caDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("pki: create CA certificate: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, fmt.Errorf("pki: parse CA certificate: %w", err)
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	return &RangePKI{
		rangeID: rangeID,
		ttl:     ttl,
		caCert:  caCert,
		caKey:   caKey,
		caPEM:   caPEM,
		nowFn:   func() time.Time { return time.Now().UTC() },
	}, nil
}

// CAPEM returns the PEM-encoded Root CA certificate.
func (p *RangePKI) CAPEM() []byte {
	out := make([]byte, len(p.caPEM))
	copy(out, p.caPEM)
	return out
}

// ExportCA exports the PEM-encoded Root CA certificate and ECDSA private key for persisted range reuse.
func (p *RangePKI) ExportCA() ([]byte, []byte, error) {
	if p == nil || p.caKey == nil || len(p.caPEM) == 0 {
		return nil, nil, fmt.Errorf("pki: range CA is uninitialized")
	}
	keyDER, err := x509.MarshalECPrivateKey(p.caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("pki: marshal CA key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return p.CAPEM(), keyPEM, nil
}

// LoadRangePKI reconstructs a RangePKI from persisted PEM-encoded CA certificate and private key material.
// If ttl <= 0, the loaded instance inherits the remaining CA lifetime instead of a hardcoded 24h cap.
func LoadRangePKI(rangeID string, ttl time.Duration, caCertPEM, caKeyPEM []byte) (*RangePKI, error) {
	if strings.TrimSpace(rangeID) == "" {
		return nil, fmt.Errorf("pki: rangeID must not be empty")
	}
	certBlock, _ := pem.Decode(caCertPEM)
	if certBlock == nil {
		return nil, fmt.Errorf("pki: invalid CA certificate PEM")
	}
	caCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki: parse CA certificate: %w", err)
	}
	keyBlock, _ := pem.Decode(caKeyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("pki: invalid CA private key PEM")
	}
	caKey, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pki: parse CA private key: %w", err)
	}
	now := time.Now().UTC()
	if !now.Before(caCert.NotAfter.UTC()) {
		return nil, fmt.Errorf("%w: range %q expired_at=%s", ErrCAExpired, rangeID, caCert.NotAfter.UTC().Format(time.RFC3339))
	}
	if ttl <= 0 {
		ttl = caCert.NotAfter.UTC().Sub(now)
	}
	return &RangePKI{
		rangeID: rangeID,
		ttl:     ttl,
		caCert:  caCert,
		caKey:   caKey,
		caPEM:   append([]byte(nil), caCertPEM...),
		nowFn:   func() time.Time { return time.Now().UTC() },
	}, nil
}

// IssueServerCert issues an ECDSA P-256 server mTLS certificate signed by the range Root CA.
func (p *RangePKI) IssueServerCert(commonName string, dnsNames []string, ipAddrs []net.IP) (CertBundle, error) {
	return p.issueLeaf(commonName, dnsNames, ipAddrs, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
}

// IssueNodeCert issues an ECDSA P-256 client mTLS certificate for a range node.
func (p *RangePKI) IssueNodeCert(nodeID string, ipAddrs []net.IP) (CertBundle, error) {
	return p.issueLeaf(nodeID, nil, ipAddrs, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
}

func (p *RangePKI) issueLeaf(
	commonName string,
	dnsNames []string,
	ipAddrs []net.IP,
	eku []x509.ExtKeyUsage,
) (CertBundle, error) {
	if strings.TrimSpace(commonName) == "" {
		return CertBundle{}, fmt.Errorf("pki: certificate commonName must not be empty")
	}

	now := p.now()
	if err := p.CheckCAValid(now); err != nil {
		return CertBundle{}, err
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CertBundle{}, fmt.Errorf("pki: generate leaf key for %q: %w", commonName, err)
	}

	serial, err := randomSerial()
	if err != nil {
		return CertBundle{}, err
	}

	notBefore := now.Add(-5 * time.Minute)
	notAfter := now.Add(p.ttl)
	if notAfter.After(p.caCert.NotAfter) {
		notAfter = p.caCert.NotAfter
	}
	if !notAfter.After(notBefore) {
		return CertBundle{}, fmt.Errorf("%w: range %q expired_at=%s", ErrCAExpired, p.rangeID, p.caCert.NotAfter.UTC().Format(time.RFC3339))
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"METEOR Range " + p.rangeID},
		},
		NotBefore:   notBefore,
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: eku,
		DNSNames:    dnsNames,
		IPAddresses: ipAddrs,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &leafKey.PublicKey, p.caKey)
	if err != nil {
		return CertBundle{}, fmt.Errorf("pki: sign leaf certificate %q: %w", commonName, err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return CertBundle{}, fmt.Errorf("pki: marshal leaf private key %q: %w", commonName, err)
	}

	return CertBundle{
		CAPEM:      p.CAPEM(),
		CertPEM:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}),
		KeyPEM:     pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		CommonName: commonName,
		NotAfter:   notAfter,
	}, nil
}

// ServerTLSConfig constructs a strict TLS 1.3 mTLS server configuration trusting only the range CA.
func (p *RangePKI) ServerTLSConfig(serverBundle CertBundle) (*tls.Config, error) {
	pair, err := tls.X509KeyPair(serverBundle.CertPEM, serverBundle.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("pki: load server keypair: %w", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(p.caPEM) {
		return nil, fmt.Errorf("pki: append range CA to client cert pool")
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}, nil
}

// WebhookTLSConfig constructs a strict TLS 1.3 server configuration for SIEM webhook ingestion
// (authenticating callers with a bearer token rather than client certificates).
func (p *RangePKI) WebhookTLSConfig(serverBundle CertBundle) (*tls.Config, error) {
	pair, err := tls.X509KeyPair(serverBundle.CertPEM, serverBundle.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("pki: load webhook server keypair: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
		ClientAuth:   tls.NoClientCert,
	}, nil
}

// StagingTLSConfig constructs a strict TLS 1.3 server configuration for ephemeral artifact staging
// (authenticating callers with a per-deploy bearer token rather than client certificates).
func (p *RangePKI) StagingTLSConfig(serverBundle CertBundle) (*tls.Config, error) {
	pair, err := tls.X509KeyPair(serverBundle.CertPEM, serverBundle.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("pki: load staging server keypair: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
		ClientAuth:   tls.NoClientCert,
	}, nil
}

// ClientTLSConfig constructs a strict TLS 1.3 mTLS client configuration for a range node.
func (p *RangePKI) ClientTLSConfig(nodeBundle CertBundle, serverName string) (*tls.Config, error) {
	pair, err := tls.X509KeyPair(nodeBundle.CertPEM, nodeBundle.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("pki: load client keypair: %w", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(p.caPEM) {
		return nil, fmt.Errorf("pki: append range CA to root cert pool")
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
		RootCAs:      pool,
		ServerName:   serverName,
	}, nil
}

// DeployNodeCerts delivers ca.crt, node.crt, and node.key strictly over an encrypted
// ProvisionerPort channel (SSH/SFTP or WinRM), never over HTTP staging.
func DeployNodeCerts(
	ctx context.Context,
	prov ports.ProvisionerPort,
	target ports.Target,
	bundle CertBundle,
	remoteDir string,
) error {
	if prov == nil {
		return fmt.Errorf("pki: provisioner must not be nil")
	}
	if strings.TrimSpace(remoteDir) == "" {
		return fmt.Errorf("pki: remoteDir must not be empty")
	}

	tmpDir, err := os.MkdirTemp("", "meteor-pki-*")
	if err != nil {
		return fmt.Errorf("pki: create temp cert dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	if err := os.Chmod(tmpDir, 0o700); err != nil {
		return fmt.Errorf("pki: secure temp cert dir: %w", err)
	}

	files := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{name: "ca.crt", data: bundle.CAPEM, mode: 0o644},
		{name: "node.crt", data: bundle.CertPEM, mode: 0o644},
		{name: "node.key", data: bundle.KeyPEM, mode: 0o600},
	}

	for _, f := range files {
		localPath := filepath.Join(tmpDir, f.name)
		if err := os.WriteFile(localPath, f.data, f.mode); err != nil {
			return fmt.Errorf("pki: write temp %s: %w", f.name, err)
		}
		remotePath := joinRemotePath(target.OS, remoteDir, f.name)
		if err := prov.Upload(ctx, target, localPath, remotePath, f.mode); err != nil {
			return fmt.Errorf("pki: upload %s to %s: %w", f.name, target.NodeID, err)
		}
	}

	return nil
}

func joinRemotePath(targetOS, dir, file string) string {
	if strings.EqualFold(strings.TrimSpace(targetOS), "windows") {
		return strings.TrimRight(dir, "\\/") + "\\" + file
	}
	return path.Join(dir, file)
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("pki: generate certificate serial: %w", err)
	}
	return serial, nil
}
