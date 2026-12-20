// SPDX-License-Identifier: MPL-2.0

package staging

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const artifactManifestFile = "manifest.json"

type artifactManifest struct {
	Artifacts map[string]manifestEntry `json:"artifacts"`
}

type manifestEntry struct {
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
	Source    string `json:"source,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

var forbiddenSecretExtensions = map[string]struct{}{
	".key":      {},
	".pem":      {},
	".p12":      {},
	".pfx":      {},
	".crt":      {},
	".cer":      {},
	".env":      {},
	".ppk":      {},
	".kdbx":     {},
	".ovpn":     {},
	".jks":      {},
	".keystore": {},
	".asc":      {},
	".gpg":      {},
}

var forbiddenSecretNames = map[string]struct{}{
	"id_rsa":          {},
	"id_ed25519":      {},
	"id_ecdsa":        {},
	"id_dsa":          {},
	"authorized_keys": {},
	"known_hosts":     {},
	"shadow":          {},
	"credentials":     {},
}

// Artifact represents a SHA-256 verified non-secret installer cached for ephemeral staging.
type Artifact struct {
	Name      string
	Path      string
	SHA256    string
	SizeBytes int64
}

// ArtifactCache manages downloaded installers and payloads under ~/.meteor/cache/artifacts/.
type ArtifactCache struct {
	mu  sync.Mutex
	dir string
}

// NewArtifactCache returns an ArtifactCache rooted at <homeDir>/cache/artifacts.
func NewArtifactCache(homeDir string) *ArtifactCache {
	return &ArtifactCache{
		dir: filepath.Join(homeDir, "cache", "artifacts"),
	}
}

// Dir returns the cache directory path.
func (c *ArtifactCache) Dir() string {
	return c.dir
}

// ManifestPath returns the path to the artifact SHA-256 manifest file.
func (c *ArtifactCache) ManifestPath() string {
	return filepath.Join(c.dir, artifactManifestFile)
}

// Put copies or downloads a non-secret artifact into the cache and verifies its SHA-256 digest.
func (c *ArtifactCache) Put(ctx context.Context, name, source, expectedSHA256 string) (Artifact, error) {
	if err := validateArtifactName(name); err != nil {
		return Artifact{}, err
	}
	src := strings.TrimSpace(source)
	if src == "" {
		return Artifact{}, fmt.Errorf("staging: artifact source must not be empty")
	}

	if err := os.MkdirAll(c.dir, 0o750); err != nil {
		return Artifact{}, fmt.Errorf("staging: create artifact cache dir %q: %w", c.dir, err)
	}

	reader, err := openArtifactSource(ctx, src)
	if err != nil {
		return Artifact{}, err
	}
	defer func() { _ = reader.Close() }()

	destPath := filepath.Join(c.dir, name)
	tmpPath := destPath + ".tmp"
	tmpFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return Artifact{}, fmt.Errorf("staging: create temp artifact %q: %w", tmpPath, err)
	}

	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(tmpFile, hasher), reader)
	closeErr := tmpFile.Close()
	if copyErr != nil {
		return Artifact{}, fmt.Errorf("staging: read source %q: %w", src, copyErr)
	}
	if closeErr != nil {
		return Artifact{}, fmt.Errorf("staging: close temp artifact %q: %w", tmpPath, closeErr)
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if expected := strings.TrimSpace(expectedSHA256); expected != "" {
		if !strings.EqualFold(actualSHA, expected) {
			return Artifact{}, fmt.Errorf("staging: sha256 mismatch for %q: got %s, want %s", name, actualSHA, strings.ToLower(expected))
		}
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		return Artifact{}, fmt.Errorf("staging: finalize artifact %q: %w", destPath, err)
	}
	cleanupTmp = false

	if err := c.recordManifestEntry(name, manifestEntry{
		SHA256:    actualSHA,
		SizeBytes: written,
		Source:    src,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		return Artifact{}, err
	}

	absPath, err := filepath.Abs(destPath)
	if err != nil {
		absPath = destPath
	}
	return Artifact{
		Name:      name,
		Path:      absPath,
		SHA256:    actualSHA,
		SizeBytes: written,
	}, nil
}

// Get returns metadata and SHA-256 checksum for a cached artifact by name.
// If manifest.json contains an expected digest for name, Get fails closed on mismatch.
func (c *ArtifactCache) Get(name string) (Artifact, error) {
	if err := validateArtifactName(name); err != nil {
		return Artifact{}, err
	}
	manifest, hasManifest, err := loadArtifactManifest(c.dir)
	if err != nil {
		return Artifact{}, err
	}
	path := filepath.Join(c.dir, name)
	art, err := statAndHashArtifact(name, path)
	if err != nil {
		return Artifact{}, err
	}
	if hasManifest {
		if err := verifyAgainstManifest(manifest, art.Name, art.SHA256); err != nil {
			return Artifact{}, err
		}
	}
	return art, nil
}

// List returns all valid non-secret artifacts in the cache sorted by name.
// If manifest.json is present, every listed artifact with a manifest entry is verified
// against its recorded SHA-256 digest (failing closed on mismatch or corrupt manifest).
func (c *ArtifactCache) List() ([]Artifact, error) {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("staging: list artifact cache %q: %w", c.dir, err)
	}

	manifest, hasManifest, err := loadArtifactManifest(c.dir)
	if err != nil {
		return nil, err
	}

	out := make([]Artifact, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || strings.HasSuffix(entry.Name(), ".tmp") || strings.EqualFold(entry.Name(), artifactManifestFile) {
			continue
		}
		if err := validateArtifactName(entry.Name()); err != nil {
			continue
		}
		art, err := statAndHashArtifact(entry.Name(), filepath.Join(c.dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		if hasManifest {
			if err := verifyAgainstManifest(manifest, art.Name, art.SHA256); err != nil {
				return nil, err
			}
		}
		out = append(out, art)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (c *ArtifactCache) recordManifestEntry(name string, entry manifestEntry) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	manifest, hasManifest, err := loadArtifactManifest(c.dir)
	if err != nil {
		return err
	}
	if !hasManifest || manifest == nil {
		manifest = &artifactManifest{Artifacts: make(map[string]manifestEntry)}
	}
	manifest.Artifacts[name] = entry

	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("staging: encode artifact manifest: %w", err)
	}
	raw = append(raw, '\n')

	manifestPath := c.ManifestPath()
	tmpPath := manifestPath + ".tmp"
	if err := os.WriteFile(tmpPath, raw, 0o640); err != nil {
		return fmt.Errorf("staging: write temp artifact manifest %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, manifestPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("staging: finalize artifact manifest %q: %w", manifestPath, err)
	}
	return nil
}

func loadArtifactManifest(dir string) (*artifactManifest, bool, error) {
	manifestPath := filepath.Join(dir, artifactManifestFile)
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("staging: read artifact manifest %q: %w", manifestPath, err)
	}
	var m artifactManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, false, fmt.Errorf("staging: parse artifact manifest %q: %w", manifestPath, err)
	}
	if m.Artifacts == nil {
		m.Artifacts = make(map[string]manifestEntry)
	}
	return &m, true, nil
}

func verifyAgainstManifest(manifest *artifactManifest, name, actualSHA string) error {
	if manifest == nil {
		return nil
	}
	entry, ok := manifest.Artifacts[name]
	if !ok {
		return nil
	}
	expected := strings.TrimSpace(entry.SHA256)
	if expected == "" {
		return fmt.Errorf("staging: manifest entry for %q has empty sha256", name)
	}
	if !strings.EqualFold(actualSHA, expected) {
		return fmt.Errorf("staging: manifest sha256 mismatch for %q: got %s, manifest expects %s", name, actualSHA, strings.ToLower(expected))
	}
	return nil
}

func statAndHashArtifact(name, path string) (Artifact, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Artifact{}, fmt.Errorf("staging: artifact %q unavailable: %w", name, err)
	}
	if info.IsDir() {
		return Artifact{}, fmt.Errorf("staging: artifact %q is a directory", name)
	}

	f, err := os.Open(path)
	if err != nil {
		return Artifact{}, fmt.Errorf("staging: open artifact %q: %w", name, err)
	}
	defer func() { _ = f.Close() }()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return Artifact{}, fmt.Errorf("staging: hash artifact %q: %w", name, err)
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}
	return Artifact{
		Name:      name,
		Path:      absPath,
		SHA256:    hex.EncodeToString(hasher.Sum(nil)),
		SizeBytes: info.Size(),
	}, nil
}

func validateArtifactName(name string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return fmt.Errorf("staging: invalid artifact name %q", name)
	}
	if strings.ContainsAny(trimmed, "/\\") || strings.Contains(trimmed, "..") {
		return fmt.Errorf("staging: artifact name %q must not contain path separators or traversal", name)
	}
	lowerName := strings.ToLower(trimmed)
	if lowerName == artifactManifestFile {
		return fmt.Errorf("staging: %q is reserved for the artifact integrity manifest", name)
	}
	if lowerName == ".env" || strings.HasPrefix(lowerName, ".env.") {
		return fmt.Errorf("staging: refusing secret-bearing dotenv file %q (secrets must travel via SSH/WinRM)", name)
	}
	if _, forbidden := forbiddenSecretNames[lowerName]; forbidden {
		return fmt.Errorf("staging: refusing secret-bearing filename %q (secrets must travel via SSH/WinRM)", name)
	}
	ext := strings.ToLower(filepath.Ext(trimmed))
	if _, forbidden := forbiddenSecretExtensions[ext]; forbidden {
		return fmt.Errorf("staging: refusing secret-bearing extension %q for %q (secrets must travel via SSH/WinRM)", ext, name)
	}
	return nil
}

func openArtifactSource(ctx context.Context, src string) (io.ReadCloser, error) {
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
		if err != nil {
			return nil, fmt.Errorf("staging: build HTTP request for %q: %w", src, err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("staging: download %q: %w", src, err)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("staging: download %q returned HTTP %d", src, resp.StatusCode)
		}
		return resp.Body, nil
	}
	f, err := os.Open(src)
	if err != nil {
		return nil, fmt.Errorf("staging: open local artifact %q: %w", src, err)
	}
	return f, nil
}
