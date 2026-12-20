// SPDX-License-Identifier: MPL-2.0

package images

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
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const manifestFilename = "manifest.json"

// GoldenImage describes an immutable base QCOW2 image cached in ~/.meteor/images/.
type GoldenImage struct {
	Name      string    `json:"name"`
	OS        string    `json:"os"`
	Path      string    `json:"path"`
	SHA256    string    `json:"sha256"`
	SizeBytes int64     `json:"size_bytes"`
	CreatedAt time.Time `json:"created_at"`
}

// ImportOptions configures importing a golden base image from a local file or URL.
type ImportOptions struct {
	Name           string
	OS             string
	Source         string
	ExpectedSHA256 string
}

// Store manages cached golden base images, CoW overlays, and seed ISOs under homeDir.
type Store struct {
	homeDir string
}

// NewStore creates an image pipeline Store rooted at homeDir.
func NewStore(homeDir string) *Store {
	return &Store{homeDir: homeDir}
}

// ImagesDir returns the golden base image directory (<homeDir>/images).
func (s *Store) ImagesDir() string {
	return filepath.Join(s.homeDir, "images")
}

// OverlaysDir returns the per-range CoW overlay directory (<homeDir>/overlays/<rangeID>).
func (s *Store) OverlaysDir(rangeID string) string {
	return filepath.Join(s.homeDir, "overlays", rangeID)
}

// SeedISOsDir returns the per-range seed ISO directory (<homeDir>/seeds/<rangeID>).
func (s *Store) SeedISOsDir(rangeID string) string {
	return filepath.Join(s.homeDir, "seeds", rangeID)
}

// Import copies or downloads a base image into the golden cache, verifies SHA-256,
// sets read-only permissions (0444), and updates manifest.json.
func (s *Store) Import(ctx context.Context, opts ImportOptions) (GoldenImage, error) {
	if err := validateSafeName(opts.Name, "image name"); err != nil {
		return GoldenImage{}, err
	}
	osKind := strings.ToLower(strings.TrimSpace(opts.OS))
	if osKind != "linux" && osKind != "windows" {
		return GoldenImage{}, fmt.Errorf("images: os must be \"linux\" or \"windows\", got %q", opts.OS)
	}
	src := strings.TrimSpace(opts.Source)
	if src == "" {
		return GoldenImage{}, fmt.Errorf("images: source path or URL must not be empty")
	}

	if err := os.MkdirAll(s.ImagesDir(), 0o755); err != nil {
		return GoldenImage{}, fmt.Errorf("images: create directory %q: %w", s.ImagesDir(), err)
	}
	ensureTraversePerm(s.homeDir)
	ensureTraversePerm(s.ImagesDir())

	destPath := filepath.Join(s.ImagesDir(), opts.Name+".qcow2")
	written, actualSHA, absPath, err := s.stageVerifiedFile(ctx, src, destPath, opts.ExpectedSHA256)
	if err != nil {
		return GoldenImage{}, err
	}

	entry := GoldenImage{
		Name:      opts.Name,
		OS:        osKind,
		Path:      absPath,
		SHA256:    actualSHA,
		SizeBytes: written,
		CreatedAt: time.Now().UTC(),
	}

	if err := s.upsertManifest(entry); err != nil {
		return GoldenImage{}, err
	}
	return entry, nil
}

// ImportVirtIOWinISO imports and SHA-256 verifies virtio-win.iso into <homeDir>/images/virtio-win.iso.
func (s *Store) ImportVirtIOWinISO(ctx context.Context, source, expectedSHA256 string) (string, error) {
	src := strings.TrimSpace(source)
	if src == "" {
		return "", fmt.Errorf("images: virtio-win source path or URL must not be empty")
	}
	if err := os.MkdirAll(s.ImagesDir(), 0o755); err != nil {
		return "", fmt.Errorf("images: create directory %q: %w", s.ImagesDir(), err)
	}
	ensureTraversePerm(s.homeDir)
	ensureTraversePerm(s.ImagesDir())
	destPath := filepath.Join(s.ImagesDir(), "virtio-win.iso")
	_, _, absPath, err := s.stageVerifiedFile(ctx, src, destPath, expectedSHA256)
	if err != nil {
		return "", err
	}
	return absPath, nil
}

func (s *Store) stageVerifiedFile(ctx context.Context, src, destPath, expectedSHA256 string) (int64, string, string, error) {
	tmpPath := destPath + ".tmp"
	reader, err := openImageSource(ctx, src)
	if err != nil {
		return 0, "", "", err
	}
	defer func() { _ = reader.Close() }()

	tmpFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return 0, "", "", fmt.Errorf("images: create temp file %q: %w", tmpPath, err)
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
		return 0, "", "", fmt.Errorf("images: copy source %q: %w", src, copyErr)
	}
	if closeErr != nil {
		return 0, "", "", fmt.Errorf("images: close temp file %q: %w", tmpPath, closeErr)
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if expected := strings.TrimSpace(expectedSHA256); expected != "" {
		if !strings.EqualFold(actualSHA, expected) {
			return 0, "", "", fmt.Errorf("images: sha256 mismatch for %q: got %s, want %s", filepath.Base(destPath), actualSHA, strings.ToLower(expected))
		}
	}

	_ = os.Chmod(destPath, 0o640)
	if err := os.Rename(tmpPath, destPath); err != nil {
		return 0, "", "", fmt.Errorf("images: finalize image %q: %w", destPath, err)
	}
	cleanupTmp = false

	if err := os.Chmod(destPath, 0o444); err != nil {
		return 0, "", "", fmt.Errorf("images: set immutable mode on %q: %w", destPath, err)
	}

	absPath, err := filepath.Abs(destPath)
	if err != nil {
		absPath = destPath
	}
	return written, actualSHA, absPath, nil
}

// List returns all golden images recorded in manifest.json whose files exist on disk.
func (s *Store) List() ([]GoldenImage, error) {
	manifest, err := s.readManifest()
	if err != nil {
		return nil, err
	}

	out := make([]GoldenImage, 0, len(manifest))
	for _, img := range manifest {
		if _, err := os.Stat(img.Path); err == nil {
			out = append(out, img)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// Resolve locates a golden base image by name from manifest.json or <homeDir>/images/<name>.qcow2.
func (s *Store) Resolve(name string) (GoldenImage, error) {
	if err := validateSafeName(name, "image name"); err != nil {
		return GoldenImage{}, err
	}

	manifest, err := s.readManifest()
	if err != nil {
		return GoldenImage{}, err
	}
	if img, ok := manifest[name]; ok {
		if _, err := os.Stat(img.Path); err == nil {
			return img, nil
		}
	}

	fallback := filepath.Join(s.ImagesDir(), name+".qcow2")
	info, err := os.Stat(fallback)
	if err == nil && !info.IsDir() {
		absPath, absErr := filepath.Abs(fallback)
		if absErr != nil {
			absPath = fallback
		}
		return GoldenImage{
			Name:      name,
			OS:        inferOSFromImageName(name),
			Path:      absPath,
			SizeBytes: info.Size(),
			CreatedAt: info.ModTime().UTC(),
		}, nil
	}

	return GoldenImage{}, fmt.Errorf("images: golden image %q not found in %s (run `meteor image import` first)", name, s.ImagesDir())
}

// ResolveVirtIOWinISO returns the path to virtio-win.iso in the golden cache if present.
func (s *Store) ResolveVirtIOWinISO() string {
	candidate := filepath.Join(s.ImagesDir(), "virtio-win.iso")
	info, err := os.Stat(candidate)
	if err != nil || info.IsDir() {
		return ""
	}
	absPath, err := filepath.Abs(candidate)
	if err != nil {
		return candidate
	}
	return absPath
}

// CreateOverlay creates a thin QCOW2 copy-on-write overlay backed by baseImagePath.
func (s *Store) CreateOverlay(ctx context.Context, rangeID, nodeID, baseImagePath string) (string, error) {
	if err := validateSafeName(rangeID, "range id"); err != nil {
		return "", err
	}
	if err := validateSafeName(nodeID, "node id"); err != nil {
		return "", err
	}
	if strings.TrimSpace(baseImagePath) == "" {
		return "", fmt.Errorf("images: base image path must not be empty")
	}
	if _, err := os.Stat(baseImagePath); err != nil {
		return "", fmt.Errorf("images: base image %q unavailable: %w", baseImagePath, err)
	}

	absBase, err := filepath.Abs(baseImagePath)
	if err != nil {
		return "", fmt.Errorf("images: resolve base image %q: %w", baseImagePath, err)
	}

	overlayDir := s.OverlaysDir(rangeID)
	if err := os.MkdirAll(overlayDir, 0o755); err != nil {
		return "", fmt.Errorf("images: create overlay dir %q: %w", overlayDir, err)
	}
	ensureTraversePerm(s.homeDir)
	ensureTraversePerm(filepath.Dir(overlayDir))
	ensureTraversePerm(overlayDir)

	overlayPath := filepath.Join(overlayDir, nodeID+".qcow2")
	absOverlay, err := filepath.Abs(overlayPath)
	if err != nil {
		absOverlay = overlayPath
	}

	cmd := exec.CommandContext(ctx, "qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", absBase, absOverlay)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("images: qemu-img create overlay %q: %w: %s", absOverlay, err, strings.TrimSpace(string(out)))
	}
	// Ensure libvirt-qemu can read/write the CoW overlay file.
	_ = os.Chmod(absOverlay, 0o664)
	return absOverlay, nil
}

// RemoveRangeArtifacts removes per-range overlays and seed ISOs cleanly.
func (s *Store) RemoveRangeArtifacts(rangeID string) error {
	if err := validateSafeName(rangeID, "range id"); err != nil {
		return err
	}
	var errs []error
	for _, dir := range []string{s.OverlaysDir(rangeID), s.SeedISOsDir(rangeID)} {
		if err := os.RemoveAll(dir); err != nil {
			errs = append(errs, fmt.Errorf("remove %q: %w", dir, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Store) manifestPath() string {
	return filepath.Join(s.ImagesDir(), manifestFilename)
}

func (s *Store) readManifest() (map[string]GoldenImage, error) {
	path := s.manifestPath()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]GoldenImage{}, nil
		}
		return nil, fmt.Errorf("images: read manifest %q: %w", path, err)
	}

	var entries map[string]GoldenImage
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("images: parse manifest %q: %w", path, err)
	}
	if entries == nil {
		entries = map[string]GoldenImage{}
	}
	return entries, nil
}

func (s *Store) upsertManifest(entry GoldenImage) error {
	manifest, err := s.readManifest()
	if err != nil {
		return err
	}
	manifest[entry.Name] = entry

	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("images: encode manifest: %w", err)
	}
	encoded = append(encoded, '\n')

	tmp := s.manifestPath() + ".tmp"
	if err := os.WriteFile(tmp, encoded, 0o640); err != nil {
		return fmt.Errorf("images: write manifest temp file: %w", err)
	}
	if err := os.Rename(tmp, s.manifestPath()); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("images: rename manifest: %w", err)
	}
	return nil
}

func openImageSource(ctx context.Context, src string) (io.ReadCloser, error) {
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
		if err != nil {
			return nil, fmt.Errorf("images: build request for %q: %w", src, err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("images: download %q: %w", src, err)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("images: download %q returned HTTP %d", src, resp.StatusCode)
		}
		return resp.Body, nil
	}

	f, err := os.Open(src)
	if err != nil {
		return nil, fmt.Errorf("images: open local source %q: %w", src, err)
	}
	return f, nil
}

func validateSafeName(val, label string) error {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || trimmed == "." || trimmed == ".." {
		return fmt.Errorf("images: invalid %s %q", label, val)
	}
	if strings.ContainsAny(trimmed, "/\\") || strings.Contains(trimmed, "..") {
		return fmt.Errorf("images: %s %q must not contain path separators or traversal", label, val)
	}
	return nil
}

// EnsureTraversePerm guarantees world execute/traverse permission on dir so libvirt-qemu
// can resolve backing images, CoW overlays, and seed ISOs inside user-owned workspaces.
func EnsureTraversePerm(dir string) {
	ensureTraversePerm(dir)
}

func ensureTraversePerm(dir string) {
	if strings.TrimSpace(dir) == "" {
		return
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return
	}
	perm := info.Mode().Perm()
	if perm&0o001 == 0 {
		_ = os.Chmod(dir, perm|0o111)
	}
}

func inferOSFromImageName(name string) string {
	lower := strings.ToLower(name)
	if strings.Contains(lower, "win") {
		return "windows"
	}
	return "linux"
}
