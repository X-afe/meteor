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
	"os"
	"path/filepath"
	"sync"

	"github.com/zalando/go-keyring"
	"gorm.io/gorm"
)

const secretsKeyringService = "meteor-state"

type secretsKeyring interface {
	Get(service, user string) (string, error)
	Set(service, user, password string) error
}

type osKeyring struct{}

func (osKeyring) Get(service, user string) (string, error) {
	return keyring.Get(service, user)
}

func (osKeyring) Set(service, user, password string) error {
	return keyring.Set(service, user, password)
}

var (
	activeKeyringMu sync.RWMutex
	activeKeyring   secretsKeyring = osKeyring{}
	warnKeyringOnce sync.Once
	warnKeyringOut  io.Writer = os.Stderr
)

func setKeyringForTest(kr secretsKeyring) func() {
	activeKeyringMu.Lock()
	prev := activeKeyring
	if kr == nil {
		activeKeyring = osKeyring{}
	} else {
		activeKeyring = kr
	}
	activeKeyringMu.Unlock()
	return func() {
		activeKeyringMu.Lock()
		activeKeyring = prev
		activeKeyringMu.Unlock()
	}
}

func currentKeyring() secretsKeyring {
	activeKeyringMu.RLock()
	kr := activeKeyring
	activeKeyringMu.RUnlock()
	return kr
}

func keyringAccountForDB(dbPath string) string {
	abs, err := filepath.Abs(dbPath)
	if err != nil {
		abs = dbPath
	}
	sum := sha256.Sum256([]byte(abs))
	return "db-" + hex.EncodeToString(sum[:])[:24]
}

func hasExistingState(db *gorm.DB) (hasRanges bool, hasSecrets bool, err error) {
	if db == nil {
		return false, false, nil
	}
	var rangeCount int64
	if err := db.Model(&rangeModel{}).Count(&rangeCount).Error; err != nil {
		return false, false, fmt.Errorf("state: check existing ranges: %w", err)
	}
	var secretCount int64
	if err := db.Model(&rangeSecretsModel{}).Count(&secretCount).Error; err != nil {
		return false, false, fmt.Errorf("state: check existing secrets: %w", err)
	}
	return rangeCount > 0, secretCount > 0, nil
}

func loadOrCreateSecretsKey(db *gorm.DB, dbPath string, isMemory bool) ([]byte, error) {
	if isMemory {
		key := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, key); err != nil {
			return nil, fmt.Errorf("state: generate memory encryption key: %w", err)
		}
		return key, nil
	}

	keyPath := filepath.Join(filepath.Dir(dbPath), ".meteor.key")
	// Preserve backward compatibility with existing on-disk keys before consulting keyring.
	if raw, err := os.ReadFile(keyPath); err == nil {
		if len(raw) != 32 {
			return nil, fmt.Errorf("state: invalid encryption key length in %q (%d bytes, expected 32)", keyPath, len(raw))
		}
		if chmodErr := os.Chmod(keyPath, 0o600); chmodErr != nil {
			return nil, fmt.Errorf("state: chmod encryption key %q: %w", keyPath, chmodErr)
		}
		return raw, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("state: read encryption key %q: %w", keyPath, err)
	}

	hasRanges, hasSecrets, err := hasExistingState(db)
	if err != nil {
		return nil, err
	}

	kr := currentKeyring()
	account := keyringAccountForDB(dbPath)
	if encoded, err := kr.Get(secretsKeyringService, account); err == nil {
		raw, decErr := base64.StdEncoding.DecodeString(encoded)
		if decErr == nil && len(raw) == 32 {
			return raw, nil
		}
		return nil, fmt.Errorf("state: invalid encryption key stored in OS keyring for %q", account)
	} else if errors.Is(err, keyring.ErrNotFound) {
		if hasSecrets {
			return nil, fmt.Errorf(
				"state: existing encrypted range_secrets in %q cannot be decrypted because master key is missing from OS keyring and %q",
				dbPath,
				keyPath,
			)
		}
		key := make([]byte, 32)
		if _, randErr := io.ReadFull(rand.Reader, key); randErr != nil {
			return nil, fmt.Errorf("state: generate encryption key: %w", randErr)
		}
		if setErr := kr.Set(secretsKeyringService, account, base64.StdEncoding.EncodeToString(key)); setErr == nil {
			return key, nil
		} else if hasRanges || hasSecrets {
			return nil, fmt.Errorf(
				"state: OS keyring unavailable (%w) for existing database %q; refusing to create fallback key %q that would shadow keyring state",
				setErr,
				dbPath,
				keyPath,
			)
		} else {
			warnHeadlessKeyFallback(keyPath, setErr)
			return writeFallbackKeyFile(keyPath, key)
		}
	} else if hasRanges || hasSecrets {
		return nil, fmt.Errorf(
			"state: OS keyring unavailable (%w) for existing database %q; refusing to create fallback key %q that would break decryption or shadow the keyring secret",
			err,
			dbPath,
			keyPath,
		)
	} else {
		warnHeadlessKeyFallback(keyPath, err)
	}

	return loadOrCreateFallbackKeyFile(keyPath)
}

func warnHeadlessKeyFallback(keyPath string, cause error) {
	warnKeyringOnce.Do(func() {
		_, _ = fmt.Fprintf(
			warnKeyringOut,
			"[meteor:warn] OS keyring unavailable (%v); falling back to mode-0600 key file %s\n",
			cause,
			keyPath,
		)
	})
}

func loadOrCreateFallbackKeyFile(keyPath string) ([]byte, error) {
	raw, err := os.ReadFile(keyPath)
	if err == nil {
		if len(raw) != 32 {
			return nil, fmt.Errorf("state: invalid encryption key length in %q (%d bytes, expected 32)", keyPath, len(raw))
		}
		if chmodErr := os.Chmod(keyPath, 0o600); chmodErr != nil {
			return nil, fmt.Errorf("state: chmod encryption key %q: %w", keyPath, chmodErr)
		}
		return raw, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("state: read encryption key %q: %w", keyPath, err)
	}

	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("state: generate encryption key: %w", err)
	}
	return writeFallbackKeyFile(keyPath, key)
}

func writeFallbackKeyFile(keyPath string, key []byte) ([]byte, error) {
	f, err := os.OpenFile(keyPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return loadOrCreateFallbackKeyFile(keyPath)
		}
		return nil, fmt.Errorf("state: create encryption key %q: %w", keyPath, err)
	}
	_, writeErr := f.Write(key)
	closeErr := f.Close()
	if writeErr != nil {
		return nil, fmt.Errorf("state: write encryption key %q: %w", keyPath, writeErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("state: close encryption key %q: %w", keyPath, closeErr)
	}
	if chmodErr := os.Chmod(keyPath, 0o600); chmodErr != nil {
		return nil, fmt.Errorf("state: chmod encryption key %q: %w", keyPath, chmodErr)
	}
	return key, nil
}
