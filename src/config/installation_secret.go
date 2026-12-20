package config

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ReadLegacyInstallationSecret reads the pre-database installation secret for startup migration.
func ReadLegacyInstallationSecret(configDir string) ([]byte, bool, error) {
	path := filepath.Join(configDir, "installation.secret")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("inspect legacy installation secret: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, false, errors.New("legacy installation secret is not a regular file")
	}
	if err := os.Chmod(path, 0600); err != nil {
		return nil, false, fmt.Errorf("secure legacy installation secret: %w", err)
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		return nil, false, fmt.Errorf("read legacy installation secret: %w", err)
	}
	key, err := base64.RawStdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil || len(key) != 32 {
		return nil, false, errors.New("legacy installation secret file is invalid")
	}
	return key, true, nil
}

// RemoveLegacyInstallationSecret removes the old file only after its contents match the persisted database key.
func RemoveLegacyInstallationSecret(configDir string, persistedKey []byte) error {
	if len(persistedKey) != 32 {
		return errors.New("persisted installation secret must be 32 bytes")
	}
	key, exists, err := ReadLegacyInstallationSecret(configDir)
	if err != nil || !exists {
		return err
	}
	if subtle.ConstantTimeCompare(key, persistedKey) != 1 {
		return errors.New("legacy installation secret differs from the persisted database key")
	}
	if err := os.Remove(filepath.Join(configDir, "installation.secret")); err != nil {
		return fmt.Errorf("remove migrated installation secret file: %w", err)
	}
	return nil
}
