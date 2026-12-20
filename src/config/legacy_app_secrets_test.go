package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMigrateLegacyAppSecretsPersistsBeforeRemovingBaseAndDropInValues(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	baseInstallation := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	dropInInstallationKey := bytes.Repeat([]byte{1}, 32)
	dropInInstallation := base64.RawStdEncoding.EncodeToString(dropInInstallationKey)
	baseOriginal := []byte("# Base comment.\nserver:\n  security:\n    installation_secret: " + baseInstallation + "\n    installation_secret_previous_expires: 2026-12-08T00:00:00Z\n    encryption_key_version: 1\n")
	if err := os.WriteFile(configPath, baseOriginal, 0600); err != nil {
		t.Fatal(err)
	}
	dropIns := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(dropIns, 0700); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(dropIns, "20-security.yml")
	dropInOriginal := []byte("# Drop-in comment.\nserver:\n  security:\n    installation_secret: " + dropInInstallation + "\n    installation_secret_previous: previous-installation\n    encryption_key_previous: previous-encryption\n    encryption_key_previous_expires: 2026-12-09T00:00:00Z\n")
	if err := os.WriteFile(dropInPath, dropInOriginal, 0600); err != nil {
		t.Fatal(err)
	}
	var persisted map[string]string
	migrated, err := MigrateLegacyAppSecrets(configPath, func(values map[string]string) error {
		persisted = values
		return nil
	})
	if err != nil || !migrated {
		t.Fatalf("legacy app secret migration = %t, %v", migrated, err)
	}
	want := map[string]string{
		"installation_secret":                dropInInstallation,
		"installation_secret_previous":       "previous-installation",
		"installation_secret_previous_until": "2026-12-08T00:00:00Z",
		"encryption_key_previous":            "previous-encryption",
		"encryption_key_previous_until":      "2026-12-09T00:00:00Z",
	}
	if len(persisted) != len(want) {
		t.Fatalf("persisted app secrets = %v", persisted)
	}
	for name, value := range want {
		if persisted[name] != value {
			t.Errorf("persisted app secret %q = %q, want %q", name, persisted[name], value)
		}
	}
	for path, original := range map[string][]byte{configPath: baseOriginal, dropInPath: dropInOriginal} {
		contents, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(contents), "installation_secret:") || strings.Contains(string(contents), "encryption_key_previous:") || strings.Contains(string(contents), "previous_expires:") {
			t.Errorf("legacy app secret remains in %s: %s", filepath.Base(path), contents)
		}
		if !bytes.Contains(contents, []byte("# ")) {
			t.Errorf("comments were not preserved in %s", filepath.Base(path))
		}
		backup, err := os.ReadFile(path + ".bak")
		if err != nil || !bytes.Equal(backup, original) {
			t.Errorf("backup for %s differs from original: %v", filepath.Base(path), err)
		}
	}
}

func TestMigrateLegacyAppSecretsRejectsInvalidInstallationSecretWithoutChangingFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	original := []byte("server:\n  security:\n    installation_secret: not-a-key\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	persistCalled := false
	if _, err := MigrateLegacyAppSecrets(path, func(map[string]string) error {
		persistCalled = true
		return nil
	}); err == nil || persistCalled {
		t.Fatalf("invalid installation secret migration error=%v persist=%t", err, persistCalled)
	}
	contents, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(contents, original) {
		t.Fatalf("invalid legacy secret changed its source: %v", err)
	}
}

func TestMigrateLegacyAppSecretsPreservesFilesWhenPersistenceFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	original := []byte("server:\n  security:\n    installation_secret: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	migrated, err := MigrateLegacyAppSecrets(path, func(map[string]string) error {
		return os.ErrPermission
	})
	if err == nil || migrated {
		t.Fatalf("failed persistence = %t, %v; want failure", migrated, err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(contents, original) {
		t.Fatalf("failed persistence changed source file: %v", err)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || !bytes.Equal(backup, original) {
		t.Fatalf("failed persistence backup differs from original: %v", err)
	}
}

func TestMigrateLegacyAppSecretsAllowsMissingFirstRunConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	persistCalled := false
	migrated, err := MigrateLegacyAppSecrets(path, func(map[string]string) error {
		persistCalled = true
		return nil
	})
	if err != nil || migrated || persistCalled {
		t.Fatalf("missing first-run configuration migration = %t, persist=%t, err=%v; want no-op", migrated, persistCalled, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing configuration was created or stat failed: %v", err)
	}
}
