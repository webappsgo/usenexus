package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadRemoteLogSecrets(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(directory, "secrets.yml")
	if err := os.WriteFile(secretPath, []byte("server:\n  logs:\n    remote:\n      loki:\n        auth:\n          bearer_token: test-bearer\n          username: test-user\n          password: test-password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := DefaultRemoteLogsConfig()
	if err := loadRemoteLogSecrets(configPath, &settings); err != nil {
		t.Fatal(err)
	}
	if settings.Loki.Auth.BearerToken != "test-bearer" || settings.Loki.Auth.Username != "test-user" || settings.Loki.Auth.Password != "test-password" {
		t.Fatalf("remote log credentials were not loaded: %+v", settings.Loki.Auth)
	}
	info, err := os.Stat(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml mode = %o, want 0600", info.Mode().Perm())
	}
}

func TestRemoteLogCredentialsCannotComeFromServerConfig(t *testing.T) {
	settings := DefaultRemoteLogsConfig()
	settings.Loki.Auth.BearerToken = "config-secret"
	err := loadRemoteLogSecrets(filepath.Join(t.TempDir(), "server.yml"), &settings)
	if err == nil {
		t.Fatal("plaintext server.yml credentials accepted")
	}
}
