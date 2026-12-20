package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotateOperatorTokenPersistsPrivateSecretAndPreservesOtherValues(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(configDir, "secrets.yml")
	if err := os.WriteFile(secretPath, []byte("server:\n  token: adm_"+strings.Repeat("A", 32)+"\n  other: keep-me\n"), 0600); err != nil {
		t.Fatal(err)
	}

	rotated, err := RotateOperatorToken(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !validPrefixedToken(rotated, "adm_") || rotated == "adm_"+strings.Repeat("A", 32) {
		t.Fatalf("rotated token = %q", rotated)
	}
	data, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), rotated) || !strings.Contains(string(data), "other: keep-me") {
		t.Fatalf("rotated secrets did not preserve expected values: %s", data)
	}
	if strings.Contains(string(data), strings.Repeat("A", 32)) {
		t.Fatal("previous operator token remains persisted")
	}
	info, err := os.Stat(secretPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml mode = %v, %v; want 0600", info, err)
	}
}

func TestRotateOperatorTokenRejectsMalformedSecretsWithoutReplacingFile(t *testing.T) {
	configDir := t.TempDir()
	configPath := filepath.Join(configDir, "server.yml")
	secretPath := filepath.Join(configDir, "secrets.yml")
	original := []byte("server:\n  token: first\n  token: second\n")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := RotateOperatorToken(configPath); err == nil {
		t.Fatal("expected duplicate-key error")
	}
	data, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != string(original) {
		t.Fatal("malformed secrets.yml was changed")
	}
}
