package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	secretcrypt "github.com/webappsgo/usenexus/src/secret"
	"gopkg.in/yaml.v3"
)

func TestStageAndActivateEncryptionKeyRotationReencryptsSecrets(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	current := []byte("0123456789abcdef0123456789abcdef")
	replacement := []byte("abcdef0123456789abcdef0123456789")
	ciphertext, err := secretcrypt.Encrypt(current, []byte("sensitive-value"))
	if err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(dir, "secrets.yml")
	contents := "server:\n  security:\n    encryption_key: " + base64.StdEncoding.EncodeToString(current) + "\n    encryption_key_version: 3\n  auth:\n    oidc:\n      client_secret: enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext) + "\n"
	if err := os.WriteFile(secretPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	if err := StageEncryptionKeyRotation(configPath, current, replacement, 4); err != nil {
		t.Fatal(err)
	}
	stagedPath := filepath.Join(dir, "secrets.yml.new")
	stagedInfo, err := os.Stat(stagedPath)
	if err != nil || stagedInfo.Mode().Perm() != 0600 {
		t.Fatalf("staged file mode = %v, error = %v", stagedInfo, err)
	}
	stagedBytes, err := os.ReadFile(stagedPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ActivateEncryptionKeyRotation(configPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stagedPath); !os.IsNotExist(err) {
		t.Fatalf("staged file remains after activation: %v", err)
	}
	activeBytes, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(activeBytes) != string(stagedBytes) {
		t.Fatal("active secrets.yml differs from staged document")
	}
	var document yaml.Node
	if err := yaml.Unmarshal(activeBytes, &document); err != nil {
		t.Fatal(err)
	}
	security := yamlMapNode(document.Content[0], "security")
	if got := yamlMapValue(security, "encryption_key"); got != base64.StdEncoding.EncodeToString(replacement) {
		t.Fatal("active encryption key was not replaced")
	}
	if got := yamlMapValue(security, "encryption_key_version"); got != "4" {
		t.Fatalf("encryption key version = %q, want 4", got)
	}
	if !strings.Contains(string(activeBytes), "enc:v1:") || strings.Contains(string(activeBytes), "sensitive-value") {
		t.Fatal("encrypted credential was not preserved as ciphertext")
	}
	value := yamlMapValue(yamlMapNode(yamlMapNode(document.Content[0], "auth"), "oidc"), "client_secret")
	encoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := secretcrypt.Decrypt(replacement, encoded)
	if err != nil || string(plaintext) != "sensitive-value" {
		t.Fatalf("rotated ciphertext did not decrypt: %v", err)
	}
	clear(plaintext)
}

func TestStageEncryptionKeyRotationRejectsMismatchedCurrentKey(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(filepath.Join(dir, "secrets.yml"), []byte("server:\n  security:\n    encryption_key: "+base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := StageEncryptionKeyRotation(configPath, []byte("0123456789abcdef0123456789abcdef"), []byte("abcdef0123456789abcdef0123456789"), 2); err == nil {
		t.Fatal("mismatched active key was accepted")
	}
}
