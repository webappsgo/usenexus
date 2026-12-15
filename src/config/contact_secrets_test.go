package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/secret"
)

func TestLoadContactSecretsDecryptsProviderKeyWithoutExposingIt(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	ciphertext, err := secret.Encrypt(key, []byte("provider-secret"))
	if err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(directory, "secrets.yml")
	data := []byte("server:\n  pages:\n    contact:\n      captcha_secret_key: enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext) + "\n")
	if err := os.WriteFile(secretFile, data, 0600); err != nil {
		t.Fatal(err)
	}
	contact := ContactPageConfig{}
	warnings := []string{}
	if err := loadContactSecrets(configPath, &contact, &ContactConfig{}, SecurityConfig{EncryptionKey: base64.StdEncoding.EncodeToString(key)}, &warnings); err != nil {
		t.Fatal(err)
	}
	if contact.CaptchaSecretKey != "provider-secret" {
		t.Fatal("contact CAPTCHA secret was not decrypted")
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if strings.Contains(string(data), "provider-secret") {
		t.Fatal("contact CAPTCHA secret was written in plaintext")
	}
}

func TestLoadContactSecretsRejectsPlaintext(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "secrets.yml"), []byte("server:\n  pages:\n    contact:\n      captcha_secret_key: raw-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	contact := ContactPageConfig{}
	warnings := []string{}
	if err := loadContactSecrets(configPath, &contact, &ContactConfig{}, SecurityConfig{}, &warnings); err != nil {
		t.Fatal(err)
	}
	if contact.CaptchaSecretKey != "" || len(warnings) != 1 {
		t.Fatal("plaintext CAPTCHA secret was accepted or was not reported")
	}
}

func TestSaveAndLoadContactWebhookEncryptsURLAndGeneratesSecret(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	security := SecurityConfig{EncryptionKey: base64.StdEncoding.EncodeToString(key)}
	endpoint := "https://hooks.example.test/path/token"
	if err := SaveContactWebhook(configPath, "security", "generic", endpoint, security); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(directory, "secrets.yml")
	data, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), endpoint) || strings.Contains(string(data), "generic_secret:") == false || !strings.Contains(string(data), "enc:v1:") {
		t.Fatal("webhook URL or signing secret was not stored encrypted")
	}
	roles := &ContactConfig{}
	warnings := []string{}
	if err := loadContactSecrets(configPath, &ContactPageConfig{}, roles, security, &warnings); err != nil {
		t.Fatal(err)
	}
	if roles.Security.Webhooks.Generic != endpoint || len(roles.Security.Webhooks.GenericSecret) < 32 {
		t.Fatal("saved webhook endpoint or generated signing secret was not loaded")
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if err := SaveContactWebhook(configPath, "security", "generic", "", security); err != nil {
		t.Fatal(err)
	}
	roles = &ContactConfig{}
	if err := loadContactSecrets(configPath, &ContactPageConfig{}, roles, security, &warnings); err != nil {
		t.Fatal(err)
	}
	if roles.Security.Webhooks.Generic != "" || roles.Security.Webhooks.GenericSecret != "" {
		t.Fatal("cleared contact webhook remained configured")
	}
}

func TestSaveContactCaptchaSecretEncryptsAndProtectsTheFile(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	security := SecurityConfig{EncryptionKey: base64.StdEncoding.EncodeToString(key)}
	if err := SaveContactCaptchaSecret(configPath, "provider-secret", security); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(directory, "secrets.yml")
	data, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 || strings.Contains(string(data), "provider-secret") || !strings.Contains(string(data), "enc:v1:") {
		t.Fatal("contact CAPTCHA secret was not encrypted in a mode-0600 secrets file")
	}
	if err := SaveContactCaptchaSecret(configPath, "", security); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "captcha_secret_key") {
		t.Fatal("cleared contact CAPTCHA secret remained in secrets.yml")
	}
}
