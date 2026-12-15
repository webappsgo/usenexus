package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	secretcrypt "github.com/webappsgo/usenexus/src/secret"
)

func TestSaveDNSCredentialsEncryptsReportsStatusAndClears(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	security := SecurityConfig{EncryptionKey: base64.StdEncoding.EncodeToString(make([]byte, 32))}
	secret := "dns-secret-value"
	changed, err := SaveDNSCredentials(configPath, security, "cloudflare", map[string]*string{"CF_DNS_API_TOKEN": &secret}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(changed) != 1 || changed[0] != "CF_DNS_API_TOKEN" {
		t.Fatalf("changed variables = %v", changed)
	}
	data, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), secret) || !strings.Contains(string(data), "enc:v1:") {
		t.Fatal("DNS credential was not encrypted at rest")
	}
	if info, err := os.Stat(filepath.Join(dir, "secrets.yml")); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml permissions = %v, want 0600", err)
	}
	status, err := ListDNSCredentialStatus(configPath, "cloudflare")
	if err != nil {
		t.Fatal(err)
	}
	if len(status) != 3 {
		t.Fatalf("credential status = %+v", status)
	}
	set := false
	for _, variable := range status {
		if variable.Name == "CF_DNS_API_TOKEN" {
			set = variable.Set
		}
	}
	if !set {
		t.Fatalf("configured credential was not marked set: %+v", status)
	}
	if _, err := SaveDNSCredentials(configPath, security, "cloudflare", nil, true); err != nil {
		t.Fatal(err)
	}
	status, err = ListDNSCredentialStatus(configPath, "cloudflare")
	if err != nil {
		t.Fatal(err)
	}
	for _, variable := range status {
		if variable.Set {
			t.Fatalf("credential %s remained set after clear", variable.Name)
		}
	}
}

func TestLoadMigratesPlaintextDNSCredentials(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	const legacyValue = "legacy-dns-secret"
	contents := "server:\n  ssl:\n    letsencrypt:\n      dns_provider: cloudflare\n      dns_credentials:\n        CF_DNS_API_TOKEN: " + legacyValue + "\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	settings := LetsEncryptConfig{DNSCredentials: map[string]string{"CF_DNS_API_TOKEN": legacyValue}}
	security := SecurityConfig{EncryptionKey: base64.StdEncoding.EncodeToString(make([]byte, 32))}
	if err := loadDNSCredentials(configPath, &settings, security, nil); err != nil {
		t.Fatal(err)
	}
	if settings.DNSCredentials["CF_DNS_API_TOKEN"] != legacyValue {
		t.Fatal("migrated DNS credential was not available in memory")
	}
	serverData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), legacyValue) || strings.Contains(string(serverData), "dns_credentials:") {
		t.Fatal("plaintext DNS credential remained in server.yml")
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretData), legacyValue) || !strings.Contains(string(secretData), "enc:v1:") {
		t.Fatal("legacy DNS credential was not encrypted in secrets.yml")
	}
}

func TestLoadMigratesEncryptedLegacyDNSCredentialMapFromDropIn(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  ssl:\n    letsencrypt:\n      dns_provider: cloudflare\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropIns := filepath.Join(dir, "server.d")
	if err := os.MkdirAll(dropIns, 0700); err != nil {
		t.Fatal(err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	legacyJSON := []byte(`{"CF_DNS_API_TOKEN":"legacy-dns-secret"}`)
	ciphertext, err := secretcrypt.Encrypt(key, legacyJSON)
	if err != nil {
		t.Fatal(err)
	}
	legacyValue := "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
	dropInPath := filepath.Join(dropIns, "20-dns.yml")
	original := []byte("# Keep this comment.\nserver:\n  ssl:\n    dns01:\n      credentials_encrypted: " + legacyValue + "\n")
	if err := os.WriteFile(dropInPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(secretPath, []byte("server:\n  ssl:\n    letsencrypt: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := LetsEncryptConfig{DNSProvider: "cloudflare"}
	security := SecurityConfig{EncryptionKey: base64.StdEncoding.EncodeToString(key)}
	var warnings []string
	if err := loadDNSCredentials(configPath, &settings, security, &warnings); err != nil {
		t.Fatal(err)
	}
	if settings.DNSCredentials["CF_DNS_API_TOKEN"] != "legacy-dns-secret" {
		t.Fatalf("migrated credential missing from memory: %+v", settings.DNSCredentials)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "migrated to encrypted secrets.yml") {
		t.Fatalf("migration warnings = %v", warnings)
	}
	migratedSource, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(migratedSource), "credentials_encrypted") || !strings.Contains(string(migratedSource), "# Keep this comment.") {
		t.Fatalf("legacy encrypted key was not removed with comments retained: %s", migratedSource)
	}
	backup, err := os.ReadFile(dropInPath + ".bak")
	if err != nil || string(backup) != string(original) {
		t.Fatalf("legacy encrypted credential backup differs from original: %v", err)
	}
	secretData, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretData), "legacy-dns-secret") || !strings.Contains(string(secretData), "CF_DNS_API_TOKEN") || !strings.Contains(string(secretData), "enc:v1:") {
		t.Fatalf("credential was not re-encrypted into secrets.yml: %s", secretData)
	}
}

func TestLegacyEncryptedDNSCredentialCollisionPreservesSourceAndDegrades(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	encode := func(value string) string {
		ciphertext, err := secretcrypt.Encrypt(key, []byte(value))
		if err != nil {
			t.Fatal(err)
		}
		return "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
	}
	legacyJSON := `{"CF_DNS_API_TOKEN":"legacy-value"}`
	legacyCiphertext, err := secretcrypt.Encrypt(key, []byte(legacyJSON))
	if err != nil {
		t.Fatal(err)
	}
	legacyValue := "enc:v1:" + base64.StdEncoding.EncodeToString(legacyCiphertext)
	original := []byte("server:\n  ssl:\n    letsencrypt:\n      credentials_encrypted: " + legacyValue + "\n")
	if err := os.WriteFile(configPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(dir, "secrets.yml")
	secretData := "server:\n  ssl:\n    letsencrypt:\n      dns_credentials:\n        CF_DNS_API_TOKEN: " + encode("existing-value") + "\n"
	if err := os.WriteFile(secretPath, []byte(secretData), 0600); err != nil {
		t.Fatal(err)
	}
	settings := LetsEncryptConfig{DNSProvider: "cloudflare"}
	security := SecurityConfig{EncryptionKey: base64.StdEncoding.EncodeToString(key)}
	var warnings []string
	if err := loadDNSCredentials(configPath, &settings, security, &warnings); err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.HasPrefix(warnings[0], "configuration health degraded: legacy encrypted DNS credential migration failed:") {
		t.Fatalf("collision did not degrade configuration: %v", warnings)
	}
	if settings.DNSCredentials["CF_DNS_API_TOKEN"] != "existing-value" {
		t.Fatalf("existing credential was not preserved: %+v", settings.DNSCredentials)
	}
	contents, err := os.ReadFile(configPath)
	if err != nil || string(contents) != string(original) {
		t.Fatalf("colliding legacy source was changed: %v", err)
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil || string(backup) != string(original) {
		t.Fatalf("colliding legacy source backup differs from original: %v", err)
	}
}

func TestLoadMigratesLetsEncryptEncryptedDNSCredentialAlias(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	key := []byte("0123456789abcdef0123456789abcdef")
	ciphertext, err := secretcrypt.Encrypt(key, []byte(`{"CF_DNS_API_TOKEN":"legacy-value"}`))
	if err != nil {
		t.Fatal(err)
	}
	legacyValue := "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
	original := []byte("# Preserve base comment.\nserver:\n  ssl:\n    letsencrypt:\n      dns_provider: cloudflare\n      credentials_encrypted: " + legacyValue + "\n")
	if err := os.WriteFile(configPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(secretPath, []byte("server:\n  security:\n    encryption_key: "+base64.StdEncoding.EncodeToString(key)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := LetsEncryptConfig{DNSProvider: "cloudflare"}
	var warnings []string
	if err := loadDNSCredentials(configPath, &settings, SecurityConfig{EncryptionKey: base64.StdEncoding.EncodeToString(key)}, &warnings); err != nil {
		t.Fatal(err)
	}
	if settings.DNSCredentials["CF_DNS_API_TOKEN"] != "legacy-value" {
		t.Fatalf("migrated credential = %q", settings.DNSCredentials["CF_DNS_API_TOKEN"])
	}
	contents, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(contents), "credentials_encrypted") || !strings.Contains(string(contents), "dns_provider: cloudflare") {
		t.Fatalf("legacy letsencrypt credential key was not removed: %s", contents)
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil || string(backup) != string(original) {
		t.Fatalf("base migration backup differs from original: %v", err)
	}
}

func TestLegacyEncryptedDNSCredentialInvalidJSONPreservesSourceAndDegrades(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	key := []byte("0123456789abcdef0123456789abcdef")
	ciphertext, err := secretcrypt.Encrypt(key, []byte(`{"CF_DNS_API_TOKEN":12}`))
	if err != nil {
		t.Fatal(err)
	}
	legacyValue := "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)
	original := []byte("server:\n  ssl:\n    letsencrypt:\n      credentials_encrypted: " + legacyValue + "\n")
	if err := os.WriteFile(configPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(dir, "secrets.yml")
	if err := os.WriteFile(secretPath, []byte("server:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := LetsEncryptConfig{DNSProvider: "cloudflare"}
	var warnings []string
	if err := loadDNSCredentials(configPath, &settings, SecurityConfig{EncryptionKey: base64.StdEncoding.EncodeToString(key)}, &warnings); err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.HasPrefix(warnings[0], "configuration health degraded: legacy encrypted DNS credential migration failed:") {
		t.Fatalf("invalid JSON did not degrade configuration: %v", warnings)
	}
	contents, err := os.ReadFile(configPath)
	if err != nil || string(contents) != string(original) {
		t.Fatalf("invalid legacy source changed: %v", err)
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil || string(backup) != string(original) {
		t.Fatalf("invalid legacy source backup differs from original: %v", err)
	}
}

func TestParseLegacyDNSCredentialJSONRequiresUniqueStringFields(t *testing.T) {
	for _, input := range []string{
		`[]`,
		`{"TOKEN":12}`,
		`{"TOKEN":"first","TOKEN":"second"}`,
		`{"TOKEN":{"nested":"value"}}`,
		`{"TOKEN":"value"} trailing`,
	} {
		if _, err := parseLegacyDNSCredentialJSON([]byte(input)); err == nil {
			t.Errorf("accepted invalid credential JSON %q", input)
		}
	}
	values, err := parseLegacyDNSCredentialJSON([]byte(`{"TOKEN":"value"}`))
	if err != nil || values["TOKEN"] != "value" {
		t.Fatalf("valid credential JSON = %v, %v", values, err)
	}
}
