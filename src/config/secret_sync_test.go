package config

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	secretcrypt "github.com/webappsgo/usenexus/src/secret"
)

func TestReadEncryptedSharedSecretValuesExcludesEncryptionKeyAndRoundTrips(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	key := make([]byte, 32)
	key[0] = 7
	secrets := "server:\n  security:\n    encryption_key: " + base64.StdEncoding.EncodeToString(key) + "\n    encryption_key_version: 3\n  token: adm_sensitive\n  auth:\n    oidc:\n      providers:\n        - name: corp\n          client_secret: oidc-sensitive\n"
	if err := os.WriteFile(filepath.Join(directory, "secrets.yml"), []byte(secrets), 0600); err != nil {
		t.Fatal(err)
	}
	plain, encrypted, err := ReadSharedSecretState(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := plain["server.security.encryption_key"]; exists {
		t.Fatal("encryption key was included in shared secret values")
	}
	if got := plain["server.auth.oidc.providers[].client_secret"]; !strings.Contains(got, "oidc-sensitive") {
		t.Fatalf("provider secret value = %q", got)
	}
	if got := encrypted["server.token"]; got == "" || got == plain["server.token"] || !strings.HasPrefix(got, "enc:v1:") {
		t.Fatalf("encrypted operator token = %q", got)
	}
	decrypted, err := DecryptSharedSecretValues(configPath, encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if len(decrypted) != len(plain) {
		t.Fatalf("decrypted values count = %d, want %d", len(decrypted), len(plain))
	}
	for path, value := range plain {
		if decrypted[path] != value {
			t.Errorf("decrypted %s = %q, want %q", path, decrypted[path], value)
		}
	}
}

func TestWriteSharedSecretValuesPreservesUnrelatedSecretsCommentsAndKey(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	key := make([]byte, 32)
	key[0] = 9
	encodedKey := base64.StdEncoding.EncodeToString(key)
	secrets := "server:\n  # Preserve this operator note.\n  security:\n    encryption_key: " + encodedKey + "\n    encryption_key_version: 2\n  token: adm_old\n  # Preserve this provider explanation.\n  notify:\n    email:\n      smtp_password: smtp-old\n  auth:\n    oidc:\n      providers:\n        - name: corp\n          client_secret: oidc-old\n"
	if err := os.WriteFile(filepath.Join(directory, "secrets.yml"), []byte(secrets), 0600); err != nil {
		t.Fatal(err)
	}
	values := map[string]string{
		"server.token":                               `"adm_new"`,
		"server.notify.email.smtp_password":          `"smtp-new"`,
		"server.auth.oidc.providers[].client_secret": `[{"name":"corp","value":"oidc-new"}]`,
	}
	if err := WriteSharedSecretValues(configPath, values); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{encodedKey, "encryption_key_version: 2", "adm_new", "smtp-new", "oidc-new", "Preserve this operator note.", "Preserve this provider explanation."} {
		if !strings.Contains(text, want) {
			t.Errorf("synchronized secrets.yml is missing %q", want)
		}
	}
	for _, forbidden := range []string{"adm_old", "smtp-old", "oidc-old"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("synchronized secrets.yml retained old value %q", forbidden)
		}
	}
}

func TestApplyClusterEncryptionKeyHandoffAtomicallyChangesKeyAndSecrets(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	current := make([]byte, 32)
	current[0] = 3
	replacement := make([]byte, 32)
	replacement[0] = 4
	if err := os.WriteFile(filepath.Join(directory, "secrets.yml"), []byte("server:\n  security:\n    encryption_key: "+base64.StdEncoding.EncodeToString(current)+"\n    encryption_key_version: 1\n  token: adm_old\n"), 0600); err != nil {
		t.Fatal(err)
	}
	handoff, err := EncryptClusterEncryptionKeyHandoff(current, replacement, 2)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := secretcrypt.Encrypt(replacement, []byte(`"adm_new"`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyClusterEncryptionKeyHandoff(configPath, handoff, 2, map[string]string{"server.token": "enc:v1:" + base64.StdEncoding.EncodeToString(ciphertext)}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), base64.StdEncoding.EncodeToString(replacement)) || !strings.Contains(string(data), "encryption_key_version: 2") || !strings.Contains(string(data), "adm_new") || strings.Contains(string(data), "adm_old") {
		t.Fatalf("cluster handoff did not atomically apply the replacement state: %s", data)
	}
}

func TestSharedSecretWriterRunsBeforeFileReplacement(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	secretPath := filepath.Join(directory, "secrets.yml")
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	initial := "server:\n  security:\n    encryption_key: " + key + "\n  token: adm_old\n"
	newToken := "adm_" + strings.Repeat("B", 32)
	if err := os.WriteFile(secretPath, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	called := false
	unregister := RegisterSharedSecretWriter(configPath, func(path string, previous, current []byte) error {
		called = true
		if filepath.Base(path) != "secrets.yml" {
			t.Fatalf("writer path = %q, want secrets.yml", path)
		}
		if !strings.Contains(string(previous), "adm_old") || !strings.Contains(string(current), newToken) {
			t.Fatalf("writer received previous/current data %q / %q", previous, current)
		}
		active, err := os.ReadFile(secretPath)
		if err != nil {
			return err
		}
		if !strings.Contains(string(active), "adm_old") || strings.Contains(string(active), newToken) {
			t.Fatalf("secrets.yml was replaced before the writer completed: %s", active)
		}
		return nil
	})
	defer unregister()
	if err := SaveServerOperatorToken(configPath, newToken); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("shared secret writer was not called")
	}
}

func TestSharedSecretWriterFailureLeavesFileUnchanged(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	secretPath := filepath.Join(directory, "secrets.yml")
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	initial := "server:\n  security:\n    encryption_key: " + key + "\n  token: adm_old\n"
	newToken := "adm_" + strings.Repeat("B", 32)
	if err := os.WriteFile(secretPath, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	unregister := RegisterSharedSecretWriter(configPath, func(string, []byte, []byte) error {
		return errors.New("database unavailable")
	})
	defer unregister()
	if err := SaveServerOperatorToken(configPath, newToken); err == nil {
		t.Fatal("secret write succeeded while database persistence failed")
	}
	active, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(active) != initial {
		t.Fatalf("secrets.yml changed after writer failure: %s", active)
	}
}
