package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupSecretAndSettingsPersistence(t *testing.T) {
	root := filepath.Join(os.TempDir(), "webappsgo")
	if err := os.MkdirAll(root, 0755); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(root, "usenexus-config-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(configPath); err != nil {
		t.Fatal(err)
	}
	if err := SaveBackupPassword(configPath, "backup-secret-value"); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(directory, "secrets.yml")
	secretContents, err := os.ReadFile(secretPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretContents), "backup-secret-value") || !strings.Contains(string(secretContents), "enc:v1:") {
		t.Fatal("backup password was not encrypted in secrets.yml")
	}
	loaded, err := Load(configPath)
	if err != nil || loaded.Server.Backup.EncryptionPassword != "backup-secret-value" {
		t.Fatalf("loaded backup password = %q, %v", loaded.Server.Backup.EncryptionPassword, err)
	}
	if err := SaveBackupPassword(configPath, ""); err != nil {
		t.Fatal(err)
	}
	loaded, err = Load(configPath)
	if err != nil || loaded.Server.Backup.EncryptionPassword != "" {
		t.Fatalf("cleared backup password = %q, %v", loaded.Server.Backup.EncryptionPassword, err)
	}
	retention := Default().Server.Backup.Retention
	restore := Default().Server.Restore
	retention.KeepMonthly, restore.MaxFiles, restore.MaxPathLength = 2, 50, 2048
	if err := SaveBackupSettings(configPath, retention, restore); err != nil {
		t.Fatal(err)
	}
	maintenance, err := os.ReadFile(configPath)
	if err != nil || !strings.Contains(string(maintenance), "keep_monthly: 2") || !strings.Contains(string(maintenance), "max_path_length: 2048") {
		t.Fatalf("backup settings were not written to maintenance.yml: %s, %v", maintenance, err)
	}
	loaded, err = Load(configPath)
	if err != nil || loaded.Server.Backup.Retention.KeepMonthly != 2 || loaded.Server.Restore.MaxFiles != 50 || loaded.Server.Restore.MaxPathLength != 2048 {
		t.Fatalf("saved backup settings = %+v / %+v, %v", loaded.Server.Backup.Retention, loaded.Server.Restore, err)
	}
}

func TestSaveServerOperatorTokenPersistsTheCurrentTokenInProtectedSecrets(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveServerOperatorToken(configPath, "adm_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil || !strings.Contains(string(contents), "adm_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") {
		t.Fatalf("operator token was not preserved: %s, %v", contents, err)
	}
	info, err := os.Stat(filepath.Join(directory, "secrets.yml"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml mode = %v, %v", info, err)
	}
	if err := SaveServerOperatorToken(configPath, "invalid"); err == nil {
		t.Fatal("invalid operator token was accepted")
	}
}
