package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupRestoreDefaultsAndBounds(t *testing.T) {
	cfg := Default()
	if cfg.Server.Backup.Retention.MaxBackups != 1 || cfg.Server.Backup.Retention.MaxTotalSize != "10%" {
		t.Fatalf("unexpected backup defaults: %+v", cfg.Server.Backup.Retention)
	}
	if cfg.Server.Restore.MaxArchiveSize != "20GB" || cfg.Server.Restore.MaxExpandedSize != "50GB" || cfg.Server.Restore.MaxFiles != 1000000 || cfg.Server.Restore.MaxPathLength != 4096 || cfg.Server.Restore.MaxFileSize != "512M" || cfg.Server.Restore.MaxRatio != 100 {
		t.Fatalf("unexpected restore defaults: %+v", cfg.Server.Restore)
	}
	if cfg.Server.Maintenance.Cleanup.DiskThreshold != 90 || cfg.Server.Maintenance.Cleanup.LogRetentionDays != 7 || cfg.Server.Maintenance.SelfHealing.RetryInterval != "30s" || cfg.Server.Maintenance.SelfHealing.MaxAttempts != 0 {
		t.Fatalf("unexpected maintenance defaults: %+v", cfg.Server.Maintenance)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults should validate: %v", err)
	}
	cfg.Server.Backup.Retention.MaxBackups = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("zero max_backups accepted")
	}
}

func TestLoadBackupSettingsAndSecrets(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	contents := "server:\n  backup:\n    retention:\n      max_backups: 4\n      max_total_size: 2G\n  restore:\n    max_files: 25\n    max_path_length: 2048\n  maintenance:\n    cleanup:\n      disk_threshold: 82\n    self_healing:\n      retry_interval: 45s\n      max_attempts: 3\n  compliance:\n    hipaa: true\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Backup.Retention.MaxBackups != 4 || cfg.Server.Backup.Retention.MaxTotalSize != "2G" || cfg.Server.Restore.MaxFiles != 25 || cfg.Server.Restore.MaxPathLength != 2048 || cfg.Server.Maintenance.Cleanup.DiskThreshold != 82 || cfg.Server.Maintenance.SelfHealing.RetryInterval != "45s" || cfg.Server.Maintenance.SelfHealing.MaxAttempts != 3 {
		t.Fatalf("configured values were not loaded: %+v", cfg.Server)
	}
	if !cfg.Server.Compliance.AnyEnabled() || !cfg.Server.Compliance["hipaa"] {
		t.Fatal("compliance flags did not load")
	}
	if cfg.Server.Backup.EncryptionPassword != "" || cfg.Server.Backup.Encryption.Enabled {
		t.Fatal("encryption must remain disabled without a password")
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(secretData), "encryption_key:") || !strings.Contains(string(secretData), "encryption_key_version: 1") {
		t.Fatal("encryption key was not initialized")
	}
	if info, err := os.Stat(filepath.Join(dir, "secrets.yml")); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml permissions = %v, want 0600", err)
	}
}

func TestNormalizeInvalidMaintenanceSelfHealingSettings(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  maintenance:\n    self_healing:\n      retry_interval: never\n      max_attempts: -1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Maintenance.SelfHealing.RetryInterval != "30s" || cfg.Server.Maintenance.SelfHealing.MaxAttempts != 0 {
		t.Fatalf("invalid self-healing settings did not normalize: %+v", cfg.Server.Maintenance.SelfHealing)
	}
	if !strings.Contains(strings.Join(cfg.Warnings, "\n"), "server.maintenance.self_healing.retry_interval") || !strings.Contains(strings.Join(cfg.Warnings, "\n"), "server.maintenance.self_healing.max_attempts") {
		t.Fatalf("normalization warnings missing: %v", cfg.Warnings)
	}
}

func TestLoadMigratesBackupPasswordOnlyToSecrets(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  backup:\n    encryption_password: legacy-password\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Backup.EncryptionPassword != "legacy-password" || !cfg.Server.Backup.Encryption.Enabled {
		t.Fatal("legacy backup password was not loaded")
	}
	serverData, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverData), "legacy-password") {
		t.Fatal("backup password remained in server.yml")
	}
	secretData, err := os.ReadFile(filepath.Join(dir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretData), "legacy-password") || !strings.Contains(string(secretData), "enc:v1:") {
		t.Fatal("password was not encrypted at rest")
	}
}

func TestLoadNormalizesInvalidBackupAndRestoreLimits(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	contents := "server:\n  backup:\n    retention:\n      max_backups: 0\n      keep_weekly: 99\n      max_total_size: invalid\n  restore:\n    max_archive_size: invalid\n    max_files: 0\n    max_path_length: 0\n  maintenance:\n    cleanup:\n      disk_threshold: 101\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Backup.Retention.MaxBackups != 1 || cfg.Server.Backup.Retention.KeepWeekly != 0 || cfg.Server.Backup.Retention.MaxTotalSize != "10%" || cfg.Server.Restore.MaxArchiveSize != "20GB" || cfg.Server.Restore.MaxFiles != 1000000 || cfg.Server.Restore.MaxPathLength != 4096 || cfg.Server.Maintenance.Cleanup.DiskThreshold != 90 {
		t.Fatalf("invalid values did not normalize: %+v", cfg.Server)
	}
	if len(cfg.Warnings) < 6 {
		t.Fatalf("normalization warnings missing: %v", cfg.Warnings)
	}
}

func TestImportSettingsDefaultsValidationAndPersistence(t *testing.T) {
	cfg := Default()
	if cfg.Server.Import != (ImportConfig{MaxArchiveSize: "1G", MaxExpandedSize: "4G", MaxFiles: 10000, MaxFileSize: "512M", MaxRatio: 100}) {
		t.Fatalf("unexpected import defaults: %+v", cfg.Server.Import)
	}
	invalid := cfg.Server.Import
	invalid.MaxFiles = 0
	if err := validateImport(invalid); err == nil {
		t.Fatal("zero import file limit was accepted")
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	areaDir := filepath.Join(dir, "server.d")
	if err := os.Mkdir(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	maintenancePath := filepath.Join(areaDir, "maintenance.yml")
	maintenance := []byte("server:\n  restore:\n    max_files: 321\n  backup:\n    retention:\n      max_backups: 7\n")
	if err := os.WriteFile(maintenancePath, maintenance, 0600); err != nil {
		t.Fatal(err)
	}
	want := ImportConfig{MaxArchiveSize: "2G", MaxExpandedSize: "6G", MaxFiles: 5000, MaxFileSize: "128M", MaxRatio: 80}
	if err := SaveImportSettings(configPath, want); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Import != want {
		t.Fatalf("saved import settings = %+v, want %+v", loaded.Server.Import, want)
	}
	if loaded.Server.Restore.MaxFiles != 321 || loaded.Server.Backup.Retention.MaxBackups != 7 {
		t.Fatalf("saving import settings replaced other maintenance values: restore=%+v backup=%+v", loaded.Server.Restore, loaded.Server.Backup.Retention)
	}
	areaContents, err := os.ReadFile(maintenancePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(areaContents), "server:") || !strings.Contains(string(areaContents), "restore:\n  max_files: 321") || !strings.Contains(string(areaContents), "backup:\n  retention:\n    max_backups: 7") {
		t.Fatalf("legacy maintenance drop-in was not migrated in place: %s", areaContents)
	}
	backup, err := os.ReadFile(maintenancePath + ".bak")
	if err != nil || string(backup) != string(maintenance) {
		t.Fatalf("maintenance source backup mismatch: %v", err)
	}
	serverContents, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(serverContents), "import:") || !strings.Contains(string(serverContents), "max_files: 5000") {
		t.Fatalf("server.yml did not receive import settings whose source was the built-in default: %s", serverContents)
	}
}
