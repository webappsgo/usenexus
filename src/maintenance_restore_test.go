package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/backup"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/paths"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestMaintenanceRestoreAppliesVerifiedFullBackupAfterTypedConfirmation(t *testing.T) {
	resolved := restoreTestPaths(t)
	sourceDB, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "source-db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sourceDB.EnsureGeneratedAppSecrets(context.Background()); err != nil {
		t.Fatal(err)
	}
	appSecrets, err := sourceDB.ExportAppSecrets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	snapshotDir := t.TempDir()
	if err := os.Chmod(snapshotDir, 0700); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(snapshotDir, "server.db")
	if err := sourceDB.SnapshotSQLite(context.Background(), store.ServerOwner, databasePath); err != nil {
		t.Fatal(err)
	}
	if err := sourceDB.Close(); err != nil {
		t.Fatal(err)
	}
	databaseBytes, err := os.ReadFile(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	backupName := writeRestoreTestArchive(t, resolved.Backup, false, []backup.InputFile{
		{Path: "server.yml", Data: []byte("server:\n  mode: production\n")},
		{Path: "server.d/maintenance.yml", Data: []byte("server:\n  backup:\n    retention:\n      max_backups: 3\n")},
		{Path: "server.db", Data: databaseBytes},
		{Path: "app_secrets.json", Data: appSecrets},
	})
	var output bytes.Buffer
	if err := runMaintenanceRestoreWith("usenexus", resolved, []string{backupName}, false, true, strings.NewReader("RESTORE\n"), &output, func() ([]byte, error) { return nil, nil }); err != nil {
		t.Fatal(err)
	}
	for filename, expected := range map[string]string{
		filepath.Join(resolved.Config, "server.yml"):                  "server:\n  mode: production\n",
		filepath.Join(resolved.Config, "server.d", "maintenance.yml"): "backup:\n  retention:\n    max_backups: 3\n",
	} {
		contents, err := os.ReadFile(filename)
		if err != nil || string(contents) != expected {
			t.Errorf("restored %s = %q, %v", filename, contents, err)
		}
	}
	legacyConfig := []byte("server:\n  backup:\n    retention:\n      max_backups: 3\n")
	backup, err := os.ReadFile(filepath.Join(resolved.Config, "server.d", "maintenance.yml.bak"))
	if err != nil || !bytes.Equal(backup, legacyConfig) {
		t.Errorf("restored legacy configuration backup differs from archive: %v", err)
	}
	restoredDatabase, err := store.Open(context.Background(), "sqlite", "", resolved.DB)
	if err != nil {
		t.Fatal(err)
	}
	restoredSecrets, err := restoredDatabase.ExportAppSecrets(context.Background())
	if closeErr := restoredDatabase.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil || !bytes.Equal(restoredSecrets, appSecrets) {
		t.Fatalf("restored application secrets differ from backup: %v", err)
	}
	if !strings.Contains(output.String(), "Backup restored successfully") {
		t.Fatalf("restore result was not reported: %q", output.String())
	}
	auditLog, err := os.ReadFile(filepath.Join(resolved.Logs, "audit.log"))
	if err != nil || !strings.Contains(string(auditLog), `"event":"backup.restored"`) || !strings.Contains(string(auditLog), `"restored_by":"cli"`) {
		t.Fatalf("successful CLI restore audit record = %s, %v", auditLog, err)
	}
}

func TestMaintenanceRestoreRejectsBadConfirmationAndCorruptArchiveWithoutChanges(t *testing.T) {
	for _, test := range []struct {
		name      string
		input     string
		corrupt   bool
		wantError string
	}{
		{name: "confirmation", input: "restore\n", wantError: "exactly RESTORE"},
		{name: "archive", input: "RESTORE\n", corrupt: true, wantError: "verify backup"},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolved := restoreTestPaths(t)
			if err := os.WriteFile(filepath.Join(resolved.Config, "server.yml"), []byte("server: {mode: old}\n"), 0600); err != nil {
				t.Fatal(err)
			}
			backupName := "usenexus_backup_2026-12-02.tar.gz"
			if test.corrupt {
				if err := os.WriteFile(filepath.Join(resolved.Backup, backupName), []byte("not a backup"), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				writeRestoreTestArchive(t, resolved.Backup, false, []backup.InputFile{{Path: "server.yml", Data: []byte("server: {mode: new}\n")}})
			}
			var output bytes.Buffer
			err := runMaintenanceRestoreWith("usenexus", resolved, []string{backupName}, false, true, strings.NewReader(test.input), &output, func() ([]byte, error) { return nil, nil })
			if err == nil || !strings.Contains(err.Error(), test.wantError) {
				t.Fatalf("restore error = %v, want %q", err, test.wantError)
			}
			contents, readErr := os.ReadFile(filepath.Join(resolved.Config, "server.yml"))
			if readErr != nil || string(contents) != "server: {mode: old}\n" {
				t.Fatalf("failed restore changed live configuration: %q, %v", contents, readErr)
			}
		})
	}
}

func TestApplyRestoredFilesRollsBackEarlierFilesOnFailure(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("old config"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.d"), []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	staging := filepath.Join(root, "staging")
	if err := os.MkdirAll(filepath.Join(staging, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staging, "server.yml"), []byte("new config"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staging, "server.d", "settings.yml"), []byte("new settings"), 0600); err != nil {
		t.Fatal(err)
	}
	err := applyRestoredFiles(staging, paths.Paths{Config: configDir}, "sqlite")
	if err == nil {
		t.Fatal("restore with an obstructed destination unexpectedly succeeded")
	}
	contents, readErr := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if readErr != nil || string(contents) != "old config" {
		t.Fatalf("failed apply did not roll back server.yml: %q, %v", contents, readErr)
	}
	if _, statErr := os.Stat(filepath.Join(configDir, "server.d")); statErr != nil && !errors.Is(statErr, os.ErrExist) {
		t.Fatalf("restore rollback removed the obstructing path: %v", statErr)
	}
}

func TestApplyRestoredFilesRollsBackWhenCommitHookFails(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	staging := filepath.Join(root, "staging")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(staging, 0700); err != nil {
		t.Fatal(err)
	}
	currentPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(currentPath, []byte("old config"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staging, "server.yml"), []byte("new config"), 0600); err != nil {
		t.Fatal(err)
	}
	commitErr := errors.New("secret import failed")
	err := applyRestoredFilesWithCommit(staging, paths.Paths{Config: configDir}, "sqlite", func() error { return commitErr })
	if !errors.Is(err, commitErr) {
		t.Fatalf("commit error = %v", err)
	}
	contents, readErr := os.ReadFile(currentPath)
	if readErr != nil || string(contents) != "old config" {
		t.Fatalf("failed commit left restored configuration installed: %q, %v", contents, readErr)
	}
}

func TestMaintenanceRestoreRequiresInteractiveConfirmation(t *testing.T) {
	resolved := restoreTestPaths(t)
	err := runMaintenanceRestoreWith("usenexus", resolved, nil, false, false, strings.NewReader(""), io.Discard, func() ([]byte, error) { return nil, nil })
	if err == nil || !strings.Contains(err.Error(), "interactive terminal") {
		t.Fatalf("non-interactive restore error = %v", err)
	}
}

func TestRestorePromptAndEmptyDatabaseChecks(t *testing.T) {
	var output bytes.Buffer
	prompt := restorePrompt{input: bufio.NewReader(strings.NewReader("RESTORE\r\n")), output: &output, readPassword: func() ([]byte, error) { return []byte("secret"), nil }}
	line, err := prompt.line("Confirm: ")
	if err != nil || line != "RESTORE" || output.String() != "Confirm: " {
		t.Fatalf("line prompt = %q, %v, output=%q", line, err, output.String())
	}
	secret, err := prompt.secret("Password: ")
	if err != nil || secret != "secret" || output.String() != "Confirm: Password: \n" {
		t.Fatalf("secret prompt = %q, %v, output=%q", secret, err, output.String())
	}
	if _, err := (&restorePrompt{input: bufio.NewReader(strings.NewReader("")), output: io.Discard}).line("Confirm: "); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("empty prompt error = %v", err)
	}
	root := t.TempDir()
	emptyFile := filepath.Join(root, "empty.db")
	if err := os.WriteFile(emptyFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if !databaseFilesEmpty(filepath.Join(root, "missing.db"), emptyFile) {
		t.Fatal("missing and empty database files were not treated as a fresh install")
	}
	if err := os.WriteFile(emptyFile, []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	if databaseFilesEmpty(emptyFile) {
		t.Fatal("non-empty database file was treated as fresh")
	}
}

func TestRestoreAuthorizationAllowsRootAndFirstRunAndRequiresAdminOtherwise(t *testing.T) {
	resolved := restoreTestPaths(t)
	prompts := restorePrompt{input: bufio.NewReader(strings.NewReader("")), output: io.Discard, readPassword: func() ([]byte, error) { return nil, nil }}
	if err := authorizeMaintenanceRestore(config.Default(), resolved, true, &prompts); err != nil {
		t.Fatalf("root authorization failed: %v", err)
	}
	if err := authorizeMaintenanceRestore(config.Default(), resolved, false, &prompts); err != nil {
		t.Fatalf("empty database authorization failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(resolved.DB, "server.db"), []byte("not sqlite"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := authorizeMaintenanceRestore(config.Default(), resolved, false, &prompts); err == nil {
		t.Fatal("non-empty uninitialized database allowed restore without admin credentials")
	}
	if err := os.Remove(filepath.Join(resolved.DB, "server.db")); err != nil {
		t.Fatal(err)
	}

	adminPassword, err := service.HashPassword("CurrentAdminPassword123")
	if err != nil {
		t.Fatal(err)
	}
	adminStore, err := store.Open(context.Background(), "sqlite", "", resolved.DB)
	if err != nil {
		t.Fatal(err)
	}
	if err := adminStore.CreateAdmin(context.Background(), store.Admin{Username: "restore-admin", Email: "restore-admin@example.test", PasswordHash: adminPassword}); err != nil {
		_ = adminStore.Close()
		t.Fatal(err)
	}
	if err := adminStore.Close(); err != nil {
		t.Fatal(err)
	}
	configWithSQLite := config.Default()
	configWithSQLite.Database.Driver = "sqlite"
	for _, test := range []struct {
		name        string
		password    string
		wantSuccess bool
	}{
		{name: "invalid credentials", password: "wrong"},
		{name: "valid admin", password: "CurrentAdminPassword123", wantSuccess: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			prompt := restorePrompt{input: bufio.NewReader(strings.NewReader("restore-admin\n")), output: io.Discard, readPassword: func() ([]byte, error) { return []byte(test.password), nil }}
			err := authorizeMaintenanceRestore(configWithSQLite, resolved, false, &prompt)
			if (err == nil) != test.wantSuccess {
				t.Fatalf("authorization error = %v", err)
			}
		})
	}
}

func restoreTestPaths(t *testing.T) paths.Paths {
	t.Helper()
	root := t.TempDir()
	resolved := paths.Paths{
		Config: filepath.Join(root, "config"),
		Data:   filepath.Join(root, "data"),
		DB:     filepath.Join(root, "data", "db"),
		Logs:   filepath.Join(root, "logs"),
		Backup: filepath.Join(root, "backups"),
	}
	for _, directory := range []string{resolved.Config, resolved.Data, resolved.DB, resolved.Logs, resolved.Backup} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	return resolved
}

func writeRestoreTestArchive(t *testing.T, directory string, encrypted bool, files []backup.InputFile) string {
	t.Helper()
	created := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	password := ""
	if encrypted {
		password = "test backup password"
	}
	archive, _, err := backup.Create(backup.CreateOptions{
		Version: "1", CreatedAt: created, SnapshotAt: created, AppVersion: Version,
		CreatedBy: "test", Password: password, Files: files,
	})
	if err != nil {
		t.Fatal(err)
	}
	name, err := backup.FullFilename("usenexus", created, encrypted, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, name), archive, 0600); err != nil {
		t.Fatal(err)
	}
	return name
}
