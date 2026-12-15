package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/backup"
	"github.com/webappsgo/usenexus/src/paths"
)

func TestMaintenanceBackupTestVerifiesArchiveAndSelectsNewestFull(t *testing.T) {
	backupDir := t.TempDir()
	createdAt := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	for _, date := range []string{"2026-12-01", "2026-12-02"} {
		archive, _, err := backup.Create(backup.CreateOptions{Version: "1", CreatedAt: createdAt, CreatedBy: "test", AppVersion: "1", SnapshotAt: createdAt, Files: []backup.InputFile{{Path: "server.yml", Data: []byte("server: {}\n"), MTime: createdAt}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(backupDir, "usenexus_backup_"+date+".tar.gz"), archive, 0600); err != nil {
			t.Fatal(err)
		}
	}
	configDir := t.TempDir()
	resolved := paths.Paths{Config: configDir, Backup: backupDir}
	var output bytes.Buffer
	if err := runMaintenanceBackupTest("usenexus", resolved, nil, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "usenexus_backup_2026-12-02.tar.gz: OK (1 files)") || strings.Contains(output.String(), "2026-12-01") {
		t.Fatalf("verification output did not report only newest full: %q", output.String())
	}
}

func TestMaintenanceBackupTestRequiresPasswordAndHonorsConfiguredLimits(t *testing.T) {
	backupDir := t.TempDir()
	createdAt := time.Now().UTC()
	archive, _, err := backup.Create(backup.CreateOptions{Version: "1", CreatedAt: createdAt, CreatedBy: "test", AppVersion: "1", SnapshotAt: createdAt, Password: "backup-secret", Files: []backup.InputFile{{Path: "server.yml", Data: []byte("server: {}\n"), MTime: createdAt}}})
	if err != nil {
		t.Fatal(err)
	}
	filename := "usenexus_backup_2026-12-02_120000.tar.gz.enc"
	if err := os.WriteFile(filepath.Join(backupDir, filename), archive, 0600); err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	resolved := paths.Paths{Config: configDir, Backup: backupDir}
	var output bytes.Buffer
	err = runMaintenanceBackupTest("usenexus", resolved, []string{filename}, &output)
	if err == nil || !strings.Contains(err.Error(), "USENEXUS_BACKUP_PASSWORD") {
		t.Fatalf("encrypted archive without password error = %v", err)
	}
	t.Setenv("USENEXUS_BACKUP_PASSWORD", "wrong-password")
	err = runMaintenanceBackupTest("usenexus", resolved, []string{filename}, &output)
	if err == nil || strings.Contains(err.Error(), "backup-secret") {
		t.Fatalf("wrong-password error = %v", err)
	}
	t.Setenv("USENEXUS_BACKUP_PASSWORD", "backup-secret")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  restore:\n    max_archive_size: 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	err = runMaintenanceBackupTest("usenexus", resolved, []string{filename}, &output)
	if err == nil || !strings.Contains(err.Error(), backup.ErrRestoreLimit.Error()) {
		t.Fatalf("archive size limit error = %v", err)
	}
}

func TestMaintenanceBackupRejectsInvalidArguments(t *testing.T) {
	resolved := paths.Paths{}
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{name: "missing password", args: []string{"--password"}, want: "--password requires a value"},
		{name: "empty inline password", args: []string{"--password="}, want: "compliance mode"},
		{name: "unsupported option", args: []string{"--restore"}, want: "unsupported backup option"},
		{name: "multiple output files", args: []string{"one.tar.gz", "two.tar.gz"}, want: "usage:"},
	} {
		t.Run(test.name, func(t *testing.T) {
			configDir := t.TempDir()
			resolved.Config = configDir
			if test.name == "empty inline password" {
				if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  compliance:\n    gdpr: true\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := runMaintenanceBackup("usenexus", resolved, test.args)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("backup error = %v; want %q", err, test.want)
			}
		})
	}
}

func TestMaintenanceBackupRequiresReadableConfigAndCompliancePassword(t *testing.T) {
	t.Run("config directory is a file", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "config")
		if err := os.WriteFile(file, []byte("file"), 0600); err != nil {
			t.Fatal(err)
		}
		err := runMaintenanceBackup("usenexus", paths.Paths{Config: file}, nil)
		if err == nil {
			t.Fatal("backup accepted a non-directory config path")
		}
	})

	t.Run("compliance requires encryption", func(t *testing.T) {
		configDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  compliance:\n    gdpr: true\n"), 0600); err != nil {
			t.Fatal(err)
		}
		err := runMaintenanceBackup("usenexus", paths.Paths{Config: configDir}, nil)
		if err == nil || !strings.Contains(err.Error(), "compliance mode requires an encrypted backup") {
			t.Fatalf("compliance backup error = %v", err)
		}
	})
}
