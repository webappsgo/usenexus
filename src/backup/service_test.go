package backup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCreateFullBackupUsesSpecFilenameAndVerifiesPersistedArchive(t *testing.T) {
	directory := testTempDir(t)
	snapshot := time.Date(2026, 11, 26, 2, 0, 0, 0, time.UTC)
	result, err := CreateFullBackup(FullBackupRequest{
		Directory:  directory,
		Project:    "usenexus",
		Version:    "1.0.0",
		AppVersion: "1.2.3",
		SnapshotAt: snapshot,
		Scheduled:  true,
		Files:      []InputFile{{Path: "server.yml", Data: []byte("server: {}\n"), MTime: snapshot}},
		Retention:  Retention{MaxBackups: 5},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Filename != "usenexus_backup_2026-11-26.tar.gz" {
		t.Fatalf("filename = %q", result.Filename)
	}
	if result.Path != filepath.Join(directory, result.Filename) {
		t.Fatalf("path = %q", result.Path)
	}
	if result.Manifest.Type != "full" || !result.Manifest.SnapshotAt.Equal(snapshot) {
		t.Fatalf("manifest = %#v", result.Manifest)
	}
	info, err := os.Stat(result.Path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		t.Fatalf("persisted archive has unexpected metadata: %#v", info)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("archive permissions = %04o, want 0600", info.Mode().Perm())
	}
	file, err := os.Open(result.Path)
	if err != nil {
		t.Fatal(err)
	}
	contents, readErr := Read(file, "", RestoreLimits{})
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("read persisted archive: read=%v close=%v", readErr, closeErr)
	}
	if string(contents.Files["server.yml"]) != "server: {}\n" {
		t.Fatalf("persisted file contents = %q", contents.Files["server.yml"])
	}

	second, err := CreateFullBackup(FullBackupRequest{
		Directory:  directory,
		Project:    "usenexus",
		SnapshotAt: snapshot,
		Scheduled:  true,
		Files:      []InputFile{{Path: "server.yml", Data: []byte("replacement\n")}},
		Retention:  Retention{MaxBackups: 5},
	})
	if err != nil {
		t.Fatalf("second full backup did not get a timestamped filename: %v", err)
	}
	if second.Filename == result.Filename || !strings.Contains(second.Filename, "2026-11-26_") {
		t.Fatalf("second full filename = %q, want a new timestamped full archive", second.Filename)
	}
	file, err = os.Open(result.Path)
	if err != nil {
		t.Fatal(err)
	}
	unchanged, readErr := Read(file, "", RestoreLimits{})
	closeErr = file.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("re-read existing archive: read=%v close=%v", readErr, closeErr)
	}
	if !bytes.Equal(unchanged.Files["server.yml"], []byte("server: {}\n")) {
		t.Fatal("failed duplicate creation changed the existing archive")
	}
}

func TestCreateFullBackupAppliesRetentionAfterSuccessfulVerification(t *testing.T) {
	directory := testTempDir(t)
	oldSnapshot := time.Date(2026, 11, 25, 2, 0, 0, 0, time.UTC)
	oldName, err := FullFilename("usenexus", oldSnapshot, false, true)
	if err != nil {
		t.Fatal(err)
	}
	oldArchive, _, err := Create(CreateOptions{
		Version:    "1.0.0",
		CreatedAt:  oldSnapshot,
		SnapshotAt: oldSnapshot,
		Files:      []InputFile{{Path: "server.yml", Data: []byte("old\n"), MTime: oldSnapshot}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteExclusive(directory, oldName, oldArchive); err != nil {
		t.Fatal(err)
	}

	newSnapshot := oldSnapshot.Add(24 * time.Hour)
	result, err := CreateFullBackup(FullBackupRequest{
		Directory:  directory,
		Project:    "usenexus",
		Version:    "1.0.0",
		SnapshotAt: newSnapshot,
		Scheduled:  true,
		Files:      []InputFile{{Path: "server.yml", Data: []byte("new\n"), MTime: newSnapshot}},
		Retention:  Retention{MaxBackups: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Pruned) != 1 || result.Pruned[0] != oldName {
		t.Fatalf("pruned = %#v, want [%q]", result.Pruned, oldName)
	}
	if _, err := os.Stat(filepath.Join(directory, oldName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old full backup remains after verified replacement: %v", err)
	}
	if _, err := os.Stat(result.Path); err != nil {
		t.Fatalf("new verified archive is missing: %v", err)
	}
}

func TestCreateFullBackupLeavesExistingArchivesWhenCreationFails(t *testing.T) {
	directory := testTempDir(t)
	oldSnapshot := time.Date(2026, 11, 25, 2, 0, 0, 0, time.UTC)
	oldName, err := FullFilename("usenexus", oldSnapshot, false, true)
	if err != nil {
		t.Fatal(err)
	}
	oldArchive, _, err := Create(CreateOptions{SnapshotAt: oldSnapshot, Files: []InputFile{{Path: "server.yml", Data: []byte("old\n")}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteExclusive(directory, oldName, oldArchive); err != nil {
		t.Fatal(err)
	}

	_, err = CreateFullBackup(FullBackupRequest{
		Directory:  directory,
		Project:    "usenexus",
		SnapshotAt: oldSnapshot.Add(24 * time.Hour),
		Scheduled:  true,
		Files:      []InputFile{{Path: "../escape", Data: []byte("invalid")}},
		Retention:  Retention{MaxBackups: 1},
	})
	if err == nil {
		t.Fatal("invalid archive content was accepted")
	}
	if _, err := os.Stat(filepath.Join(directory, oldName)); err != nil {
		t.Fatalf("existing valid archive was removed after creation failed: %v", err)
	}
}

func TestCreateFullBackupReportsRetentionFailureAfterKeepingVerifiedArchive(t *testing.T) {
	directory := testTempDir(t)
	snapshot := time.Date(2026, 11, 26, 2, 0, 0, 0, time.UTC)
	result, err := CreateFullBackup(FullBackupRequest{
		Directory:  directory,
		Project:    "usenexus",
		Version:    "1.0.0",
		SnapshotAt: snapshot,
		Scheduled:  true,
		Files:      []InputFile{{Path: "server.yml", Data: []byte("server: {}\n")}},
		Retention:  Retention{MaxBackups: 1, MaxTotalSize: "invalid"},
	})
	if err == nil {
		t.Fatal("invalid retention size was accepted")
	}
	if result.Path == "" || result.Manifest.Type != "full" {
		t.Fatalf("retention failure lost the verified backup result: %#v", result)
	}
	if _, statErr := os.Stat(result.Path); statErr != nil {
		t.Fatalf("verified archive missing after retention failure: %v", statErr)
	}
}
