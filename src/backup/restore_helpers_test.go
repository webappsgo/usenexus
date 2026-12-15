package backup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCreateFilesUsesSafeSortedArchiveNames(t *testing.T) {
	root := filepath.Join(testTempDir(t), "source")
	if err := os.MkdirAll(filepath.Join(root, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "z.txt"), []byte("last"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "nested", "a.txt"), []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	files, err := CreateFiles(map[string]string{"config/": root})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || files[0].Path != "config/nested/a.txt" || files[1].Path != "config/z.txt" || string(files[0].Data) != "first" {
		t.Fatalf("captured files = %+v", files)
	}
	if _, err := CreateFiles(map[string]string{"../escape": root}); err == nil {
		t.Fatal("unsafe archive root was accepted")
	}
	if _, err := CreateFiles(map[string]string{"config": filepath.Join(root, "missing")}); err == nil {
		t.Fatal("missing source root was accepted")
	}
}

func TestDependentIncrementalsProtectBaseAndFailClosed(t *testing.T) {
	directory := t.TempDir()
	now := time.Now().UTC()
	fullName, err := FullFilename("usenexus", now, false, false)
	if err != nil {
		t.Fatal(err)
	}
	fullArchive, fullManifest, err := Create(CreateOptions{Version: "1", CreatedAt: now, CreatedBy: "test", AppVersion: "1", SnapshotAt: now, Files: []InputFile{{Path: "data.txt", Data: []byte("base")}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, fullName), fullArchive, 0600); err != nil {
		t.Fatal(err)
	}
	incrementalName := "usenexus-hourly.tar.gz"
	incremental, _, err := Create(CreateOptions{Version: "1", CreatedAt: now, CreatedBy: "test", AppVersion: "1", SnapshotAt: now.Add(time.Minute), BaseBackup: fullName, BaseSHA256: fullManifest.SHA256, Files: []InputFile{{Path: "data.txt", Data: []byte("updated")}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, incrementalName), incremental, 0600); err != nil {
		t.Fatal(err)
	}
	dependents, err := DependentIncrementals(directory, "usenexus", fullName, "", RestoreLimits{})
	if err != nil || len(dependents) != 1 || dependents[0] != incrementalName {
		t.Fatalf("dependent incrementals = %v, %v", dependents, err)
	}
	if err := os.WriteFile(filepath.Join(directory, incrementalName), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := DependentIncrementals(directory, "usenexus", fullName, "", RestoreLimits{}); err == nil {
		t.Fatal("unreadable incremental metadata did not block base deletion")
	}
}

func TestReadAllLimitEnforcesLimitAndCopiesInput(t *testing.T) {
	input := []byte("payload")
	result, err := ReadAllLimit(bytes.NewReader(input), 7)
	if err != nil || !bytes.Equal(result, input) {
		t.Fatalf("bounded read = %q, %v", result, err)
	}
	result[0] = 'P'
	if input[0] != 'p' {
		t.Fatal("bounded read shared the caller's buffer")
	}
	if _, err := ReadAllLimit(strings.NewReader("payload"), 6); err == nil {
		t.Fatal("oversized input passed the limit")
	}
	if _, err := ReadAllLimit(strings.NewReader(""), 0); err != nil {
		t.Fatalf("default limit rejected empty input: %v", err)
	}
}

func TestBackupFileListingPathValidationAndDelete(t *testing.T) {
	directory := testTempDir(t)
	full := "usenexus_backup_2026-11-27.tar.gz"
	incremental := "usenexus-hourly.tar.gz.enc"
	for name, contents := range map[string]string{full: "full", incremental: "incremental", "unrelated.txt": "ignore"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(directory, "usenexus_backup_2026-11-26.tar.gz"), 0700); err != nil {
		t.Fatal(err)
	}
	files, err := ListBackupFiles(directory, "usenexus")
	if err != nil || len(files) != 2 {
		t.Fatalf("listed files = %+v, %v", files, err)
	}
	var incrementalInfo *BackupFileInfo
	for index := range files {
		if files[index].Name == incremental {
			incrementalInfo = &files[index]
		}
	}
	if incrementalInfo == nil || !incrementalInfo.Encrypted || incrementalInfo.Type != "incremental" {
		t.Fatalf("incremental metadata = %+v", incrementalInfo)
	}
	if _, err := BackupFilePath(directory, "usenexus", "../secret"); err == nil {
		t.Fatal("path traversal backup path was accepted")
	}
	if err := DeleteBackup(directory, "usenexus", full); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, full)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("deleted backup still exists: %v", err)
	}
	if err := DeleteBackup(directory, "usenexus", "unrelated.txt"); err == nil {
		t.Fatal("unrelated file was deleted as a backup")
	}
}

func TestCaptureDataTreeSkipsDatabaseFilesAndSymlinks(t *testing.T) {
	root := filepath.Join(testTempDir(t), "data")
	if err := os.MkdirAll(filepath.Join(root, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"assets/logo.svg": "svg", "server.db": "db", "users.db-wal": "wal", "assets/cache.db-shm": "shm"} {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "assets", "logo.svg"), filepath.Join(root, "assets", "linked.svg")); err != nil {
		t.Fatal(err)
	}
	files, err := captureDataTree(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Path != "data/assets/logo.svg" || string(files[0].Data) != "svg" {
		t.Fatalf("captured data tree = %+v", files)
	}
}
