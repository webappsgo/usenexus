package backup

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"
	"time"

	"modernc.org/sqlite"
)

func TestArchiveRoundTripAndManifestChecksum(t *testing.T) {
	created := time.Date(2026, 11, 26, 10, 30, 0, 0, time.UTC)
	archive, manifest, err := Create(CreateOptions{Version: "1.0.0", CreatedAt: created, SnapshotAt: created, AppVersion: "1.2.3", CreatedBy: "steward", Files: []InputFile{{Path: "server.yml", Data: []byte("server: {}\n")}, {Path: "db/server.db", Data: []byte("sqlite-bytes")}}})
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Type != "full" || manifest.Encrypted || len(manifest.Files) != 2 || manifest.SHA256 != manifestDigest(manifest.Files) {
		t.Fatalf("unexpected manifest: %#v", manifest)
	}
	contents, err := Read(bytes.NewReader(archive), "", RestoreLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if string(contents.Files["server.yml"]) != "server: {}\n" {
		t.Fatalf("unexpected restored config %q", contents.Files["server.yml"])
	}
}

func TestRestoreWritesTLSClientKeyWithPrivatePermissions(t *testing.T) {
	archive, _, err := Create(CreateOptions{Version: "1.0.0", Files: []InputFile{{Path: "ssl/syslog-client.key", Data: []byte("private key")}}})
	if err != nil {
		t.Fatal(err)
	}
	contents, err := Read(bytes.NewReader(archive), "", RestoreLimits{})
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "restore")
	if err := ExtractWithLimits(contents, destination, RestoreLimits{}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(destination, "ssl", "syslog-client.key"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("restored TLS key mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestRestoreMovesExternalTLSFilesIntoConfiguredSSLDirectory(t *testing.T) {
	archive, _, err := Create(CreateOptions{Version: "1.0.0", Files: []InputFile{
		{Path: "server.yml", Data: []byte("server:\n  ssl:\n    cert: ssl/server-cert.pem\n    key: ssl/server-key.pem\n")},
		{Path: "ssl-external/server-cert.pem", Data: []byte("certificate")},
		{Path: "ssl-external/server-key.pem", Data: []byte("private-key")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	contents, err := Read(bytes.NewReader(archive), "", RestoreLimits{})
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "restore")
	if err := ExtractWithLimits(contents, destination, RestoreLimits{}); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"server-cert.pem": "certificate", "server-key.pem": "private-key"} {
		path := filepath.Join(destination, "ssl", name)
		data, err := os.ReadFile(path)
		if err != nil || string(data) != want {
			t.Errorf("restored %s = %q, %v", name, data, err)
		}
	}
	if info, err := os.Stat(filepath.Join(destination, "ssl", "server-key.pem")); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("restored external TLS key mode = %v, %v", info, err)
	}
	if _, err := os.Stat(filepath.Join(destination, "ssl-external")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("archive-only TLS directory should not be restored: %v", err)
	}
}

func TestEncryptedArchiveAuthenticatesHeaderAndPassword(t *testing.T) {
	archive, manifest, err := Create(CreateOptions{Version: "1.0.0", Password: "correct horse", Files: []InputFile{{Path: "server.yml", Data: []byte("server: {}\n")}}})
	if err != nil {
		t.Fatal(err)
	}
	if !manifest.Encrypted || manifest.Encryption != "AES-256-GCM" || string(archive[:5]) != magic || len(archive) < 55 {
		t.Fatalf("unexpected encrypted archive metadata: %#v", manifest)
	}
	if matches, err := PasswordMatchesKeyID(archive, "correct horse"); err != nil || !matches {
		t.Fatalf("password key ID match = %t, %v", matches, err)
	}
	if matches, err := PasswordMatchesKeyID(archive, "wrong password"); err != nil || matches {
		t.Fatalf("wrong password key ID match = %t, %v", matches, err)
	}
	if _, err := Read(bytes.NewReader(archive), "wrong password", RestoreLimits{}); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("wrong password error = %v", err)
	}
	archive[33] ^= 1
	if _, err := Read(bytes.NewReader(archive), "correct horse", RestoreLimits{}); !errors.Is(err, ErrInvalidPassword) {
		t.Fatalf("tampered header error = %v", err)
	}
}

func TestIncrementalRestoreCombinesBaseChangesAndDeletes(t *testing.T) {
	stamp := time.Date(2026, 11, 25, 2, 0, 0, 0, time.UTC)
	_, baseManifest, err := Create(CreateOptions{Version: "1.0.0", CreatedAt: stamp, SnapshotAt: stamp, Files: []InputFile{{Path: "server.yml", Data: []byte("old"), MTime: stamp}, {Path: "removed.txt", Data: []byte("remove"), MTime: stamp}, {Path: "stable.txt", Data: []byte("same"), MTime: stamp}}})
	if err != nil {
		t.Fatal(err)
	}
	baseArchive, _, err := Create(CreateOptions{Version: "1.0.0", CreatedAt: stamp, SnapshotAt: stamp, Files: []InputFile{{Path: "server.yml", Data: []byte("old"), MTime: stamp}, {Path: "removed.txt", Data: []byte("remove"), MTime: stamp}, {Path: "stable.txt", Data: []byte("same"), MTime: stamp}}})
	if err != nil {
		t.Fatal(err)
	}
	base, err := Read(bytes.NewReader(baseArchive), "", RestoreLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if base.Manifest.SHA256 != baseManifest.SHA256 {
		t.Fatal("base manifest changed between equivalent archives")
	}
	next := stamp.Add(24 * time.Hour)
	incrementalArchive, incrementalManifest, err := CreateIncremental(base, "usenexus_backup_2026-11-25.tar.gz", CreateOptions{Version: "1.0.0", CreatedAt: next, SnapshotAt: next, Files: []InputFile{{Path: "server.yml", Data: []byte("new"), MTime: next}, {Path: "stable.txt", Data: []byte("same"), MTime: stamp}}})
	if err != nil {
		t.Fatal(err)
	}
	if incrementalManifest.Type != "incremental" || len(incrementalManifest.Files) != 1 || len(incrementalManifest.Deleted) != 1 || incrementalManifest.BaseSHA256 != baseManifest.SHA256 {
		t.Fatalf("unexpected incremental manifest: %#v", incrementalManifest)
	}
	incremental, err := Read(bytes.NewReader(incrementalArchive), "", RestoreLimits{})
	if err != nil {
		t.Fatal(err)
	}
	restored, err := ApplyIncremental(base, incremental, "usenexus_backup_2026-11-25.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if string(restored.Files["server.yml"]) != "new" || string(restored.Files["stable.txt"]) != "same" {
		t.Fatalf("unexpected merged files %#v", restored.Files)
	}
	if _, exists := restored.Files["removed.txt"]; exists {
		t.Fatal("deleted file remains after restore")
	}
}

func TestReadRejectsUnsafeArchivePaths(t *testing.T) {
	archive, _, err := Create(CreateOptions{Files: []InputFile{{Path: "safe/file.txt", Data: []byte("ok")}}})
	if err != nil {
		t.Fatal(err)
	}
	contents, err := Read(bytes.NewReader(archive), "", RestoreLimits{})
	if err != nil {
		t.Fatal(err)
	}
	contents.Files["../outside"] = []byte("escape")
	if err := Extract(contents, filepath.Join(testTempDir(t), "restore")); err == nil {
		t.Fatal("unsafe restore path was accepted")
	}
}

func TestRestoreLimitsEnforceArchiveAndPathBounds(t *testing.T) {
	archive, _, err := Create(CreateOptions{Files: []InputFile{{Path: "nested/long-name.txt", Data: []byte("content")}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Read(bytes.NewReader(archive), "", RestoreLimits{MaxArchiveBytes: int64(len(archive) - 1)}); !errors.Is(err, ErrRestoreLimit) {
		t.Fatalf("archive size limit error = %v", err)
	}
	if _, err := Read(bytes.NewReader(archive), "", RestoreLimits{MaxPathLength: 8}); !errors.Is(err, ErrRestoreLimit) {
		t.Fatalf("path length limit error = %v", err)
	}
	contents, err := Read(bytes.NewReader(archive), "", RestoreLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if err := checkLimits(contents, RestoreLimits{MaxPathLength: 8}); !errors.Is(err, ErrRestoreLimit) {
		t.Fatalf("expanded path length limit error = %v", err)
	}
}

func TestRetentionKeepsExclusiveYearlyWeeklyAndDaily(t *testing.T) {
	directory := testTempDir(t)
	for _, name := range []string{"usenexus_backup_2025-01-01.tar.gz", "usenexus_backup_2025-01-03.tar.gz", "usenexus_backup_2025-01-05.tar.gz", "usenexus_backup_2025-01-06.tar.gz"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	daily, _, err := Create(CreateOptions{BaseBackup: "usenexus_backup_2025-01-06.tar.gz", BaseSHA256: "base-sha"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "usenexus-daily.tar.gz"), daily, 0600); err != nil {
		t.Fatal(err)
	}
	deleted, err := ApplyRetention(directory, "usenexus", Retention{MaxBackups: 1, KeepWeekly: 1, KeepYearly: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 1 || deleted[0] != "usenexus_backup_2025-01-03.tar.gz" {
		t.Fatalf("deleted backups = %#v", deleted)
	}
	if _, err := os.Stat(filepath.Join(directory, "usenexus_backup_2025-01-01.tar.gz")); err != nil {
		t.Fatal("yearly archive was removed")
	}
	if _, err := os.Stat(filepath.Join(directory, "usenexus_backup_2025-01-05.tar.gz")); err != nil {
		t.Fatal("weekly archive was removed")
	}
}

func TestVerifySQLiteChecksDatabaseIntegrity(t *testing.T) {
	filename := filepath.Join(testTempDir(t), "source.db")
	connector, err := sqlite.NewConnector(filename)
	if err != nil {
		t.Fatal(err)
	}
	database := sql.OpenDB(connector)
	if _, err := database.Exec("CREATE TABLE sample (id INTEGER PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySQLite(data, testTempDir(t)); err != nil {
		t.Fatal(err)
	}
	if err := VerifySQLite([]byte("not sqlite"), testTempDir(t)); err == nil {
		t.Fatal("invalid SQLite data passed integrity verification")
	}
}

func TestBackupPersistenceProtectsFullAndReplacesIncremental(t *testing.T) {
	directory := testTempDir(t)
	if err := WriteExclusive(directory, "usenexus_backup_2026-11-26.tar.gz", []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := WriteExclusive(directory, "usenexus_backup_2026-11-26.tar.gz", []byte("replacement")); err == nil {
		t.Fatal("full backup was overwritten")
	}
	filename := "usenexus-daily.tar.gz"
	if err := WriteReplace(directory, filename, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := WriteReplace(directory, filename, []byte("replacement")); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(filepath.Join(directory, filename))
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "replacement" {
		t.Fatalf("incremental content = %q", contents)
	}
}

func testTempDir(t *testing.T) string {
	t.Helper()
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("resolve test source path")
	}
	ideaPath := filepath.Join(filepath.Dir(sourceFile), "..", "..", "IDEA.md")
	idea, err := os.ReadFile(ideaPath)
	if err != nil {
		t.Fatalf("read project variables: %v", err)
	}
	projectOrg := regexp.MustCompile(`(?m)^project_org:\s*(\S+)`).FindStringSubmatch(string(idea))
	internalName := regexp.MustCompile(`(?m)^internal_name:\s*(\S+)`).FindStringSubmatch(string(idea))
	if len(projectOrg) != 2 || len(internalName) != 2 {
		t.Fatal("project_org/internal_name are missing from IDEA.md")
	}
	base := filepath.Join(os.TempDir(), projectOrg[1])
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.MkdirTemp(base, internalName[1]+"-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return directory
}
