package backup

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestCreateApplicationBackupIncludesVerifiedDatabaseAndSecrets(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	backupDir := filepath.Join(root, "backups")
	dataDir := filepath.Join(root, "data")
	databaseDir := filepath.Join(root, "db")
	for _, directory := range []string{configDir, backupDir, dataDir} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	database, err := store.Open(ctx, "sqlite", "", databaseDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	tempDir, err := NewProjectTempDir("webappsgo", "usenexus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(tempDir); err != nil {
			t.Errorf("remove backup temporary directory: %v", err)
		}
	})
	cfg := config.Default()
	cfg.Server.Backup.Retention.MaxTotalSize = "off"
	cfg.Server.Backup.Retention.KeepMonthly = 1
	cfg.Server.Backup.Retention.KeepWeekly = 1
	cfg.Server.Maintenance.Cleanup.DiskThreshold = 100
	result, err := CreateApplicationBackup(ctx, ApplicationRequest{ConfigDir: configDir, DataDir: dataDir, BackupDir: backupDir, Project: "usenexus", Version: "1.2.3", CreatedBy: "test", TempDir: tempDir, Config: cfg, Store: database})
	if err != nil {
		t.Fatal(err)
	}
	if result.Manifest.Type != "full" || result.Manifest.Encrypted {
		t.Fatalf("backup manifest = %+v", result.Manifest)
	}
	archive, err := os.Open(result.Path)
	if err != nil {
		t.Fatal(err)
	}
	contents, readErr := Read(archive, "", RestoreLimits{})
	closeErr := archive.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	for _, name := range []string{"server.yml", "server.db", "users.db", "app_secrets.json"} {
		if _, exists := contents.Files[name]; !exists {
			t.Errorf("backup omitted %s", name)
		}
	}
}

func TestScheduledBackupWritesCumulativeDailyIncrementalBeforeFull(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	configDir, backupDir := filepath.Join(root, "config"), filepath.Join(root, "backups")
	databaseDir := filepath.Join(root, "db")
	for _, directory := range []string{configDir, backupDir} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	configPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	database, err := store.Open(ctx, "sqlite", "", databaseDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.Backup.Retention.MaxTotalSize = "off"
	cfg.Server.Backup.Retention.KeepMonthly = 1
	cfg.Server.Backup.Retention.KeepWeekly = 1
	cfg.Server.Maintenance.Cleanup.DiskThreshold = 100
	run := func() FullBackupResult {
		tempDir, err := NewProjectTempDir("webappsgo", "usenexus")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.RemoveAll(tempDir); err != nil {
				t.Errorf("remove scheduled backup temporary directory: %v", err)
			}
		})
		result, err := CreateApplicationBackup(ctx, ApplicationRequest{ConfigDir: configDir, BackupDir: backupDir, Project: "usenexus", Version: "1.2.3", CreatedBy: "scheduler", TempDir: tempDir, Scheduled: true, ScheduledTask: "backup_daily", Config: cfg, Store: database})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	first := run()
	if first.SkippedIncremental == "" {
		t.Fatal("first run did not report that it skipped the incremental")
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  mode: development\n"), 0600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	second := run()
	if second.SkippedIncremental != "" {
		t.Fatalf("second run skipped incremental: %s", second.SkippedIncremental)
	}
	incrementalPath := filepath.Join(backupDir, "usenexus-daily.tar.gz")
	file, err := os.Open(incrementalPath)
	if err != nil {
		t.Fatal(err)
	}
	incremental, readErr := Read(file, "", RestoreLimits{})
	closeErr := file.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	if incremental.Manifest.Type != "incremental" || incremental.Manifest.BaseBackup != first.Filename {
		t.Fatalf("daily incremental manifest = %+v; base full %q", incremental.Manifest, first.Filename)
	}
	if _, exists := incremental.Files["server.yml"]; !exists {
		t.Fatal("daily incremental omitted changed server.yml")
	}
	if _, err := ReadIncrementalPair(backupDir, filepath.Base(incrementalPath), "", RestoreLimits{}); err != nil {
		t.Fatal(err)
	}
}

func TestApplicationBackupBlocksUnencryptedComplianceBackup(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	configDir, backupDir := filepath.Join(root, "config"), filepath.Join(root, "backups")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(root, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	cfg := config.Default()
	cfg.Server.Compliance["hipaa"] = true
	if _, err := CreateApplicationBackup(ctx, ApplicationRequest{ConfigDir: configDir, BackupDir: backupDir, Project: "usenexus", TempDir: filepath.Join(root, "tmp"), Config: cfg, Store: database}); err == nil {
		t.Fatal("compliance mode accepted an unencrypted backup")
	}
}

func TestCreateApplicationBackupRejectsInvalidSettingsAndMissingDataDirectory(t *testing.T) {
	if _, err := CreateApplicationBackup(context.Background(), ApplicationRequest{}); err == nil {
		t.Fatal("backup accepted missing required settings")
	}
	ctx := context.Background()
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	backupDir := filepath.Join(root, "backups")
	tempDir := filepath.Join(root, "temp")
	for _, directory := range []string{configDir, backupDir, tempDir} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n"), 0600); err != nil {
		t.Fatal(err)
	}
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(root, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.Backup.Retention.MaxTotalSize = "off"
	cfg.Server.Maintenance.Cleanup.DiskThreshold = 100
	request := ApplicationRequest{ConfigDir: configDir, BackupDir: backupDir, Project: "usenexus", TempDir: tempDir, Config: cfg, Store: database}
	unreadable := request
	unreadable.Config.Server.Security.EncryptionKeyUnreadable = true
	if _, err := CreateApplicationBackup(ctx, unreadable); err == nil {
		t.Fatal("backup accepted unreadable encryption settings")
	}
	missingData := request
	missingData.IncludeData = true
	if _, err := CreateApplicationBackup(ctx, missingData); err == nil {
		t.Fatal("backup accepted --include-data without a data directory")
	}
}

func TestNewProjectTempDirValidatesNamesAndUsesPrivatePermissions(t *testing.T) {
	for _, names := range [][2]string{{"", "valid"}, {"org", ""}, {"..", "name"}, {"org", "."}, {"../outside", "name"}, {"org", "nested/name"}} {
		if directory, err := NewProjectTempDir(names[0], names[1]); err == nil {
			_ = os.RemoveAll(directory)
			t.Errorf("NewProjectTempDir(%q, %q) succeeded", names[0], names[1])
		}
	}
	tempRoot := t.TempDir()
	t.Setenv("TMPDIR", tempRoot)
	directory, err := NewProjectTempDir("webappsgo", "usenexus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(directory); err != nil {
			t.Errorf("remove project temporary directory: %v", err)
		}
	})
	if filepath.Dir(filepath.Dir(directory)) != tempRoot || filepath.Base(filepath.Dir(directory)) != "webappsgo" {
		t.Fatalf("project temp directory = %q", directory)
	}
	info, err := os.Stat(directory)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("project temp directory permissions = %v, %v", info, err)
	}
}

func TestPrepareBackupDirectoryRemovesIncompleteStages(t *testing.T) {
	directory := t.TempDir()
	for name, contents := range map[string]string{".backup-create-stale": "partial", ".backup-replace-stale": "partial", "keep.tar.gz": "complete"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := prepareBackupDirectory(directory); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".backup-create-stale", ".backup-replace-stale"} {
		if _, err := os.Stat(filepath.Join(directory, name)); !os.IsNotExist(err) {
			t.Errorf("incomplete backup stage %q remains: %v", name, err)
		}
	}
	if contents, err := os.ReadFile(filepath.Join(directory, "keep.tar.gz")); err != nil || string(contents) != "complete" {
		t.Fatalf("complete backup changed: %q, %v", contents, err)
	}
	file := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(file, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepareBackupDirectory(filepath.Join(file, "child")); err == nil {
		t.Fatal("backup directory creation succeeded below a file")
	}
}

func TestCreateApplicationBackupIncludesDataTreeAndUsesOutputPath(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	dataDir := filepath.Join(root, "data")
	backupDir := filepath.Join(root, "backups")
	tempDir := filepath.Join(root, "temp")
	outputDir := filepath.Join(root, "custom-output")
	for _, directory := range []string{configDir, dataDir, backupDir, tempDir, outputDir, filepath.Join(dataDir, "uploads")} {
		if err := os.MkdirAll(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "uploads", "article.txt"), []byte("article content"), 0600); err != nil {
		t.Fatal(err)
	}
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(root, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.Backup.Retention.MaxTotalSize = "off"
	cfg.Server.Maintenance.Cleanup.DiskThreshold = 100
	outputPath := filepath.Join(outputDir, "operator-backup.tar.gz")
	result, err := CreateApplicationBackup(ctx, ApplicationRequest{
		ConfigDir: configDir, DataDir: dataDir, BackupDir: backupDir, OutputPath: outputPath,
		Project: "usenexus", Version: "1.2.3", TempDir: tempDir, IncludeData: true,
		Config: cfg, Store: database,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Path != outputPath {
		t.Fatalf("backup path = %q, want %q", result.Path, outputPath)
	}
	archive, err := os.Open(result.Path)
	if err != nil {
		t.Fatal(err)
	}
	contents, readErr := Read(archive, "", RestoreLimits{})
	closeErr := archive.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	for _, name := range []string{"data/uploads/article.txt", "data/db/server.db", "data/db/users.db"} {
		if _, exists := contents.Files[name]; !exists {
			t.Errorf("backup omitted %s", name)
		}
	}
}
