package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

var applicationBackupMu sync.Mutex

// NewProjectTempDir creates the private project-scoped runtime directory used
// for snapshots and verification output.
func NewProjectTempDir(projectOrg, internalName string) (string, error) {
	if projectOrg == "" || internalName == "" || projectOrg == "." || projectOrg == ".." || internalName == "." || internalName == ".." || filepath.Base(projectOrg) != projectOrg || filepath.Base(internalName) != internalName {
		return "", errors.New("valid project organization and internal name are required")
	}
	tempRoot := os.Getenv("TMPDIR")
	if tempRoot == "" {
		tempRoot = os.TempDir()
	}
	orgDir := filepath.Join(tempRoot, projectOrg)
	if err := os.MkdirAll(orgDir, 0755); err != nil {
		return "", fmt.Errorf("create project temporary directory: %w", err)
	}
	directory, err := os.MkdirTemp(orgDir, internalName+"-")
	if err != nil {
		return "", fmt.Errorf("create private project temporary directory: %w", err)
	}
	if err := os.Chmod(directory, 0700); err != nil {
		_ = os.RemoveAll(directory)
		return "", fmt.Errorf("protect project temporary directory: %w", err)
	}
	return directory, nil
}

// ApplicationRequest provides the application state and policy for one full backup.
type ApplicationRequest struct {
	ConfigDir     string
	DataDir       string
	BackupDir     string
	OutputPath    string
	Project       string
	Version       string
	CreatedBy     string
	TempDir       string
	Password      string
	IncludeSSL    bool
	IncludeData   bool
	Scheduled     bool
	ScheduledTask string
	Config        config.Config
	Store         *store.Store
}

// CreateApplicationBackup captures and verifies one full backup of the application.
func CreateApplicationBackup(ctx context.Context, request ApplicationRequest) (FullBackupResult, error) {
	applicationBackupMu.Lock()
	defer applicationBackupMu.Unlock()
	if request.ConfigDir == "" || request.BackupDir == "" || request.Project == "" || request.TempDir == "" || request.Store == nil {
		return FullBackupResult{}, errors.New("configuration, backup, temporary directories, project name, and database store are required")
	}
	if request.Config.Server.Backup.PasswordUnreadable || request.Config.Server.Security.EncryptionKeyUnreadable {
		return FullBackupResult{}, errors.New("backup encryption settings are unreadable; repair secrets.yml before creating backups")
	}
	password := request.Password
	if password == "" && request.Scheduled {
		password = request.Config.Server.Backup.EncryptionPassword
	}
	if request.Config.Server.Compliance.AnyEnabled() && password == "" {
		return FullBackupResult{}, errors.New("compliance mode requires an encrypted backup; set server.backup.encryption_password in secrets.yml")
	}
	destinationDir := request.BackupDir
	if request.OutputPath != "" {
		destinationDir = filepath.Dir(request.OutputPath)
	}
	if err := prepareBackupDirectory(destinationDir); err != nil {
		return FullBackupResult{}, err
	}
	if filepath.Clean(destinationDir) != filepath.Clean(request.BackupDir) {
		if err := prepareBackupDirectory(request.BackupDir); err != nil {
			return FullBackupResult{}, err
		}
	}
	if err := checkBackupDisk(destinationDir, request.Project, request.Config.Server.Maintenance.Cleanup.DiskThreshold); err != nil {
		return FullBackupResult{}, err
	}
	snapshotAt := SnapshotTime()
	files, err := CaptureConfigWithSettings(request.ConfigDir, request.IncludeSSL, request.Config)
	if err != nil {
		return FullBackupResult{}, fmt.Errorf("capture configuration files: %w", err)
	}
	databaseFiles, err := CaptureDatabaseFiles(ctx, request.Store, filepath.Join(request.TempDir, "database-snapshots"))
	if err != nil {
		return FullBackupResult{}, err
	}
	files = append(files, databaseFiles...)
	if request.IncludeData {
		if request.DataDir == "" {
			return FullBackupResult{}, errors.New("data directory is required when --include-data is set")
		}
		dataFiles, err := captureDataTree(request.DataDir)
		if err != nil {
			return FullBackupResult{}, err
		}
		files = append(files, dataFiles...)
		for _, file := range databaseFiles {
			if file.Path == "server.db" || file.Path == "users.db" {
				file.Path = filepath.ToSlash(filepath.Join("data", "db", file.Path))
				files = append(files, file)
			}
		}
	}
	var staleIncrementals []string
	skippedIncremental := ""
	if request.ScheduledTask == "backup_hourly" {
		result, err := createScheduledIncremental(ctx, request, files, password, snapshotAt, "hourly")
		if err != nil {
			return FullBackupResult{}, err
		}
		if result.Filename == "" {
			return result, nil
		}
		if err := removeStaleIncrementals(request.BackupDir, result.Pruned); err != nil {
			return result, err
		}
		return result, nil
	}
	if request.Scheduled {
		incrementalResult, incrementalErr := createScheduledIncremental(ctx, request, files, password, snapshotAt, "daily")
		err = incrementalErr
		if err != nil {
			return FullBackupResult{}, fmt.Errorf("create daily incremental backup: %w", err)
		}
		staleIncrementals = incrementalResult.Pruned
		skippedIncremental = incrementalResult.SkippedIncremental
	}
	result, err := CreateFullBackup(FullBackupRequest{
		Directory: request.BackupDir, Project: request.Project, Version: request.Version,
		CreatedBy: request.CreatedBy, AppVersion: request.Version, Password: password,
		CreatedAt: time.Now().UTC(), SnapshotAt: snapshotAt, Scheduled: request.Scheduled,
		Files: files, OutputPath: request.OutputPath, Retention: Retention{
			MaxBackups:   request.Config.Server.Backup.Retention.MaxBackups,
			KeepWeekly:   request.Config.Server.Backup.Retention.KeepWeekly,
			KeepMonthly:  request.Config.Server.Backup.Retention.KeepMonthly,
			KeepYearly:   request.Config.Server.Backup.Retention.KeepYearly,
			MaxTotalSize: request.Config.Server.Backup.Retention.MaxTotalSize,
		}, VerificationTempDir: filepath.Join(request.TempDir, "verification"),
	})
	if err != nil {
		return result, err
	}
	result.SkippedIncremental = skippedIncremental
	if err := removeStaleIncrementals(request.BackupDir, staleIncrementals); err != nil {
		return result, err
	}
	result.Pruned = append(result.Pruned, staleIncrementals...)
	return result, nil
}

func removeStaleIncrementals(directory string, filenames []string) error {
	for _, filename := range filenames {
		if filename == "" {
			continue
		}
		if err := os.Remove(filepath.Join(directory, filename)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove replaced incremental %s: %w", filename, err)
		}
	}
	return nil
}

func createScheduledIncremental(ctx context.Context, request ApplicationRequest, files []InputFile, password string, snapshotAt time.Time, interval string) (FullBackupResult, error) {
	if err := prepareBackupDirectory(request.BackupDir); err != nil {
		return FullBackupResult{}, err
	}
	baseName, err := SelectNewestFull(request.BackupDir, request.Project)
	if errors.Is(err, os.ErrNotExist) {
		return FullBackupResult{SkippedIncremental: "no previous full backup exists"}, nil
	}
	if err != nil {
		return FullBackupResult{}, err
	}
	basePath, err := BackupFilePath(request.BackupDir, request.Project, baseName)
	if err != nil {
		return FullBackupResult{}, err
	}
	baseData, err := os.ReadFile(basePath)
	if err != nil {
		return FullBackupResult{}, err
	}
	base, err := Read(bytes.NewReader(baseData), password, RestoreLimits{})
	if err != nil {
		if len(baseData) >= len(magic) && string(baseData[:len(magic)]) == magic {
			matches, headerErr := PasswordMatchesKeyID(baseData, password)
			if headerErr != nil {
				return FullBackupResult{SkippedIncremental: "previous full backup header is corrupt"}, nil
			}
			if !matches {
				return FullBackupResult{SkippedIncremental: "backup password changed"}, nil
			}
		}
		return FullBackupResult{SkippedIncremental: "previous full backup is corrupt or uses a different password"}, nil
	}
	if base.Manifest.Type != "full" {
		return FullBackupResult{}, fmt.Errorf("base backup %s is not a full backup", baseName)
	}
	current := make(map[string]InputFile, len(files))
	for _, file := range files {
		current[file.Path] = file
	}
	baseMetadata := make(map[string]File, len(base.Manifest.Files))
	for _, file := range base.Manifest.Files {
		baseMetadata[file.Path] = file
	}
	changed := make([]InputFile, 0)
	for path, file := range current {
		old, exists := baseMetadata[path]
		digest := sha256.Sum256(file.Data)
		if !exists || old.Size != int64(len(file.Data)) || old.MTime != file.MTime.UTC().Unix() || old.SHA256 != hex.EncodeToString(digest[:]) {
			changed = append(changed, file)
		}
	}
	deleted := make([]string, 0)
	for path := range baseMetadata {
		if _, exists := current[path]; !exists {
			deleted = append(deleted, path)
		}
	}
	sort.Slice(changed, func(i, j int) bool { return changed[i].Path < changed[j].Path })
	sort.Strings(deleted)
	archive, manifest, err := Create(CreateOptions{Version: request.Version, CreatedAt: time.Now().UTC(), CreatedBy: "scheduler", AppVersion: request.Version, SnapshotAt: snapshotAt, Password: password, BaseBackup: baseName, BaseSHA256: base.Manifest.SHA256, Deleted: deleted, Files: changed})
	if err != nil {
		return FullBackupResult{}, err
	}
	incremental, err := Read(bytes.NewReader(archive), password, RestoreLimits{})
	if err != nil {
		return FullBackupResult{}, fmt.Errorf("verify %s incremental archive: %w", interval, err)
	}
	merged, err := ApplyIncremental(base, incremental, baseName)
	if err != nil {
		return FullBackupResult{}, fmt.Errorf("verify %s incremental base: %w", interval, err)
	}
	if err := VerifyDatabases(merged, filepath.Join(request.TempDir, "verification")); err != nil {
		return FullBackupResult{}, fmt.Errorf("verify %s incremental databases: %w", interval, err)
	}
	filename, err := IncrementalFilename(request.Project, interval, manifest.Encrypted)
	if err != nil {
		return FullBackupResult{}, err
	}
	if err := WriteReplace(request.BackupDir, filename, archive); err != nil {
		return FullBackupResult{}, err
	}
	oldExtension := oppositeIncrementalFilename(request.Project, interval, manifest.Encrypted)
	return FullBackupResult{Filename: filename, Path: filepath.Join(request.BackupDir, filename), Manifest: manifest, Pruned: []string{oldExtension}}, nil
}

func oppositeIncrementalFilename(project, interval string, encrypted bool) string {
	filename, _ := IncrementalFilename(project, interval, !encrypted)
	return filename
}

func prepareBackupDirectory(directory string) error {
	mode := os.FileMode(0700)
	if os.Geteuid() == 0 {
		mode = 0755
	}
	if err := os.MkdirAll(directory, mode); err != nil {
		return fmt.Errorf("ensure backup directory %s: %w", directory, err)
	}
	probe, err := os.CreateTemp(directory, ".backup-probe-*")
	if err != nil {
		info, statErr := os.Stat(directory)
		if statErr == nil {
			return fmt.Errorf("backup directory %s is not writable (owner %v, mode %04o, user %d): %w", directory, info.Sys(), info.Mode().Perm(), os.Geteuid(), err)
		}
		return fmt.Errorf("backup directory %s is not writable: %w", directory, err)
	}
	name := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("close backup directory write probe: %w", err)
	}
	if err := os.Remove(name); err != nil {
		return fmt.Errorf("remove backup directory write probe: %w", err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return fmt.Errorf("inspect backup directory: %w", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".backup-create-") || strings.HasPrefix(entry.Name(), ".backup-replace-") {
			if err := os.Remove(filepath.Join(directory, entry.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove incomplete backup staging file %s: %w", entry.Name(), err)
			}
		}
	}
	return nil
}

func checkBackupDisk(directory, project string, threshold int) error {
	usage, err := disk.Usage(directory)
	if err != nil {
		return fmt.Errorf("check free space for backup directory %s: %w", directory, err)
	}
	if threshold > 0 && usage.UsedPercent > float64(threshold) {
		return fmt.Errorf("backup skipped because disk usage %.1f%% exceeds the configured %d%% threshold", usage.UsedPercent, threshold)
	}
	files, err := listRegularBackups(directory, project)
	if err != nil {
		return fmt.Errorf("inspect existing backups for free-space check: %w", err)
	}
	if len(files) > 0 {
		latest := files[len(files)-1]
		if usage.Free < uint64(latest.size)*2 {
			return fmt.Errorf("backup skipped because free space (%d bytes) is less than twice the latest backup size (%d bytes)", usage.Free, latest.size)
		}
	}
	return nil
}

func captureDataTree(directory string) ([]InputFile, error) {
	root, err := filepath.Abs(directory)
	if err != nil {
		return nil, fmt.Errorf("resolve data directory: %w", err)
	}
	files := make([]InputFile, 0)
	err = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			return nil
		}
		name := filepath.Base(path)
		if name == "server.db" || name == "users.db" || strings.HasSuffix(name, ".db-wal") || strings.HasSuffix(name, ".db-shm") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		files = append(files, InputFile{Path: filepath.ToSlash(filepath.Join("data", relative)), Data: data, MTime: info.ModTime().UTC()})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("capture data directory: %w", err)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}
