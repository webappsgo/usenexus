package backup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// FullBackupRequest contains a complete point-in-time snapshot and its archive policy.
type FullBackupRequest struct {
	Directory           string
	Project             string
	Version             string
	CreatedBy           string
	AppVersion          string
	Password            string
	CreatedAt           time.Time
	SnapshotAt          time.Time
	Scheduled           bool
	Files               []InputFile
	Retention           Retention
	VerificationTempDir string
	OutputPath          string
}

// FullBackupResult describes the verified archive and any files removed by retention.
type FullBackupResult struct {
	Filename           string
	Path               string
	Manifest           Manifest
	Pruned             []string
	SkippedIncremental string
}

// CreateFullBackup creates a non-overwriting full backup, verifies its persisted bytes,
// then applies retention. Retention never runs if archive creation or verification fails.
func CreateFullBackup(request FullBackupRequest) (FullBackupResult, error) {
	if request.Directory == "" {
		return FullBackupResult{}, errors.New("validate backup directory: directory is required")
	}
	directoryInfo, err := os.Stat(request.Directory)
	if err != nil {
		return FullBackupResult{}, fmt.Errorf("inspect backup directory %s: %w", request.Directory, err)
	}
	if !directoryInfo.IsDir() {
		return FullBackupResult{}, fmt.Errorf("inspect backup directory %s: path is not a directory", request.Directory)
	}
	fileContents := make(map[string][]byte, len(request.Files))
	for _, file := range request.Files {
		fileContents[file.Path] = file.Data
	}
	if err := VerifyDatabases(Contents{Files: fileContents}, request.VerificationTempDir); err != nil {
		return FullBackupResult{}, fmt.Errorf("verify database snapshots: %w", err)
	}

	snapshotAt := request.SnapshotAt.UTC()
	if snapshotAt.IsZero() {
		snapshotAt = SnapshotTime()
	}
	filename, err := FullFilename(request.Project, snapshotAt, request.Password != "", request.Scheduled)
	if err != nil {
		return FullBackupResult{}, fmt.Errorf("name full backup: %w", err)
	}
	createdAt := request.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = snapshotAt
	}
	options := CreateOptions{
		Version:    request.Version,
		CreatedAt:  createdAt,
		CreatedBy:  request.CreatedBy,
		AppVersion: request.AppVersion,
		SnapshotAt: snapshotAt,
		Password:   request.Password,
		Files:      request.Files,
	}
	archive, manifest, err := Create(options)
	if err != nil {
		return FullBackupResult{}, fmt.Errorf("create and verify full backup: %w", err)
	}
	if manifest.Type != "full" {
		return FullBackupResult{}, errors.New("create full backup: generated archive is not a full backup")
	}

	outputDirectory := request.Directory
	if request.OutputPath != "" {
		outputDirectory = filepath.Dir(request.OutputPath)
		customName := filepath.Base(request.OutputPath)
		if !validBaseName(customName) || strings.ContainsAny(customName, `/\\`) {
			return FullBackupResult{}, errors.New("invalid custom backup filename")
		}
		if (request.Password != "" && !strings.HasSuffix(customName, ".tar.gz.enc")) || (request.Password == "" && !strings.HasSuffix(customName, ".tar.gz")) {
			return FullBackupResult{}, errors.New("custom backup filename extension does not match encryption state")
		}
		filename = customName
	} else if request.Scheduled {
		if _, err := os.Lstat(filepath.Join(outputDirectory, filename)); err == nil {
			filename, err = FullFilename(request.Project, snapshotAt, request.Password != "", false)
			if err != nil {
				return FullBackupResult{}, fmt.Errorf("name timestamped scheduled backup: %w", err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return FullBackupResult{}, fmt.Errorf("inspect scheduled backup destination: %w", err)
		}
	}
	if err := WriteExclusive(outputDirectory, filename, archive); err != nil {
		return FullBackupResult{}, fmt.Errorf("persist full backup: %w", err)
	}
	path := filepath.Join(outputDirectory, filename)
	result := FullBackupResult{Filename: filename, Path: path, Manifest: manifest}
	if err := verifyPersistedFull(path, request.Password, manifest); err != nil {
		removeErr := os.Remove(path)
		if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return result, fmt.Errorf("verify persisted full backup: %v; remove failed archive: %w", err, removeErr)
		}
		return FullBackupResult{}, fmt.Errorf("verify persisted full backup: %w", err)
	}

	if filepath.Clean(outputDirectory) == filepath.Clean(request.Directory) {
		pruned, err := ApplyRetention(request.Directory, request.Project, request.Retention)
		result.Pruned = pruned
		if err != nil {
			return result, fmt.Errorf("apply backup retention after verified archive: %w", err)
		}
	}
	return result, nil
}

func verifyPersistedFull(path, password string, expected Manifest) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open archive: %w", err)
	}
	info, statErr := file.Stat()
	if statErr != nil {
		_ = file.Close()
		return fmt.Errorf("inspect archive: %w", statErr)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		_ = file.Close()
		return errors.New("archive is not a non-empty regular file")
	}
	contents, readErr := Read(file, password, RestoreLimits{})
	closeErr := file.Close()
	if readErr != nil {
		return fmt.Errorf("read and extract archive: %w", readErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close archive: %w", closeErr)
	}
	if contents.Manifest.Type != "full" || contents.Manifest.SHA256 != expected.SHA256 {
		return errors.New("persisted archive manifest does not match the created full backup")
	}
	if len(contents.Files) != len(expected.Files) {
		return errors.New("persisted archive content count does not match the created full backup")
	}
	for _, file := range expected.Files {
		content, ok := contents.Files[file.Path]
		if !ok {
			return fmt.Errorf("persisted archive is missing %s", file.Path)
		}
		if int64(len(content)) != file.Size {
			return fmt.Errorf("persisted archive size differs for %s", file.Path)
		}
	}
	return nil
}
