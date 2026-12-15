package backup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// BackupFileInfo is the non-secret metadata available without decrypting an archive.
type BackupFileInfo struct {
	Name       string    `json:"name"`
	Size       int64     `json:"size"`
	ModifiedAt time.Time `json:"modified_at"`
	Encrypted  bool      `json:"encrypted"`
	Type       string    `json:"type"`
}

// ListBackupFiles returns only regular files using this project's backup names.
func ListBackupFiles(directory, project string) ([]BackupFileInfo, error) {
	files, err := listRegularBackups(directory, project)
	if err != nil {
		return nil, fmt.Errorf("list backup files: %w", err)
	}
	result := make([]BackupFileInfo, 0, len(files))
	for _, file := range files {
		kind := "full"
		if isIncrementalName(file.name, project) {
			kind = "incremental"
		}
		result = append(result, BackupFileInfo{Name: file.name, Size: file.size, ModifiedAt: file.modTime, Encrypted: strings.HasSuffix(file.name, ".enc"), Type: kind})
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].ModifiedAt.Equal(result[j].ModifiedAt) {
			return result[i].Name > result[j].Name
		}
		return result[i].ModifiedAt.After(result[j].ModifiedAt)
	})
	return result, nil
}

// BackupFilePath resolves a backup filename inside the configured backup directory.
func BackupFilePath(directory, project, name string) (string, error) {
	if !validBaseName(name) || !matchesBackupName(name, project) {
		return "", errors.New("backup file was not found")
	}
	filename := filepath.Join(directory, name)
	info, err := os.Lstat(filename)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("backup path is not a regular file")
	}
	return filename, nil
}

// DeleteBackup removes one regular backup file and refuses arbitrary paths.
func DeleteBackup(directory, project, name string) error {
	filename, err := BackupFilePath(directory, project, name)
	if err != nil {
		return err
	}
	if err := os.Remove(filename); err != nil {
		return fmt.Errorf("delete backup %s: %w", name, err)
	}
	return nil
}

// DependentIncrementals returns retained incremental archives that name base as
// their full backup. It fails closed when any incremental cannot be inspected.
func DependentIncrementals(directory, project, base, password string, limits RestoreLimits) ([]string, error) {
	if _, err := BackupFilePath(directory, project, base); err != nil {
		return nil, err
	}
	files, err := ListBackupFiles(directory, project)
	if err != nil {
		return nil, err
	}
	var dependents []string
	for _, file := range files {
		if file.Type != "incremental" {
			continue
		}
		path, err := BackupFilePath(directory, project, file.Name)
		if err != nil {
			return nil, fmt.Errorf("inspect incremental backup %s: %w", file.Name, err)
		}
		archive, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("inspect incremental backup %s: %w", file.Name, err)
		}
		contents, readErr := Read(archive, password, limits)
		closeErr := archive.Close()
		if readErr != nil {
			return nil, fmt.Errorf("inspect incremental backup %s: %w", file.Name, readErr)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("inspect incremental backup %s: %w", file.Name, closeErr)
		}
		if contents.Manifest.Type == "incremental" && contents.Manifest.BaseBackup == base {
			dependents = append(dependents, file.Name)
		}
	}
	sort.Strings(dependents)
	return dependents, nil
}
