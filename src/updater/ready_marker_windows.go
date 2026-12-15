//go:build windows

package updater

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func clearReadyMarker(dataDir, version string) error {
	updateDir, err := validateReadyDirectory(dataDir)
	if err != nil {
		return err
	}
	path := filepath.Join(updateDir, version+".ready")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect stale readiness marker: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("stale readiness marker is not a regular file")
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale readiness marker: %w", err)
	}
	return nil
}

func writeReadyMarker(dataDir, version string) (resultErr error) {
	updateDir, err := validateReadyDirectory(dataDir)
	if err != nil {
		return err
	}
	path := filepath.Join(updateDir, version+".ready")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create update readiness marker: %w", err)
	}
	if _, err := file.WriteString(version + "\n"); err != nil {
		_ = file.Close()
		return fmt.Errorf("write update readiness marker: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync update readiness marker: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close update readiness marker: %w", err)
	}
	return nil
}

func validateReadyDirectory(dataDir string) (string, error) {
	if dataDir == "" {
		return "", errors.New("update data directory is required")
	}
	dataInfo, err := os.Lstat(dataDir)
	if err != nil || !dataInfo.IsDir() || dataInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("update data path is not a real directory")
	}
	updateDir := filepath.Join(dataDir, "update")
	updateInfo, err := os.Lstat(updateDir)
	if err != nil || !updateInfo.IsDir() || updateInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("update path is not a real directory")
	}
	return updateDir, nil
}

func setUpdateAttemptEnvironment(string, string) error { return nil }
