//go:build !windows

package updater

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func clearReadyMarker(dataDir, version string) (resultErr error) {
	updateFD, err := openUpdateDirectory(dataDir)
	if err != nil {
		return err
	}
	defer func() {
		if err := unix.Close(updateFD); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close update directory: %w", err))
		}
	}()
	name := version + ".ready"
	var info unix.Stat_t
	if err := unix.Fstatat(updateFD, name, &info, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
		return nil
	} else if err != nil {
		return fmt.Errorf("inspect stale readiness marker: %w", err)
	}
	if info.Mode&unix.S_IFMT != unix.S_IFREG {
		return errors.New("stale readiness marker is not a regular file")
	}
	if err := unix.Unlinkat(updateFD, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove stale readiness marker: %w", err)
	}
	return nil
}

func writeReadyMarker(dataDir, version string) (resultErr error) {
	updateFD, err := openUpdateDirectory(dataDir)
	if err != nil {
		return err
	}
	defer func() {
		if err := unix.Close(updateFD); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close update directory: %w", err))
		}
	}()
	name := version + ".ready"
	fd, err := unix.Openat(updateFD, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return fmt.Errorf("create update readiness marker: %w", err)
	}
	file := os.NewFile(uintptr(fd), name)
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

func openUpdateDirectory(dataDir string) (int, error) {
	if dataDir == "" {
		return -1, errors.New("update data directory is required")
	}
	dataPath, err := filepath.Abs(dataDir)
	if err != nil {
		return -1, fmt.Errorf("resolve update data directory: %w", err)
	}
	dataFD, err := unix.Open(dataPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return -1, fmt.Errorf("open update data directory: %w", err)
	}
	updateFD, err := unix.Openat(dataFD, "update", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	closeErr := unix.Close(dataFD)
	if err != nil {
		if closeErr != nil {
			return -1, errors.Join(fmt.Errorf("open update directory: %w", err), closeErr)
		}
		return -1, fmt.Errorf("open update directory: %w", err)
	}
	if closeErr != nil {
		_ = unix.Close(updateFD)
		return -1, fmt.Errorf("close update data directory: %w", closeErr)
	}
	return updateFD, nil
}

func setUpdateAttemptEnvironment(projectName, version string) error {
	if projectName == "" || filepath.Base(projectName) != projectName || strings.TrimSpace(version) != version || !updateAttemptVersion.MatchString(version) {
		return errors.New("update attempt environment values are invalid")
	}
	return os.Setenv(UpdateAttemptEnvironmentName(projectName), version)
}
