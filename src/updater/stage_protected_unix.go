//go:build !windows

package updater

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func copyStagedBinary(dataDir, projectName, currentPath string) (protectedPath string, resultErr error) {
	if dataDir == "" || projectName == "" || filepath.Base(projectName) != projectName || currentPath == "" {
		return "", fmt.Errorf("staged update paths are invalid")
	}
	dataFD, err := unix.Open(dataDir, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", fmt.Errorf("open update data directory safely: %w", err)
	}
	defer func() {
		if err := unix.Close(dataFD); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close update data directory: %w", err))
		}
	}()
	var dataInfo unix.Stat_t
	if err := unix.Fstat(dataFD, &dataInfo); err != nil {
		return "", fmt.Errorf("inspect update data directory: %w", err)
	}
	updateFD, err := unix.Openat(dataFD, "update", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", fmt.Errorf("open staged update directory safely: %w", err)
	}
	defer func() {
		if err := unix.Close(updateFD); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close staged update directory: %w", err))
		}
	}()
	fileFD, err := unix.Openat(updateFD, projectName+".new", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", fmt.Errorf("open staged update without following links: %w", err)
	}
	var stagedInfo unix.Stat_t
	if err := unix.Fstat(fileFD, &stagedInfo); err != nil {
		_ = unix.Close(fileFD)
		return "", fmt.Errorf("inspect opened staged update: %w", err)
	}
	if stagedInfo.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fileFD)
		return "", fmt.Errorf("staged update is not a regular file")
	}
	if stagedInfo.Uid != dataInfo.Uid {
		_ = unix.Close(fileFD)
		return "", fmt.Errorf("staged update is not owned by the update service identity")
	}
	source := os.NewFile(uintptr(fileFD), projectName+".new")
	defer func() {
		if err := source.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close opened staged update: %w", err))
		}
	}()
	target, err := os.CreateTemp(filepath.Dir(currentPath), "."+filepath.Base(currentPath)+"-protected-update-*")
	if err != nil {
		return "", fmt.Errorf("create protected update beside installed binary: %w", err)
	}
	targetPath := target.Name()
	removeTarget := true
	defer func() {
		if removeTarget {
			_ = os.Remove(targetPath)
		}
	}()
	if err := target.Chmod(0600); err != nil {
		_ = target.Close()
		return "", fmt.Errorf("protect staged update copy: %w", err)
	}
	if _, err := io.Copy(target, source); err != nil {
		_ = target.Close()
		return "", fmt.Errorf("copy opened staged update: %w", err)
	}
	if err := target.Sync(); err != nil {
		_ = target.Close()
		return "", fmt.Errorf("sync protected staged update: %w", err)
	}
	if err := target.Close(); err != nil {
		return "", fmt.Errorf("close protected staged update: %w", err)
	}
	removeTarget = false
	return targetPath, nil
}
