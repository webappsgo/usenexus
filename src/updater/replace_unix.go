//go:build !windows

package updater

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func renameFileNoReplace(oldPath, newPath string) error {
	if err := os.Link(oldPath, newPath); err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("destination already exists: %w", os.ErrExist)
		}
		return err
	}
	if err := os.Remove(oldPath); err != nil {
		_ = os.Remove(newPath)
		return err
	}
	return nil
}

func replaceBinary(currentPath, newBinaryPath string) (resultErr error) {
	info, err := os.Stat(currentPath)
	if err != nil {
		return fmt.Errorf("inspect installed binary: %w", err)
	}
	adjacentPath, err := copyBesideExecutable(currentPath, newBinaryPath)
	if err != nil {
		return err
	}
	defer func() {
		if err := os.Remove(adjacentPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove adjacent update binary: %w", err))
		}
	}()
	if err := os.Rename(adjacentPath, currentPath); err != nil {
		return fmt.Errorf("replace installed binary: %w", err)
	}
	if err := os.Chmod(currentPath, info.Mode().Perm()); err != nil {
		return fmt.Errorf("restore installed binary permissions: %w", err)
	}
	return nil
}

func restartSelf(args []string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	argv := append([]string{executable}, args...)
	return syscall.Exec(executable, argv, os.Environ())
}
