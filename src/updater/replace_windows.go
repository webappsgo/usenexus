//go:build windows

package updater

import (
	"errors"
	"fmt"
	"os"
	"os/exec"

	"golang.org/x/sys/windows"
)

func replaceBinary(currentPath, newBinaryPath string) (resultErr error) {
	adjacentPath, err := copyBesideExecutable(currentPath, newBinaryPath)
	if err != nil {
		return err
	}
	defer func() {
		if err := os.Remove(adjacentPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove adjacent update binary: %w", err))
		}
	}()
	oldPath := currentPath + ".replace-old"
	if _, err := os.Lstat(oldPath); err == nil {
		return errors.New("a previous replacement temporary file already exists")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect replacement temporary file: %w", err)
	}
	currentName, err := windows.UTF16PtrFromString(currentPath)
	if err != nil {
		return err
	}
	oldName, err := windows.UTF16PtrFromString(oldPath)
	if err != nil {
		return err
	}
	adjacentName, err := windows.UTF16PtrFromString(adjacentPath)
	if err != nil {
		return err
	}
	if err := windows.MoveFile(currentName, oldName); err != nil {
		return fmt.Errorf("rename installed binary: %w", err)
	}
	if err := windows.MoveFile(adjacentName, currentName); err != nil {
		if restoreErr := windows.MoveFile(oldName, currentName); restoreErr != nil {
			return fmt.Errorf("install update failed: %v; restoring previous binary failed: %w", err, restoreErr)
		}
		return fmt.Errorf("install update: %w", err)
	}
	if err := os.Remove(oldPath); err != nil {
		return fmt.Errorf("remove replacement temporary file: %w", err)
	}
	return nil
}

func renameFileNoReplace(oldPath, newPath string) error {
	oldName, err := windows.UTF16PtrFromString(oldPath)
	if err != nil {
		return err
	}
	newName, err := windows.UTF16PtrFromString(newPath)
	if err != nil {
		return err
	}
	if err := windows.MoveFile(oldName, newName); err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("destination already exists: %w", os.ErrExist)
		}
		return err
	}
	return nil
}

func restartSelf(args []string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	command := exec.Command(executable, args...)
	command.Stdout, command.Stderr, command.Stdin = os.Stdout, os.Stderr, os.Stdin
	if err := command.Start(); err != nil {
		return fmt.Errorf("restart updated process: %w", err)
	}
	return nil
}
