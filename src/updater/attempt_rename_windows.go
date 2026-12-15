//go:build windows

package updater

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

func renameAttemptNoReplace(oldPath, newPath string) error {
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
			return fmt.Errorf("consumed attempt marker already exists: %w", os.ErrExist)
		}
		return err
	}
	return nil
}
