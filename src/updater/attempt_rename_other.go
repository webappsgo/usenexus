//go:build !windows

package updater

import (
	"fmt"
	"os"
)

func renameAttemptNoReplace(oldPath, newPath string) error {
	if err := os.Link(oldPath, newPath); err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("consumed attempt marker already exists: %w", os.ErrExist)
		}
		return err
	}
	if err := os.Remove(oldPath); err != nil {
		_ = os.Remove(newPath)
		return err
	}
	return nil
}
