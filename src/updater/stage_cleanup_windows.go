//go:build windows

package updater

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

func removeStagedUpdate(stageDir, projectName string) (resultErr error) {
	if projectName == "" || filepath.Base(projectName) != projectName || filepath.Base(stageDir) != "update" {
		return errors.New("staged update cleanup paths are invalid")
	}
	dataHandle, err := openUpdatePath(filepath.Dir(stageDir), true)
	if err != nil {
		return fmt.Errorf("open update data directory for cleanup: %w", err)
	}
	defer func() {
		if err := windows.CloseHandle(dataHandle); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close update data directory: %w", err))
		}
	}()
	updateHandle, err := openUpdatePath(stageDir, true)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open staged update directory for cleanup: %w", err)
	}
	defer func() {
		if err := windows.CloseHandle(updateHandle); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close staged update directory: %w", err))
		}
	}()
	var failures []string
	for _, name := range []string{projectName + ".new", projectName + ".new.download", "version", "sha256"} {
		filePath := filepath.Join(stageDir, name)
		info, err := os.Lstat(filePath)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		path, err := windows.UTF16PtrFromString(filePath)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		remove := windows.DeleteFile
		if info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			remove = windows.RemoveDirectory
		}
		if err := remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			failures = append(failures, err.Error())
		}
	}
	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	return nil
}
