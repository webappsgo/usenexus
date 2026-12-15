//go:build !windows

package updater

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func removeStagedUpdate(stageDir, projectName string) (resultErr error) {
	if projectName == "" || filepath.Base(projectName) != projectName || filepath.Base(stageDir) != "update" {
		return errors.New("staged update cleanup paths are invalid")
	}
	dataFD, err := unix.Open(filepath.Dir(stageDir), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open update data directory for cleanup: %w", err)
	}
	defer func() {
		if err := unix.Close(dataFD); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close update data directory: %w", err))
		}
	}()
	updateFD, err := unix.Openat(dataFD, "update", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("open staged update directory for cleanup: %w", err)
	}
	defer func() {
		if err := unix.Close(updateFD); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close staged update directory: %w", err))
		}
	}()
	var failures []string
	for _, name := range []string{projectName + ".new", projectName + ".new.download", "version", "sha256"} {
		var info unix.Stat_t
		if err := unix.Fstatat(updateFD, name, &info, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
			continue
		} else if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		flags := 0
		if info.Mode&unix.S_IFMT == unix.S_IFDIR {
			flags = unix.AT_REMOVEDIR
		}
		if err := unix.Unlinkat(updateFD, name, flags); err != nil && !errors.Is(err, unix.ENOENT) {
			failures = append(failures, err.Error())
		}
	}
	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	return nil
}
