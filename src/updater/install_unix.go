//go:build !windows

package updater

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func validateInstallTarget(executable string) (string, os.FileInfo, error) {
	path, err := filepath.Abs(executable)
	if err != nil {
		return "", nil, fmt.Errorf("resolve current executable path: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", nil, fmt.Errorf("inspect current executable: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", nil, fmt.Errorf("current executable must be a regular non-symlink file")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(owner.Uid) != uint64(os.Geteuid()) {
		return "", nil, fmt.Errorf("current executable is not owned by the effective user")
	}
	dir := filepath.Dir(path)
	dirInfo, err := os.Lstat(dir)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return "", nil, fmt.Errorf("install directory must be a real directory")
	}
	dirOwner, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok || uint64(dirOwner.Uid) != uint64(os.Geteuid()) {
		return "", nil, fmt.Errorf("install directory is not owned by the effective user")
	}
	if dirInfo.Mode().Perm()&0200 == 0 {
		return "", nil, fmt.Errorf("install directory is not owner-writable")
	}
	return path, info, nil
}
