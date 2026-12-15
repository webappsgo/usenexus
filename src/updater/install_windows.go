//go:build windows

package updater

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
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
	dirInfo, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return "", nil, fmt.Errorf("install directory must be a real directory")
	}
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", nil, fmt.Errorf("inspect current Windows user: %w", err)
	}
	for _, target := range []string{path, filepath.Dir(path)} {
		descriptor, err := windows.GetNamedSecurityInfo(target, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if err != nil {
			return "", nil, fmt.Errorf("inspect install ownership: %w", err)
		}
		if descriptor == nil {
			return "", nil, fmt.Errorf("install path has no ownership descriptor")
		}
		owner, _, err := descriptor.Owner()
		if err != nil || owner == nil || !owner.Equals(tokenUser.User.Sid) {
			return "", nil, fmt.Errorf("install path is not owned by the current Windows user")
		}
	}
	probe, err := os.CreateTemp(filepath.Dir(path), ".usenexus-write-check-*")
	if err != nil {
		return "", nil, fmt.Errorf("install directory is not writable: %w", err)
	}
	probePath := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(probePath)
		return "", nil, fmt.Errorf("close install directory write check: %w", err)
	}
	if err := os.Remove(probePath); err != nil {
		return "", nil, fmt.Errorf("remove install directory write check: %w", err)
	}
	return path, info, nil
}
