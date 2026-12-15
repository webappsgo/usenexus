//go:build windows

package updater

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func copyStagedBinary(dataDir, projectName, currentPath string) (protectedPath string, resultErr error) {
	if dataDir == "" || projectName == "" || filepath.Base(projectName) != projectName || currentPath == "" {
		return "", fmt.Errorf("staged update paths are invalid")
	}
	dataPath, err := filepath.Abs(dataDir)
	if err != nil {
		return "", fmt.Errorf("resolve update data directory: %w", err)
	}
	dataHandle, err := openUpdatePath(dataPath, true)
	if err != nil {
		return "", fmt.Errorf("open update data directory safely: %w", err)
	}
	defer func() {
		if err := windows.CloseHandle(dataHandle); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close update data directory: %w", err))
		}
	}()
	dataOwner, err := updatePathOwner(dataHandle)
	if err != nil {
		return "", fmt.Errorf("inspect update data directory owner: %w", err)
	}
	stageDir := filepath.Join(dataPath, "update")
	stageHandle, err := openUpdatePath(stageDir, true)
	if err != nil {
		return "", fmt.Errorf("open staged update directory safely: %w", err)
	}
	defer func() {
		if err := windows.CloseHandle(stageHandle); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close staged update directory: %w", err))
		}
	}()
	stageOwner, err := updatePathOwner(stageHandle)
	if err != nil || !stageOwner.Equals(dataOwner) {
		return "", fmt.Errorf("staged update directory owner does not match the update service identity")
	}
	filePath := filepath.Join(stageDir, projectName+".new")
	fileHandle, err := openUpdatePath(filePath, false)
	if err != nil {
		return "", fmt.Errorf("open staged update without following reparse points: %w", err)
	}
	fileInfo, err := updatePathInformation(fileHandle, false)
	if err != nil {
		_ = windows.CloseHandle(fileHandle)
		return "", fmt.Errorf("inspect opened staged update: %w", err)
	}
	if fileInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || fileInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(fileHandle)
		return "", fmt.Errorf("staged update is not a regular file")
	}
	fileOwner, err := updatePathOwner(fileHandle)
	if err != nil || !fileOwner.Equals(dataOwner) {
		_ = windows.CloseHandle(fileHandle)
		return "", fmt.Errorf("staged update is not owned by the update service identity")
	}
	source := os.NewFile(uintptr(fileHandle), projectName+".new")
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

func openUpdatePath(path string, directory bool) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if directory {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return windows.InvalidHandle, err
	}
	info, err := updatePathInformation(handle, directory)
	if err != nil {
		_ = windows.CloseHandle(handle)
		return windows.InvalidHandle, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(handle)
		return windows.InvalidHandle, fmt.Errorf("path is a reparse point")
	}
	if directory != (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) {
		_ = windows.CloseHandle(handle)
		return windows.InvalidHandle, fmt.Errorf("path has an unexpected file type")
	}
	return handle, nil
}

func updatePathInformation(handle windows.Handle, _ bool) (windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	err := windows.GetFileInformationByHandle(handle, &info)
	return info, err
}

func updatePathOwner(handle windows.Handle) (*windows.SID, error) {
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil {
		return nil, fmt.Errorf("file owner is unavailable")
	}
	return owner, nil
}
