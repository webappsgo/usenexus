//go:build windows

package audit

import (
	"os"

	"golang.org/x/sys/windows"
)

func lockAuditFile(path string) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return nil, os.ErrInvalid
	} else if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return nil, err
	}
	var overlap windows.Overlapped
	flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK | windows.LOCKFILE_FAIL_IMMEDIATELY)
	if err := windows.LockFileEx(windows.Handle(file.Fd()), flags, 0, 1, 0, &overlap); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func unlockAuditFile(file *os.File) error {
	if file == nil {
		return nil
	}
	var overlap windows.Overlapped
	err := windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, &overlap)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	return closeErr
}
