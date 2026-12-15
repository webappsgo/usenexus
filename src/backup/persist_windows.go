//go:build windows

package backup

import "golang.org/x/sys/windows"

func installArchiveExclusive(staging, destination string) error {
	stagingPath, err := windows.UTF16PtrFromString(staging)
	if err != nil {
		return err
	}
	destinationPath, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(stagingPath, destinationPath, windows.MOVEFILE_WRITE_THROUGH)
}

func replaceArchiveFile(staging, destination string) error {
	stagingPath, err := windows.UTF16PtrFromString(staging)
	if err != nil {
		return err
	}
	destinationPath, err := windows.UTF16PtrFromString(destination)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(stagingPath, destinationPath, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
