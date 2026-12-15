//go:build !windows

package backup

import "os"

func installArchiveExclusive(staging, destination string) error {
	return os.Link(staging, destination)
}

func replaceArchiveFile(staging, destination string) error {
	return os.Rename(staging, destination)
}
