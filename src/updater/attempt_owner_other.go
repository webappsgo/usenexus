//go:build !windows

package updater

func validateWindowsAttemptOwner(string) error { return nil }
