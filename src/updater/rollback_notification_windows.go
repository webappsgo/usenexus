//go:build windows

package updater

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ReadWindowsRollbackNotification validates the service-owned handoff left by
// the elevated updater after restoring the previous executable.
func (c Client) ReadWindowsRollbackNotification(dataDir, runningVersion string) (*RecoveryResult, error) {
	if dataDir == "" || !updateAttemptVersion.MatchString(runningVersion) {
		return nil, errors.New("update data directory and valid running version are required")
	}
	if err := validateReadyPath(dataDir); err != nil {
		return nil, fmt.Errorf("validate Windows rollback marker directory: %w", err)
	}
	updateDir := filepath.Join(dataDir, "update")
	entries, err := os.ReadDir(updateDir)
	if err != nil {
		return nil, fmt.Errorf("read Windows rollback marker directory: %w", err)
	}
	var markerPath, attemptedVersion string
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".rolled_back") {
			continue
		}
		if markerPath != "" {
			return nil, errors.New("multiple Windows rollback notification markers exist")
		}
		attemptedVersion = strings.TrimSuffix(entry.Name(), ".rolled_back")
		if !updateAttemptVersion.MatchString(attemptedVersion) {
			return nil, errors.New("Windows rollback marker contains an invalid version")
		}
		markerPath = filepath.Join(updateDir, entry.Name())
	}
	if markerPath == "" {
		return nil, nil
	}
	info, err := os.Lstat(markerPath)
	if err != nil {
		return nil, fmt.Errorf("inspect Windows rollback notification marker: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 130 {
		return nil, errors.New("Windows rollback notification marker is not a bounded regular file")
	}
	if err := validateWindowsAttemptOwner(markerPath); err != nil {
		return nil, err
	}
	marker, err := os.Open(markerPath)
	if err != nil {
		return nil, fmt.Errorf("open Windows rollback notification marker: %w", err)
	}
	content, readErr := io.ReadAll(io.LimitReader(marker, 130))
	closeErr := marker.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read Windows rollback notification marker: %w", readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close Windows rollback notification marker: %w", closeErr)
	}
	if !bytes.Equal(content, []byte(attemptedVersion+"\n")) {
		return nil, errors.New("Windows rollback notification marker content does not match its filename")
	}
	result := &RecoveryResult{
		Action: "rolled_back", PreviousVersion: runningVersion,
		AttemptedVersion: attemptedVersion, FailureStage: "readiness",
		Reason: "candidate did not report a matching readiness marker",
	}
	if err := ValidateRecoveryResult(*result); err != nil {
		return nil, err
	}
	return result, nil
}

// RemoveWindowsRollbackNotification deletes a validated handoff after runtime
// has recorded and delivered the rollback notification.
func (c Client) RemoveWindowsRollbackNotification(dataDir, attemptedVersion string) error {
	if dataDir == "" || !updateAttemptVersion.MatchString(attemptedVersion) {
		return errors.New("update data directory and valid attempted version are required")
	}
	path := filepath.Join(dataDir, "update", attemptedVersion+".rolled_back")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect Windows rollback notification marker for removal: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("Windows rollback notification cleanup target is not a regular file")
	}
	if err := validateWindowsAttemptOwner(path); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove Windows rollback notification marker: %w", err)
	}
	return nil
}
