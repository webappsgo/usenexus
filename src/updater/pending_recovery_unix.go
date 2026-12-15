//go:build !windows

package updater

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// RecoverPending finalizes a ready candidate or restores the previous binary.
func (c Client) RecoverPending(dataDir, executable, runningVersion string) (result RecoveryResult, resultErr error) {
	if dataDir == "" || executable == "" {
		return RecoveryResult{}, errors.New("update recovery paths are required")
	}
	currentPath, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return RecoveryResult{}, fmt.Errorf("resolve installed executable symlinks: %w", err)
	}
	currentPath, err = filepath.Abs(currentPath)
	if err != nil {
		return RecoveryResult{}, fmt.Errorf("resolve installed executable path: %w", err)
	}
	var currentOwner unix.Stat_t
	err = unix.Lstat(currentPath, &currentOwner)
	if errors.Is(err, os.ErrNotExist) {
		return RecoveryResult{}, nil
	}
	if err != nil {
		return RecoveryResult{}, fmt.Errorf("inspect installed executable: %w", err)
	}
	if currentOwner.Mode&unix.S_IFMT != unix.S_IFREG || uint64(currentOwner.Uid) != uint64(os.Geteuid()) {
		return RecoveryResult{}, nil
	}
	pendingPath := currentPath + ".update-pending.json"
	pending, err := readOwnedPendingRecord(pendingPath)
	if errors.Is(err, os.ErrNotExist) {
		return RecoveryResult{}, nil
	}
	if err != nil {
		return RecoveryResult{}, err
	}
	if pending.InstallPath != currentPath || !updateAttemptVersion.MatchString(pending.AttemptedVersion) || !updateAttemptVersion.MatchString(pending.PreviousVersion) || (pending.Attempt != "" && pending.Attempt != pending.AttemptedVersion) {
		return RecoveryResult{}, errors.New("pending update record does not match the installed executable")
	}
	if !pending.RollbackApplied && pending.AttemptedVersion == runningVersion && os.Getenv(UpdateAttemptEnvironmentName(c.ProjectName)) == runningVersion {
		return RecoveryResult{}, nil
	}
	previousPath := currentPath + ".previous"
	result = RecoveryResult{PreviousVersion: pending.PreviousVersion, AttemptedVersion: pending.AttemptedVersion}
	if pending.RollbackApplied {
		if err := removeOwnedRegularFile(previousPath, currentOwner.Uid); err != nil {
			return RecoveryResult{}, fmt.Errorf("finish update rollback cleanup: %w", err)
		}
		if err := removeOwnedRegularFile(pendingPath, currentOwner.Uid); err != nil {
			return RecoveryResult{}, fmt.Errorf("finish update rollback record cleanup: %w", err)
		}
		if err := clearReadyMarker(dataDir, pending.AttemptedVersion); err != nil {
			return RecoveryResult{}, fmt.Errorf("remove failed readiness marker: %w", err)
		}
		result.Action = "rolled_back"
		result.FailureStage = "readiness"
		result.Reason = "candidate did not report a matching readiness marker"
		return result, nil
	}
	ready, err := matchingReadyMarker(dataDir, pending.AttemptedVersion)
	if err != nil {
		return RecoveryResult{}, err
	}
	if ready {
		if err := removeOwnedRegularFile(previousPath, currentOwner.Uid); err != nil {
			return RecoveryResult{}, fmt.Errorf("remove finalized update backup: %w", err)
		}
		if err := removeOwnedRegularFile(pendingPath, currentOwner.Uid); err != nil {
			return RecoveryResult{}, fmt.Errorf("remove finalized update record: %w", err)
		}
		if err := clearReadyMarker(dataDir, pending.AttemptedVersion); err != nil {
			return RecoveryResult{}, fmt.Errorf("remove finalized readiness marker: %w", err)
		}
		result.Action = "finalized"
		return result, nil
	}
	if err := validateOwnedRegularFile(previousPath, currentOwner.Uid); err != nil {
		return RecoveryResult{}, fmt.Errorf("validate previous update binary: %w", err)
	}
	restoredPath, err := copyBesideExecutable(currentPath, previousPath)
	if err != nil {
		return RecoveryResult{}, fmt.Errorf("prepare previous update binary: %w", err)
	}
	defer func() {
		if err := os.Remove(restoredPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary rollback binary: %w", err))
		}
	}()
	if err := os.Rename(restoredPath, currentPath); err != nil {
		return RecoveryResult{}, fmt.Errorf("restore previous update binary; pending record and backup retained: %w", err)
	}
	if err := syncInstallDirectory(currentPath); err != nil {
		return RecoveryResult{}, fmt.Errorf("sync restored binary directory: %w", err)
	}
	pending.RollbackApplied = true
	if err := replacePendingUpdateRecord(pendingPath, pending); err != nil {
		return RecoveryResult{}, fmt.Errorf("record applied rollback state; pending backup retained: %w", err)
	}
	if err := removeOwnedRegularFile(previousPath, currentOwner.Uid); err != nil {
		return RecoveryResult{}, fmt.Errorf("remove restored update backup: %w", err)
	}
	if err := removeOwnedRegularFile(pendingPath, currentOwner.Uid); err != nil {
		return RecoveryResult{}, fmt.Errorf("remove rolled-back update record: %w", err)
	}
	if err := clearReadyMarker(dataDir, pending.AttemptedVersion); err != nil {
		return RecoveryResult{}, fmt.Errorf("remove failed readiness marker: %w", err)
	}
	result.Action = "rolled_back"
	result.FailureStage = "readiness"
	result.Reason = "candidate did not report a matching readiness marker"
	return result, nil
}

func readOwnedPendingRecord(path string) (pendingUpdateRecord, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return pendingUpdateRecord{}, err
	}
	file := os.NewFile(uintptr(fd), path)
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		_ = file.Close()
		return pendingUpdateRecord{}, fmt.Errorf("inspect pending update record: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0777 != 0600 || uint64(stat.Uid) != uint64(os.Geteuid()) {
		_ = file.Close()
		return pendingUpdateRecord{}, errors.New("pending update record ownership or permissions are invalid")
	}
	var pending pendingUpdateRecord
	decodeErr := json.NewDecoder(io.LimitReader(file, 16<<10)).Decode(&pending)
	closeErr := file.Close()
	if decodeErr != nil {
		return pendingUpdateRecord{}, fmt.Errorf("decode pending update record: %w", decodeErr)
	}
	if closeErr != nil {
		return pendingUpdateRecord{}, fmt.Errorf("close pending update record: %w", closeErr)
	}
	return pending, nil
}

func validateOwnedRegularFile(path string, owner uint32) (resultErr error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer func() {
		if err := unix.Close(fd); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close validated file: %w", err))
		}
	}()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Uid != owner {
		return errors.New("file type or owner is invalid")
	}
	return nil
}

func removeOwnedRegularFile(path string, owner uint32) error {
	if err := validateOwnedRegularFile(path, owner); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func matchingReadyMarker(dataDir, version string) (matched bool, resultErr error) {
	if !updateAttemptVersion.MatchString(version) {
		return false, errors.New("pending update version is invalid")
	}
	updateFD, err := openUpdateDirectory(dataDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer func() {
		if err := unix.Close(updateFD); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close update directory: %w", err))
		}
	}()
	var dirStat unix.Stat_t
	if err := unix.Fstat(updateFD, &dirStat); err != nil {
		return false, fmt.Errorf("inspect update directory owner: %w", err)
	}
	fd, err := unix.Openat(updateFD, version+".ready", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open readiness marker: %w", err)
	}
	file := os.NewFile(uintptr(fd), version+".ready")
	var markerStat unix.Stat_t
	if err := unix.Fstat(fd, &markerStat); err != nil {
		_ = file.Close()
		return false, fmt.Errorf("inspect readiness marker: %w", err)
	}
	if markerStat.Mode&unix.S_IFMT != unix.S_IFREG || markerStat.Uid != dirStat.Uid {
		_ = file.Close()
		return false, errors.New("readiness marker type or owner is invalid")
	}
	content, readErr := io.ReadAll(io.LimitReader(file, 130))
	closeErr := file.Close()
	if readErr != nil {
		return false, fmt.Errorf("read readiness marker: %w", readErr)
	}
	if closeErr != nil {
		return false, fmt.Errorf("close readiness marker: %w", closeErr)
	}
	return bytes.Equal(content, []byte(version+"\n")), nil
}

func replacePendingUpdateRecord(path string, pending pendingUpdateRecord) error {
	encoded, err := json.Marshal(pending)
	if err != nil {
		return fmt.Errorf("encode pending update record: %w", err)
	}
	if err := writePrivateAtomic(path, append(encoded, '\n')); err != nil {
		return fmt.Errorf("replace pending update record: %w", err)
	}
	return syncInstallDirectory(path)
}

func syncInstallDirectory(path string) (resultErr error) {
	directoryFD, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open install directory: %w", err)
	}
	defer func() {
		if err := unix.Close(directoryFD); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close install directory: %w", err))
		}
	}()
	if err := unix.Fsync(directoryFD); err != nil {
		return fmt.Errorf("sync install directory: %w", err)
	}
	return nil
}
