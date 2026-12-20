//go:build windows

package updater

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

const windowsUpdateReadinessTimeout = 90 * time.Second

type windowsServiceController interface {
	Close() error
	Stop(context.Context) error
	Start(context.Context) error
}

// RecoverPending handles only per-user Windows installs. Windows services
// leave finalization and rollback to the elevated updater.
func (c Client) RecoverPending(dataDir, executable, runningVersion string) (RecoveryResult, error) {
	if dataDir == "" || executable == "" || !updateAttemptVersion.MatchString(runningVersion) {
		return RecoveryResult{}, errors.New("update recovery paths and a valid running version are required")
	}
	currentPath, err := windowsExecutablePath(executable)
	if err != nil {
		return RecoveryResult{}, err
	}
	pendingPath := currentPath + ".update-pending.json"
	pending, err := readWindowsPendingUpdate(currentPath)
	if errors.Is(err, os.ErrNotExist) {
		return RecoveryResult{}, nil
	}
	if err != nil {
		return RecoveryResult{}, err
	}
	if err := validateWindowsOwnedFile(currentPath); err != nil {
		return RecoveryResult{}, errors.New("windows service updates require elevated service-updater recovery")
	}
	if err := validateWindowsOwnedFile(pendingPath); err != nil {
		return RecoveryResult{}, errors.New("windows service updates require elevated service-updater recovery")
	}
	if pending.InstallPath != currentPath || !updateAttemptVersion.MatchString(pending.PreviousVersion) || !updateAttemptVersion.MatchString(pending.AttemptedVersion) || pending.AttemptedVersion != runningVersion || pending.Attempt != runningVersion {
		return RecoveryResult{}, errors.New("pending Windows update does not match this per-user executable")
	}
	if os.Getenv(UpdateAttemptEnvironmentName(c.ProjectName)) == runningVersion && !pending.RollbackApplied {
		return RecoveryResult{}, nil
	}
	result := RecoveryResult{PreviousVersion: pending.PreviousVersion, AttemptedVersion: pending.AttemptedVersion}
	ready, err := windowsReadyMarkerMatches(dataDir, pending.AttemptedVersion)
	if err != nil {
		return RecoveryResult{}, err
	}
	if ready {
		if err := validateWindowsOwnedFile(currentPath + ".previous"); err != nil {
			return RecoveryResult{}, fmt.Errorf("validate previous per-user update binary: %w", err)
		}
		if err := finalizeWindowsUpdate(dataDir, currentPath, pendingPath, pending.AttemptedVersion); err != nil {
			return RecoveryResult{}, err
		}
		result.Action = "finalized"
		return result, nil
	}
	consumedPath := filepath.Join(dataDir, "update", pending.AttemptedVersion+".attempt.consumed")
	consumedInfo, err := os.Lstat(consumedPath)
	if errors.Is(err, os.ErrNotExist) {
		return RecoveryResult{}, errors.New("pending per-user Windows update has no consumed attempt marker or readiness marker")
	}
	if err != nil {
		return RecoveryResult{}, fmt.Errorf("inspect consumed per-user update marker: %w", err)
	}
	if !consumedInfo.Mode().IsRegular() || consumedInfo.Mode()&os.ModeSymlink != 0 {
		return RecoveryResult{}, errors.New("consumed per-user update marker is not a regular file")
	}
	if err := validateWindowsAttemptOwner(consumedPath); err != nil {
		return RecoveryResult{}, err
	}
	if err := validateWindowsOwnedFile(currentPath + ".previous"); err != nil {
		return RecoveryResult{}, fmt.Errorf("validate previous per-user update binary: %w", err)
	}
	if err := restoreWindowsPreviousBinary(currentPath, currentPath+".previous"); err != nil {
		return RecoveryResult{}, fmt.Errorf("restore previous per-user Windows update binary: %w", err)
	}
	if err := removeWindowsUpdateFile(currentPath + ".update-failed"); err != nil {
		return RecoveryResult{}, fmt.Errorf("remove failed per-user Windows update binary: %w", err)
	}
	if err := removeWindowsUpdateFile(pendingPath); err != nil {
		return RecoveryResult{}, fmt.Errorf("remove rolled-back per-user Windows update record: %w", err)
	}
	if err := removeWindowsUpdateMarkers(dataDir, pending.AttemptedVersion, false); err != nil {
		return RecoveryResult{}, fmt.Errorf("remove rolled-back per-user Windows update markers: %w", err)
	}
	result.Action, result.FailureStage = "rolled_back", "readiness"
	result.Reason = "candidate did not report a matching readiness marker"
	return result, nil
}

// WriteWindowsUserAttempt creates the one-shot marker used by an unelevated
// per-user update restart.
func (c Client) WriteWindowsUserAttempt(dataDir, version string) error {
	if !updateAttemptVersion.MatchString(version) {
		return errors.New("valid attempted version is required")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("inspect per-user updater identity: %w", err)
	}
	return writeWindowsServiceMarker(dataDir, version, ".attempt", user.User.Sid)
}

func (c Client) WriteUnixUserAttempt(string, string) error {
	return errors.New("unix per-user update attempts are unsupported on windows")
}

func (c Client) WriteUnixServiceAttempt(string, string) error {
	return errors.New("unix system-service update attempts are unsupported on windows")
}

func (c Client) ConsumeUnixUserAttempt(string, string, string) (bool, error) {
	return false, nil
}

// RestartWindowsServiceForUpdate supervises a Windows service update until it
// becomes ready or the previous executable has been restored.
func (c Client) RestartWindowsServiceForUpdate(ctx context.Context, dataDir, executable, serviceName string) (RecoveryResult, error) {
	if dataDir == "" || executable == "" || serviceName == "" || filepath.Base(serviceName) != serviceName {
		return RecoveryResult{}, errors.New("windows update data, executable, and service name are required")
	}
	currentPath, err := windowsExecutablePath(executable)
	if err != nil {
		return RecoveryResult{}, err
	}
	controller, serviceSID, err := openWindowsUpdateService(serviceName)
	if err != nil {
		return RecoveryResult{}, err
	}
	result, resultErr := c.restartWindowsServiceForUpdate(ctx, dataDir, currentPath, controller, serviceSID, windowsUpdateReadinessTimeout, time.Second)
	if err := controller.Close(); err != nil {
		resultErr = errors.Join(resultErr, fmt.Errorf("close Windows update service controller: %w", err))
	}
	return result, resultErr
}

func (c Client) restartWindowsServiceForUpdate(ctx context.Context, dataDir, currentPath string, service windowsServiceController, serviceSID *windows.SID, readyTimeout, pollInterval time.Duration) (RecoveryResult, error) {
	pendingPath := currentPath + ".update-pending.json"
	pending, err := readWindowsPendingUpdate(currentPath)
	if errors.Is(err, os.ErrNotExist) {
		return RecoveryResult{}, nil
	}
	if err != nil {
		return RecoveryResult{}, err
	}
	if pending.InstallPath != currentPath || !updateAttemptVersion.MatchString(pending.PreviousVersion) || !updateAttemptVersion.MatchString(pending.AttemptedVersion) || pending.Attempt != pending.AttemptedVersion {
		return RecoveryResult{}, errors.New("pending update record does not match the installed executable")
	}
	result := RecoveryResult{PreviousVersion: pending.PreviousVersion, AttemptedVersion: pending.AttemptedVersion}
	if pending.RollbackApplied {
		return finishWindowsRollback(ctx, dataDir, currentPath, pendingPath, pending, service, serviceSID, pollInterval)
	}
	failedInfo, failedErr := os.Lstat(currentPath + ".update-failed")
	if failedErr == nil && !failedInfo.Mode().IsRegular() {
		return RecoveryResult{}, errors.New("retained failed update binary is not a regular file")
	}
	if failedErr != nil && !errors.Is(failedErr, os.ErrNotExist) {
		return RecoveryResult{}, fmt.Errorf("inspect retained failed update binary: %w", failedErr)
	}
	if failedErr == nil {
		if err := validateWindowsOwnedFile(currentPath + ".update-failed"); err != nil {
			return RecoveryResult{}, fmt.Errorf("validate retained failed update binary: %w", err)
		}
		if err := service.Stop(ctx); err != nil {
			return RecoveryResult{}, fmt.Errorf("stop Windows service to resume interrupted rollback: %w", err)
		}
		if err := restoreWindowsPreviousBinary(currentPath, currentPath+".previous"); err != nil {
			return RecoveryResult{}, fmt.Errorf("resume previous binary restoration: %w", err)
		}
		pending.RollbackApplied = true
		if err := replaceWindowsPendingUpdateRecord(pendingPath, pending); err != nil {
			return RecoveryResult{}, fmt.Errorf("record resumed Windows update rollback: %w", err)
		}
		return finishWindowsRollback(ctx, dataDir, currentPath, pendingPath, pending, service, serviceSID, pollInterval)
	}
	if err := validateWindowsOwnedFile(currentPath); err != nil {
		if !(failedErr == nil && errors.Is(err, os.ErrNotExist)) {
			return RecoveryResult{}, fmt.Errorf("validate installed executable ownership: %w", err)
		}
	}
	if _, err := os.Lstat(currentPath + ".previous"); err == nil {
		if err := validateWindowsOwnedFile(currentPath + ".previous"); err != nil {
			return RecoveryResult{}, fmt.Errorf("validate previous update binary: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return RecoveryResult{}, fmt.Errorf("inspect previous update binary: %w", err)
	} else if failedErr != nil {
		return RecoveryResult{}, errors.New("pending update has neither a previous binary nor an interrupted rollback binary")
	}
	if err := writeWindowsServiceMarker(dataDir, pending.AttemptedVersion, ".attempt", serviceSID); err != nil {
		return RecoveryResult{}, fmt.Errorf("write service update attempt marker: %w", err)
	}
	if err := service.Stop(ctx); err != nil {
		return RecoveryResult{}, fmt.Errorf("stop Windows service for update: %w", err)
	}
	if err := service.Start(ctx); err != nil {
		return rollbackWindowsServiceUpdate(ctx, dataDir, currentPath, pendingPath, pending, service, serviceSID, pollInterval, fmt.Errorf("start updated Windows service: %w", err))
	}
	ready, waitErr := waitForWindowsReadyMarker(ctx, dataDir, pending.AttemptedVersion, readyTimeout, pollInterval)
	if waitErr != nil && !errors.Is(waitErr, context.DeadlineExceeded) {
		return RecoveryResult{}, waitErr
	}
	if !ready {
		return rollbackWindowsServiceUpdate(ctx, dataDir, currentPath, pendingPath, pending, service, serviceSID, pollInterval, errors.New("candidate did not report readiness before the deadline"))
	}
	if err := finalizeWindowsUpdate(dataDir, currentPath, pendingPath, pending.AttemptedVersion); err != nil {
		return RecoveryResult{}, err
	}
	result.Action = "finalized"
	return result, nil
}

func rollbackWindowsServiceUpdate(ctx context.Context, dataDir, currentPath, pendingPath string, pending pendingUpdateRecord, service windowsServiceController, serviceSID *windows.SID, pollInterval time.Duration, cause error) (RecoveryResult, error) {
	if err := service.Stop(ctx); err != nil {
		return RecoveryResult{}, fmt.Errorf("stop failed update service before rollback (%v): %w", cause, err)
	}
	if err := restoreWindowsPreviousBinary(currentPath, currentPath+".previous"); err != nil {
		return RecoveryResult{}, fmt.Errorf("restore previous update binary; pending record and backup retained: %w", err)
	}
	pending.RollbackApplied = true
	if err := replaceWindowsPendingUpdateRecord(pendingPath, pending); err != nil {
		return RecoveryResult{}, fmt.Errorf("record Windows update rollback; pending state retained: %w", err)
	}
	return finishWindowsRollback(ctx, dataDir, currentPath, pendingPath, pending, service, serviceSID, pollInterval)
}

func finishWindowsRollback(ctx context.Context, dataDir, currentPath, pendingPath string, pending pendingUpdateRecord, service windowsServiceController, serviceSID *windows.SID, pollInterval time.Duration) (RecoveryResult, error) {
	if err := writeWindowsServiceMarker(dataDir, pending.AttemptedVersion, ".rolled_back", serviceSID); err != nil {
		return RecoveryResult{}, fmt.Errorf("write Windows rollback notification marker: %w", err)
	}
	if err := service.Start(ctx); err != nil {
		return RecoveryResult{}, fmt.Errorf("start restored Windows service; pending state retained: %w", err)
	}
	if err := removeWindowsUpdateFile(currentPath + ".previous"); err != nil {
		return RecoveryResult{}, fmt.Errorf("remove restored update backup: %w", err)
	}
	if err := removeWindowsUpdateFile(currentPath + ".update-failed"); err != nil {
		return RecoveryResult{}, fmt.Errorf("remove retained failed update binary: %w", err)
	}
	if err := removeWindowsUpdateFile(pendingPath); err != nil {
		return RecoveryResult{}, fmt.Errorf("remove rolled-back update record: %w", err)
	}
	if err := removeWindowsUpdateMarkers(dataDir, pending.AttemptedVersion, true); err != nil {
		return RecoveryResult{}, fmt.Errorf("remove Windows update attempt markers: %w", err)
	}
	result := RecoveryResult{
		Action: "rolled_back", PreviousVersion: pending.PreviousVersion,
		AttemptedVersion: pending.AttemptedVersion, FailureStage: "readiness",
		Reason: "candidate did not report a matching readiness marker",
	}
	return result, nil
}

func finalizeWindowsUpdate(dataDir, currentPath, pendingPath, version string) error {
	if err := removeWindowsUpdateFile(currentPath + ".previous"); err != nil {
		return fmt.Errorf("remove finalized update backup: %w", err)
	}
	if err := removeWindowsUpdateFile(pendingPath); err != nil {
		return fmt.Errorf("remove finalized update record: %w", err)
	}
	if err := removeWindowsUpdateMarkers(dataDir, version, false); err != nil {
		return fmt.Errorf("remove finalized update markers: %w", err)
	}
	return nil
}

func waitForWindowsReadyMarker(ctx context.Context, dataDir, version string, timeout, interval time.Duration) (bool, error) {
	if !updateAttemptVersion.MatchString(version) || timeout <= 0 || interval <= 0 {
		return false, errors.New("windows readiness wait parameters are invalid")
	}
	waitContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		ready, err := windowsReadyMarkerMatches(dataDir, version)
		if err != nil {
			return false, err
		}
		if ready {
			return true, nil
		}
		select {
		case <-waitContext.Done():
			return false, waitContext.Err()
		case <-ticker.C:
		}
	}
}

func windowsReadyMarkerMatches(dataDir, version string) (bool, error) {
	if err := validateReadyPath(dataDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	path := filepath.Join(dataDir, "update", version+".ready")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect update readiness marker: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 130 {
		return false, errors.New("update readiness marker is not a bounded regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return false, fmt.Errorf("open update readiness marker: %w", err)
	}
	content, readErr := io.ReadAll(io.LimitReader(file, 131))
	closeErr := file.Close()
	if readErr != nil {
		return false, fmt.Errorf("read update readiness marker: %w", readErr)
	}
	if closeErr != nil {
		return false, fmt.Errorf("close update readiness marker: %w", closeErr)
	}
	return strings.TrimSuffix(string(content), "\n") == version && len(content) <= 130, nil
}

func readWindowsPendingUpdate(currentPath string) (pendingUpdateRecord, error) {
	pendingPath := currentPath + ".update-pending.json"
	info, err := os.Lstat(pendingPath)
	if err != nil {
		return pendingUpdateRecord{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 16<<10 {
		return pendingUpdateRecord{}, errors.New("pending update record is not a bounded regular file")
	}
	if err := validateWindowsOwnedFile(pendingPath); err != nil {
		return pendingUpdateRecord{}, fmt.Errorf("pending update record ownership is invalid: %w", err)
	}
	file, err := os.Open(pendingPath)
	if err != nil {
		return pendingUpdateRecord{}, fmt.Errorf("open pending update record: %w", err)
	}
	decoder := json.NewDecoder(io.LimitReader(file, 16<<10))
	var pending pendingUpdateRecord
	decodeErr := decoder.Decode(&pending)
	if decodeErr == nil {
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			decodeErr = errors.New("pending update record contains trailing data")
		}
	}
	closeErr := file.Close()
	if decodeErr != nil {
		return pendingUpdateRecord{}, fmt.Errorf("decode pending update record: %w", decodeErr)
	}
	if closeErr != nil {
		return pendingUpdateRecord{}, fmt.Errorf("close pending update record: %w", closeErr)
	}
	return pending, nil
}

func replaceWindowsPendingUpdateRecord(path string, pending pendingUpdateRecord) (resultErr error) {
	encoded, err := json.Marshal(pending)
	if err != nil {
		return fmt.Errorf("encode pending update record: %w", err)
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".update-pending-*.tmp")
	if err != nil {
		return fmt.Errorf("create pending update record: %w", err)
	}
	temporaryPath := file.Name()
	defer func() {
		if err := os.Remove(temporaryPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove pending update temporary file: %w", err))
		}
	}()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return fmt.Errorf("protect pending update record: %w", err)
	}
	if _, err := file.Write(append(encoded, '\n')); err != nil {
		_ = file.Close()
		return fmt.Errorf("write pending update record: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync pending update record: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close pending update record: %w", err)
	}
	from, err := windows.UTF16PtrFromString(temporaryPath)
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return fmt.Errorf("replace pending update record: %w", err)
	}
	return nil
}

func windowsExecutablePath(executable string) (string, error) {
	resolved, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return "", fmt.Errorf("resolve installed executable: %w", err)
	}
	absolute, err := filepath.Abs(resolved)
	if err != nil {
		return "", fmt.Errorf("resolve installed executable path: %w", err)
	}
	return absolute, nil
}

func validateWindowsOwnedFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("file is not a regular non-symlink file")
	}
	current, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("inspect updater identity: %w", err)
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("inspect update file owner: %w", err)
	}
	if descriptor == nil {
		return errors.New("update file has no owner")
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || !owner.Equals(current.User.Sid) {
		return errors.New("update file is not owned by the updater identity")
	}
	return nil
}

func removeWindowsUpdateFile(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("update cleanup target is not a regular non-symlink file")
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func removeWindowsUpdateMarkers(dataDir, version string, keepRollbackMarker bool) error {
	if !updateAttemptVersion.MatchString(version) {
		return errors.New("update marker version is invalid")
	}
	for _, suffix := range []string{".ready", ".attempt", ".attempt.consumed"} {
		if err := removeWindowsUpdateFile(filepath.Join(dataDir, "update", version+suffix)); err != nil {
			return err
		}
	}
	if !keepRollbackMarker {
		return removeWindowsUpdateFile(filepath.Join(dataDir, "update", version+".rolled_back"))
	}
	return nil
}

func validateReadyPath(dataDir string) error {
	dataInfo, err := os.Lstat(dataDir)
	if err != nil {
		return err
	}
	if !dataInfo.IsDir() || dataInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("update data path is not a real directory")
	}
	updateInfo, err := os.Lstat(filepath.Join(dataDir, "update"))
	if err != nil {
		return err
	}
	if !updateInfo.IsDir() || updateInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("update path is not a real directory")
	}
	return nil
}
