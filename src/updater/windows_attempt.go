package updater

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

var updateAttemptVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$`)

type pendingUpdateRecord struct {
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	InstallPath      string `json:"install_path"`
	Attempt          string `json:"attempt"`
	RollbackApplied  bool   `json:"rollback_applied,omitempty"`
}

// RecoveryResult describes the completed action taken for a pending update.
type RecoveryResult struct {
	Action           string `json:"action"`
	PreviousVersion  string `json:"previous_version"`
	AttemptedVersion string `json:"attempted_version"`
	FailureStage     string `json:"failure_stage,omitempty"`
	Reason           string `json:"reason,omitempty"`
}

// ValidateRecoveryResult rejects malformed recovery data received from a child process.
func ValidateRecoveryResult(result RecoveryResult) error {
	if !updateAttemptVersion.MatchString(result.PreviousVersion) || !updateAttemptVersion.MatchString(result.AttemptedVersion) {
		return errors.New("update recovery result fields are invalid")
	}
	if result.Action == "finalized" && result.FailureStage == "" && result.Reason == "" {
		return nil
	}
	if result.Action == "rolled_back" && result.FailureStage == "readiness" && result.Reason == "candidate did not report a matching readiness marker" {
		return nil
	}
	return errors.New("update recovery result fields are invalid")
}

// ConsumeWindowsAttempt consumes a matching one-shot service marker without
// modifying the protected pending record beside the installed executable.
func (c Client) ConsumeWindowsAttempt(dataDir, executable, runningVersion string) (bool, error) {
	if dataDir == "" || executable == "" || !updateAttemptVersion.MatchString(runningVersion) {
		return false, errors.New("update attempt paths and a valid running version are required")
	}
	currentPath, err := filepath.Abs(executable)
	if err != nil {
		return false, fmt.Errorf("resolve executable for pending update: %w", err)
	}
	pendingPath := currentPath + ".update-pending.json"
	info, err := os.Lstat(pendingPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect pending update record: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false, errors.New("pending update record is not a regular file")
	}
	pendingFile, err := os.Open(pendingPath)
	if err != nil {
		return false, fmt.Errorf("open pending update record: %w", err)
	}
	var pending pendingUpdateRecord
	decodeErr := json.NewDecoder(io.LimitReader(pendingFile, 16<<10)).Decode(&pending)
	closeErr := pendingFile.Close()
	if decodeErr != nil {
		return false, fmt.Errorf("decode pending update record: %w", decodeErr)
	}
	if closeErr != nil {
		return false, fmt.Errorf("close pending update record: %w", closeErr)
	}
	if pending.Attempt == "" || pending.Attempt != runningVersion || pending.AttemptedVersion != runningVersion {
		return false, nil
	}
	if !updateAttemptVersion.MatchString(pending.Attempt) {
		return false, errors.New("pending update record contains an invalid attempt version")
	}
	stageDir := filepath.Join(dataDir, "update")
	attemptPath := filepath.Join(stageDir, pending.Attempt+".attempt")
	consumedPath := attemptPath + ".consumed"
	info, err = os.Lstat(attemptPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect update attempt marker: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false, errors.New("update attempt marker is not a regular file")
	}
	if err := validateWindowsAttemptOwner(attemptPath); err != nil {
		return false, err
	}
	if err := renameAttemptNoReplace(attemptPath, consumedPath); err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrExist) {
			return false, nil
		}
		return false, fmt.Errorf("consume update attempt marker: %w", err)
	}
	info, err = os.Lstat(consumedPath)
	if err != nil {
		return false, fmt.Errorf("inspect consumed update attempt marker: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false, errors.New("consumed update attempt marker is not a regular file")
	}
	if err := validateWindowsAttemptOwner(consumedPath); err != nil {
		return false, err
	}
	marker, err := os.Open(consumedPath)
	if err != nil {
		return false, fmt.Errorf("open consumed update attempt marker: %w", err)
	}
	content, readErr := io.ReadAll(io.LimitReader(marker, 130))
	closeErr = marker.Close()
	if readErr != nil {
		return false, fmt.Errorf("read consumed update attempt marker: %w", readErr)
	}
	if closeErr != nil {
		return false, fmt.Errorf("close consumed update attempt marker: %w", closeErr)
	}
	if !bytes.Equal(bytes.TrimSuffix(content, []byte("\n")), []byte(runningVersion)) || len(content) > 129 {
		return false, errors.New("consumed update attempt marker does not match the running version")
	}
	return true, nil
}

func attemptMarkerPath(dataDir, version string) (string, error) {
	if dataDir == "" || !updateAttemptVersion.MatchString(version) {
		return "", errors.New("update data directory and valid attempt version are required")
	}
	return filepath.Join(dataDir, "update", version+".attempt"), nil
}
