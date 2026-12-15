//go:build !windows

package updater

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoverPendingFinalizesMatchingReadinessMarker(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dataDir, "update"), 0700); err != nil {
		t.Fatal(err)
	}
	currentPath := filepath.Join(t.TempDir(), "usenexus")
	if err := os.WriteFile(currentPath, []byte("previous"), 0750); err != nil {
		t.Fatal(err)
	}
	candidatePath := filepath.Join(t.TempDir(), "candidate")
	if err := os.WriteFile(candidatePath, []byte("candidate"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := replaceBinaryWithPending(currentPath, candidatePath, "v1.0.0", "v1.1.0"); err != nil {
		t.Fatalf("replaceBinaryWithPending failed: %v", err)
	}
	if err := (Client{}).WriteReadyMarker(dataDir, "v1.1.0"); err != nil {
		t.Fatalf("WriteReadyMarker failed: %v", err)
	}
	result, err := (Client{}).RecoverPending(dataDir, currentPath, "v1.1.0")
	if err != nil || result.Action != "finalized" {
		t.Fatalf("RecoverPending = %+v, %v; want finalized", result, err)
	}
	if content, err := os.ReadFile(currentPath); err != nil || string(content) != "candidate" {
		t.Fatalf("installed binary = %q, %v", content, err)
	}
	for _, path := range []string{currentPath + ".previous", currentPath + ".update-pending.json", filepath.Join(dataDir, "update", "v1.1.0.ready")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("finalized update artifact %s remains: %v", path, err)
		}
	}
}

func TestRecoverPendingRollsBackWithoutReadinessMarker(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dataDir, "update"), 0700); err != nil {
		t.Fatal(err)
	}
	currentPath := filepath.Join(t.TempDir(), "usenexus")
	if err := os.WriteFile(currentPath, []byte("previous"), 0750); err != nil {
		t.Fatal(err)
	}
	candidatePath := filepath.Join(t.TempDir(), "candidate")
	if err := os.WriteFile(candidatePath, []byte("candidate"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := replaceBinaryWithPending(currentPath, candidatePath, "v1.0.0", "v1.1.0"); err != nil {
		t.Fatalf("replaceBinaryWithPending failed: %v", err)
	}
	result, err := (Client{}).RecoverPending(dataDir, currentPath, "v1.1.0")
	if err != nil || result.Action != "rolled_back" {
		t.Fatalf("RecoverPending = %+v, %v; want rolled_back", result, err)
	}
	if result.PreviousVersion != "v1.0.0" || result.AttemptedVersion != "v1.1.0" || result.FailureStage != "readiness" {
		t.Fatalf("rollback result = %+v", result)
	}
	if content, err := os.ReadFile(currentPath); err != nil || string(content) != "previous" {
		t.Fatalf("restored binary = %q, %v", content, err)
	}
	for _, path := range []string{currentPath + ".previous", currentPath + ".update-pending.json"} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("rolled-back update artifact %s remains: %v", path, err)
		}
	}
}

func TestRecoverPendingFinishesInterruptedRollbackCleanup(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dataDir, "update"), 0700); err != nil {
		t.Fatal(err)
	}
	currentPath := filepath.Join(t.TempDir(), "usenexus")
	if err := os.WriteFile(currentPath, []byte("previous"), 0750); err != nil {
		t.Fatal(err)
	}
	candidatePath := filepath.Join(t.TempDir(), "candidate")
	if err := os.WriteFile(candidatePath, []byte("candidate"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := replaceBinaryWithPending(currentPath, candidatePath, "v1.0.0", "v1.1.0"); err != nil {
		t.Fatalf("replaceBinaryWithPending failed: %v", err)
	}
	previousPath := currentPath + ".previous"
	restoredPath, err := copyBesideExecutable(currentPath, previousPath)
	if err != nil {
		t.Fatalf("copy previous binary: %v", err)
	}
	if err := os.Rename(restoredPath, currentPath); err != nil {
		t.Fatalf("simulate atomic restore: %v", err)
	}
	pendingPath := currentPath + ".update-pending.json"
	pending, err := readOwnedPendingRecord(pendingPath)
	if err != nil {
		t.Fatal(err)
	}
	pending.RollbackApplied = true
	if err := replacePendingUpdateRecord(pendingPath, pending); err != nil {
		t.Fatalf("record rollback state: %v", err)
	}
	result, err := (Client{}).RecoverPending(dataDir, currentPath, "v1.0.0")
	if err != nil || result.Action != "rolled_back" {
		t.Fatalf("RecoverPending = %+v, %v; want rolled_back", result, err)
	}
	if content, err := os.ReadFile(currentPath); err != nil || string(content) != "previous" {
		t.Fatalf("restored binary = %q, %v", content, err)
	}
	for _, path := range []string{previousPath, pendingPath} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("rolled-back update artifact %s remains: %v", path, err)
		}
	}
}
