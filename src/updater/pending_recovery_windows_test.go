//go:build windows

package updater

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWindowsReadyMarkerMatchesExactVersion(t *testing.T) {
	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(updateDir, "v1.2.3.ready")
	if err := os.WriteFile(marker, []byte("v1.2.3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	matched, err := windowsReadyMarkerMatches(dataDir, "v1.2.3")
	if err != nil || !matched {
		t.Fatalf("matching marker = %t, %v; want true, nil", matched, err)
	}
	if err := os.WriteFile(marker, []byte("v1.2.30\n"), 0600); err != nil {
		t.Fatal(err)
	}
	matched, err = windowsReadyMarkerMatches(dataDir, "v1.2.3")
	if err != nil || matched {
		t.Fatalf("nonmatching marker = %t, %v; want false, nil", matched, err)
	}
}

func TestWindowsReadyMarkerRejectsNonRegularFile(t *testing.T) {
	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(updateDir, "v1.2.3.ready")
	if err := os.Mkdir(marker, 0700); err != nil {
		t.Fatal(err)
	}
	if matched, err := windowsReadyMarkerMatches(dataDir, "v1.2.3"); err == nil || matched {
		t.Fatalf("directory marker = %t, %v; want false and an error", matched, err)
	}
}

func TestWaitForWindowsReadyMarkerHonorsCancellation(t *testing.T) {
	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ready, err := waitForWindowsReadyMarker(ctx, dataDir, "v1.2.3", time.Second, time.Millisecond)
	if ready || !errors.Is(err, context.Canceled) {
		t.Fatalf("readiness wait = %t, %v; want false, context canceled", ready, err)
	}
}

func TestWindowsRollbackNotificationIsValidatedAndRemoved(t *testing.T) {
	dataDir := t.TempDir()
	updateDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(updateDir, 0700); err != nil {
		t.Fatal(err)
	}
	markerPath := filepath.Join(updateDir, "v1.2.3.rolled_back")
	if err := os.WriteFile(markerPath, []byte("v1.2.3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := (Client{}).ReadWindowsRollbackNotification(dataDir, "v1.2.2")
	if err != nil {
		t.Fatal(err)
	}
	if result == nil || result.Action != "rolled_back" || result.PreviousVersion != "v1.2.2" || result.AttemptedVersion != "v1.2.3" {
		t.Fatalf("rollback notification = %+v; want v1.2.3 rolled back to v1.2.2", result)
	}
	if err := (Client{}).RemoveWindowsRollbackNotification(dataDir, "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(markerPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rollback marker after notification = %v; want not-exist", err)
	}
}

func TestRestoreWindowsPreviousBinaryMovesOriginalFile(t *testing.T) {
	directory := t.TempDir()
	currentPath := filepath.Join(directory, "usenexus.exe")
	previousPath := currentPath + ".previous"
	if err := os.WriteFile(currentPath, []byte("candidate"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(previousPath, []byte("previous"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := restoreWindowsPreviousBinary(currentPath, previousPath); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(currentPath)
	if err != nil || string(content) != "previous" {
		t.Fatalf("restored executable = %q, %v; want previous binary", content, err)
	}
	if _, err := os.Stat(previousPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("previous path after restore error = %v; want not-exist", err)
	}
	content, err = os.ReadFile(currentPath + ".update-failed")
	if err != nil || string(content) != "candidate" {
		t.Fatalf("retained failed executable = %q, %v; want candidate binary", content, err)
	}
}
