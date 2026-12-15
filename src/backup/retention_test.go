package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTotalSizeLimitParsesDisabledByteAndPercentageValues(t *testing.T) {
	directory := t.TempDir()
	for _, value := range []string{"", "none", "off", "false", "disabled", "0"} {
		if got, err := totalSizeLimit(value, directory); err != nil || got != 0 {
			t.Errorf("totalSizeLimit(%q) = %d, %v; want 0, nil", value, got, err)
		}
	}
	for value, want := range map[string]int64{"2g": 2 << 30, "3mb": 3 << 20, "4kib": 4 << 10, "5b": 5, "6": 6} {
		if got, err := totalSizeLimit(value, directory); err != nil || got != want {
			t.Errorf("totalSizeLimit(%q) = %d, %v; want %d, nil", value, got, err, want)
		}
	}
	if got, err := totalSizeLimit("10%", directory); err != nil || got <= 0 {
		t.Errorf("totalSizeLimit(10%%) = %d, %v; want a positive limit", got, err)
	}
	for _, value := range []string{"0%", "101%", "bad%", "-1", "9223372036854775807g"} {
		if _, err := totalSizeLimit(value, directory); err == nil {
			t.Errorf("totalSizeLimit(%q) succeeded; want an error", value)
		}
	}
}

func TestBaseNameFromFileReadsIncrementalManifest(t *testing.T) {
	directory := t.TempDir()
	fullName := "usenexus_backup_2026-12-01.tar.gz"
	now := time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)
	full, _, err := Create(CreateOptions{Version: "1", CreatedAt: now, SnapshotAt: now})
	if err != nil {
		t.Fatal(err)
	}
	fullPath := filepath.Join(directory, fullName)
	if err := os.WriteFile(fullPath, full, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := baseNameFromFile(fullPath); err != nil || got != "" {
		t.Fatalf("full backup base = %q, %v", got, err)
	}
	incremental, _, err := Create(CreateOptions{Version: "1", CreatedAt: now, SnapshotAt: now.Add(time.Minute), BaseBackup: fullName, BaseSHA256: "base-sha"})
	if err != nil {
		t.Fatal(err)
	}
	incrementalPath := filepath.Join(directory, "usenexus-daily.tar.gz")
	if err := os.WriteFile(incrementalPath, incremental, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := baseNameFromFile(incrementalPath); err != nil || got != fullName {
		t.Fatalf("incremental base = %q, %v; want %q", got, err, fullName)
	}
	invalidPath := filepath.Join(directory, "invalid.tar.gz")
	if err := os.WriteFile(invalidPath, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := baseNameFromFile(invalidPath); err == nil {
		t.Fatal("invalid archive was accepted")
	}
	if _, err := baseNameFromFile(filepath.Join(directory, "missing.tar.gz")); err == nil {
		t.Fatal("missing archive was accepted")
	}
}
