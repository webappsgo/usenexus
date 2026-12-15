package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveServerLiveSettingsWritesServerFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	limits := ServerLimitsConfig{ReadTimeout: "45s", WriteTimeout: "40s", IdleTimeout: "3m"}
	if err := SaveServerLiveSettings(path, limits, " WARN "); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(contents), "read_timeout: 45s") || !strings.Contains(string(contents), "idle_timeout: 3m") || !strings.Contains(string(contents), "level: warn") {
		t.Fatalf("saved server settings = %s, %v", contents, err)
	}
}

func TestSaveServerLiveSettingsRestoresPriorAreaFilesOnSecondWriteFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	areaDir := filepath.Join(filepath.Dir(path), "server.d")
	if err := os.MkdirAll(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	securityPath := filepath.Join(areaDir, "security.yml")
	logsPath := filepath.Join(areaDir, "logs.yml")
	securityBefore := []byte("server:\n  limits:\n    read_timeout: 30s\n")
	logsBefore := []byte("server: [invalid\n")
	if err := os.WriteFile(securityPath, securityBefore, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logsPath, logsBefore, 0600); err != nil {
		t.Fatal(err)
	}
	limits := ServerLimitsConfig{ReadTimeout: "45s", WriteTimeout: "40s", IdleTimeout: "3m"}
	if err := SaveServerLiveSettings(path, limits, "warn"); err == nil {
		t.Fatal("invalid second area file was accepted")
	}
	for file, expected := range map[string][]byte{securityPath: securityBefore, logsPath: logsBefore} {
		actual, err := os.ReadFile(file)
		if err != nil || string(actual) != string(expected) {
			t.Errorf("area file %s after rollback = %q, %v; want %q", file, actual, err, expected)
		}
	}
}
