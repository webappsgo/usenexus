package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDropInDirectoryRenamesLegacyDirectoryOnce(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "server.yml")
	legacy := filepath.Join(root, "yaml.d")
	if err := os.Mkdir(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	contents := []byte("server:\n  port: 8123\n")
	if err := os.WriteFile(filepath.Join(legacy, "custom.yml"), contents, 0600); err != nil {
		t.Fatal(err)
	}

	directory, warnings, err := dropInDirectory(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if directory != filepath.Join(root, "server.d") || len(warnings) != 0 {
		t.Fatalf("dropInDirectory() = (%q, %v), want server.d without warnings", directory, warnings)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("legacy directory still exists after rename: %v", err)
	}
	migrated, err := os.ReadFile(filepath.Join(directory, "custom.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if string(migrated) != string(contents) {
		t.Fatalf("renamed drop-in changed: got %q, want %q", migrated, contents)
	}
}

func TestDropInDirectoryPrefersCurrentAndWarnsForLegacy(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "server.yml")
	current := filepath.Join(root, "server.d")
	legacy := filepath.Join(root, "yaml.d")
	if err := os.Mkdir(current, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(legacy, 0700); err != nil {
		t.Fatal(err)
	}

	directory, warnings, err := dropInDirectory(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if directory != current || len(warnings) != 1 {
		t.Fatalf("dropInDirectory() = (%q, %v), want current path and one warning", directory, warnings)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatalf("ignored legacy directory was modified: %v", err)
	}
}

func TestLoadMigratesLegacyServerLayoutWithoutSplittingDropIns(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "server.yml")
	contents := []byte("server:\n  port: 8123\n  logs:\n    level: debug\nweb:\n  base_url: https://example.test\n")
	if err := os.WriteFile(configPath, contents, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(configPath); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(saved), "server:\n  port: 8123") || !strings.Contains(string(saved), "log:\n  level: debug") || strings.Contains(string(saved), "server:\n  port: 8123\n  logs:") {
		t.Fatalf("Load() did not migrate the legacy section in place: %s", saved)
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil || string(backup) != string(contents) {
		t.Fatalf("legacy source backup mismatch: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "server.d")); !os.IsNotExist(err) {
		t.Fatalf("Load() created server.d without a configured drop-in: %v", err)
	}
}
