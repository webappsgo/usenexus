package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidAdminPath(t *testing.T) {
	for _, path := range []string{"administration", "my-admin", "admin2"} {
		if !validAdminPath(path) {
			t.Errorf("validAdminPath(%q) = false", path)
		}
	}
	for _, path := range []string{"", "a", "-admin", "admin-", "Admin", "admin_path", "api", "healthz", "preferences", "this-admin-path-is-longer-than-thirty-two-characters"} {
		if validAdminPath(path) {
			t.Errorf("validAdminPath(%q) = true", path)
		}
	}
}

func TestLoadFallsBackForConflictingAdminPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  admin_path: healthz\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.AdminPath != "administration" {
		t.Fatalf("admin_path = %q, want administration", cfg.Server.AdminPath)
	}
	if len(cfg.Warnings) == 0 {
		t.Fatal("expected a warning for the conflicting admin path")
	}
}
