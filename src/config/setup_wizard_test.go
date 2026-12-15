package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveSetupTimezonePersistsValidatedTimezone(t *testing.T) {
	path, err := EnsureFile(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveSetupTimezone(path, "Europe/Paris"); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Scheduler.Timezone != "Europe/Paris" {
		t.Fatalf("scheduler timezone = %q, want Europe/Paris", cfg.Server.Scheduler.Timezone)
	}
}

func TestSaveSetupTimezoneRejectsUnknownZones(t *testing.T) {
	path, err := EnsureFile(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveSetupTimezone(path, "Not/A_Timezone"); err == nil {
		t.Fatal("unknown timezone was accepted")
	}
}

func TestSaveSetupUsersEnabledPersistsAndPreservesConfig(t *testing.T) {
	path, err := EnsureFile(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveSetupUsersEnabled(path, false); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Users.Enabled || cfg.Server.Users.Enabled {
		t.Fatal("regular-user accounts remain enabled")
	}
	configYAML, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(configYAML), "\nusers:\n") || !strings.Contains(string(configYAML), "\n  users:\n") {
		t.Fatal("setup wizard wrote users outside server.users")
	}
	if cfg.Server.AdminPath != "administration" || cfg.Server.Scheduler.Timezone == "" {
		t.Fatalf("unrelated server settings were lost: %+v", cfg.Server)
	}
}

func TestLoadServerUsersAndEmailSettingsFromDropIn(t *testing.T) {
	dir := t.TempDir()
	path, err := EnsureFile(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	usersDropIn := "server:\n  users:\n    registration:\n      require_email_verification: true\n"
	if err := os.WriteFile(filepath.Join(dir, "server.d", "e2e.yml"), []byte(usersDropIn), 0600); err != nil {
		t.Fatal(err)
	}
	notificationsDropIn := "server:\n  notifications:\n    email:\n      smtp:\n        host: 127.0.0.1\n        port: 2525\n        tls: none\n"
	if err := os.WriteFile(filepath.Join(dir, "server.d", "notifications.yml"), []byte(notificationsDropIn), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Users.RequireEmailVerification || !cfg.Server.Users.RequireEmailVerification {
		t.Fatal("nested user settings from the drop-in were not loaded")
	}
	if cfg.Server.Notifications.Email.SMTP.Host != "127.0.0.1" || cfg.Server.Notifications.Email.SMTP.Port != 2525 || cfg.Server.Notifications.Email.SMTP.TLS != "none" {
		t.Fatalf("nested SMTP settings from the drop-in were not loaded: %+v", cfg.Server.Notifications.Email.SMTP)
	}
}
