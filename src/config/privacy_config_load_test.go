package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLoadPrivacyDropInUsesValidatedValuesAndFallsBackOnce(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(filepath.Dir(configPath), "server.d", "privacy.yml")
	if err := os.MkdirAll(filepath.Dir(dropInPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropInPath, []byte("server:\n  privacy:\n    data:\n      sold: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Server.Privacy.Data.Sold {
		t.Fatal("valid privacy drop-in was not applied")
	}
	if err := os.WriteFile(dropInPath, []byte("server:\n  privacy:\n    data:\n      sold: \"true\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err = Load(configPath)
	if err != nil {
		t.Fatalf("invalid privacy input prevented startup: %v", err)
	}
	if !reflect.DeepEqual(loaded.Server.Privacy, Default().Server.Privacy) {
		t.Fatal("invalid privacy input did not fall back to privacy defaults")
	}
	warnings := 0
	for _, warning := range loaded.Warnings {
		if warning == "invalid server.privacy settings; using defaults" {
			warnings++
		}
	}
	if warnings != 1 {
		t.Fatalf("invalid privacy configuration produced %d fallback warnings, want 1: %v", warnings, loaded.Warnings)
	}
}

func TestLoadNotificationsDropInFallsBackWithoutBlockingStartup(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(filepath.Dir(configPath), "server.d", "notifications.yml")
	if err := os.MkdirAll(filepath.Dir(dropInPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropInPath, []byte("server:\n  notifications:\n    webui:\n      position: invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatalf("invalid notification input prevented startup: %v", err)
	}
	if !reflect.DeepEqual(loaded.Server.Notifications, Default().Server.Notifications) {
		t.Fatal("invalid notification input did not fall back to policy defaults")
	}
	warnings := 0
	for _, warning := range loaded.Warnings {
		if warning == "invalid server.notifications settings; using defaults" {
			warnings++
		}
	}
	if warnings != 1 {
		t.Fatalf("invalid notification configuration produced %d fallback warnings, want 1: %v", warnings, loaded.Warnings)
	}
}
