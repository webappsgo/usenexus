package store

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestAdminPreferencesDefaultsAndSave(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close admin preferences database: %v", err)
		}
	})
	if err := database.CreatePrimaryAdmin(ctx, Admin{Username: "primary", Email: "primary@example.test", PasswordHash: "argon-hash"}); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(ctx, "primary")
	if err != nil {
		t.Fatal(err)
	}

	got, err := database.AdminPreferencesByID(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, DefaultAdminPreferences()) {
		t.Fatalf("default preferences = %+v, want %+v", got, DefaultAdminPreferences())
	}

	want := DefaultAdminPreferences()
	want.Theme = "light"
	want.FontSize = "large"
	want.ReduceMotion = true
	want.DateFormat = "DD/MM/YYYY"
	want.TimeFormat = "12h"
	want.Notifications.WebUI["backup_failed"] = false
	want.Notifications.Email["ssl_renewed"] = true
	if err := database.SaveAdminPreferences(ctx, admin.ID, want); err != nil {
		t.Fatal(err)
	}
	got, err = database.AdminPreferencesByID(ctx, admin.ID)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("saved preferences = %+v, %v; want %+v", got, err, want)
	}
	var encoded string
	if err := database.usersRead().QueryRowContext(ctx, database.Bind(`SELECT notifications FROM admin_preferences WHERE admin_id = ?`), mustAdminPreferenceID(t, admin.ID)).Scan(&encoded); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(encoded, "login_alert") || strings.Contains(encoded, "password_changed") {
		t.Fatalf("required security preferences were persisted: %s", encoded)
	}
}

func TestAdminPreferencesRejectInvalidValues(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close admin preferences database: %v", err)
		}
	})
	if err := database.CreatePrimaryAdmin(ctx, Admin{Username: "primary", Email: "primary@example.test", PasswordHash: "argon-hash"}); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(ctx, "primary")
	if err != nil {
		t.Fatal(err)
	}
	preferences := DefaultAdminPreferences()
	preferences.Theme = "system"
	if err := database.SaveAdminPreferences(ctx, admin.ID, preferences); err == nil {
		t.Fatal("invalid appearance values were accepted")
	}
	preferences = DefaultAdminPreferences()
	preferences.Notifications.WebUI["login_alert"] = false
	if err := database.SaveAdminPreferences(ctx, admin.ID, preferences); err == nil {
		t.Fatal("disabled security alerts were accepted")
	}
	preferences = DefaultAdminPreferences()
	preferences.Notifications.WebUI["unknown_event"] = true
	if err := database.SaveAdminPreferences(ctx, admin.ID, preferences); err == nil {
		t.Fatal("unknown notification event was accepted")
	}
	preferences = DefaultAdminPreferences()
	preferences.Notifications.Email["scheduler.task_manual_run"] = true
	if err := database.SaveAdminPreferences(ctx, admin.ID, preferences); err == nil {
		t.Fatal("WebUI-only event was accepted as an Email preference")
	}
}

func TestAdminPreferencesUseConfiguredEmailDefaults(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close admin preferences database: %v", err)
		}
	})
	if err := database.CreatePrimaryAdmin(ctx, Admin{Username: "primary", Email: "primary@example.test", PasswordHash: "argon-hash"}); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(ctx, "primary")
	if err != nil {
		t.Fatal(err)
	}
	preferences, err := database.AdminPreferencesByIDWithEmailDefaults(ctx, admin.ID, map[string]bool{"update_available": true})
	if err != nil {
		t.Fatal(err)
	}
	if !preferences.Notifications.Email["update_available"] {
		t.Fatal("configured email default was not applied")
	}
	preferences.Notifications.Email["update_available"] = false
	if err := database.SaveAdminPreferences(ctx, admin.ID, preferences); err != nil {
		t.Fatal(err)
	}
	preferences, err = database.AdminPreferencesByIDWithEmailDefaults(ctx, admin.ID, map[string]bool{"update_available": true})
	if err != nil {
		t.Fatal(err)
	}
	if preferences.Notifications.Email["update_available"] {
		t.Fatal("saved event preference did not override the configured default")
	}
}

func mustAdminPreferenceID(t *testing.T, value string) int64 {
	t.Helper()
	id, err := parseAdminPreferenceID(value)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
