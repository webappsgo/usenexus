package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

func TestUserNotificationPreferencesDefaultsAndPersistence(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	user := User{Username: "notification-preferences", Email: "notification-preferences@example.test", PasswordHash: "hash"}
	if err := database.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err = database.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	preferences, err := database.UserNotificationPreferences(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !preferences.WebUI["password_changed"] || !preferences.Email["login_alert"] || !preferences.WebUI["profile_updated"] {
		t.Fatalf("user notification defaults = %#v", preferences)
	}
	preferences.WebUI["profile_updated"] = false
	if err := database.SaveUserNotificationPreferences(ctx, user.ID, preferences); err != nil {
		t.Fatal(err)
	}
	got, err := database.UserNotificationPreferences(ctx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.WebUI["profile_updated"] || !got.WebUI["api_token_created"] || !got.WebUI["password_changed"] {
		t.Fatalf("user notification settings after update = %#v", got)
	}
	var encoded string
	if err := database.usersRead().QueryRowContext(ctx, `SELECT notifications FROM user_preferences WHERE user_id = ?`, user.ID).Scan(&encoded); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(encoded, "password_changed") || strings.Contains(encoded, "login_alert") {
		t.Fatalf("required security preferences were persisted: %s", encoded)
	}
}

func TestUserNotificationPreferencesRejectInvalidEventsAndRequiredOptOut(t *testing.T) {
	for _, preferences := range []UserNotificationPreferences{
		{WebUI: map[string]bool{"unknown_event": true}},
		{WebUI: map[string]bool{"password_changed": false}},
		{Email: map[string]bool{"profile_updated": true}},
		{WebPush: map[string]bool{"profile_updated": false}},
	} {
		if err := validateUserNotificationPreferences(preferences); err == nil {
			t.Fatalf("invalid notification preferences were accepted: %#v", preferences)
		}
	}
}
