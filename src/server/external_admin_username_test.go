package server

import (
	"testing"

	"github.com/webappsgo/usenexus/src/server/store"
)

func TestExternalAdminUsernameUsesAdminRouteRules(t *testing.T) {
	if !validExternalUsername("administrator", "admin") {
		t.Fatal("administrator username was blocked by the public reserved-name list")
	}
	if validExternalUsername("settings", "admin") {
		t.Fatal("admin section name was accepted as an administrator username")
	}
	if validExternalUsername("administrator", "user") {
		t.Fatal("administrator public-reserved name was accepted for a regular user")
	}
	app := newPreferenceTestApp(t)
	if err := app.Store.CreateAdmin(t.Context(), store.Admin{Username: "administrator", Email: "administrator@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatalf("create administrator with a public-reserved username: %v", err)
	}
	userSuggestion, err := suggestExternalUsername("admin", "user", func(candidate string) (bool, error) {
		return true, nil
	})
	if err != nil || userSuggestion == "admin" || !validExternalUsername(userSuggestion, "user") {
		t.Fatalf("reserved user-name suggestion = %q, %v", userSuggestion, err)
	}
}
