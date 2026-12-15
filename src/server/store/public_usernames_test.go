package store

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"
)

func TestListPublicUsernamesReturnsOnlyActivePublicProfilesWithPagination(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	for _, user := range []User{
		{Username: "zulu", Email: "zulu@example.test", PasswordHash: "hash"},
		{Username: "alpha", Email: "alpha@example.test", PasswordHash: "hash"},
		{Username: "bravo", Email: "bravo@example.test", PasswordHash: "hash"},
		{Username: "private-reader", Email: "private@example.test", PasswordHash: "hash"},
		{Username: "suspended-reader", Email: "suspended@example.test", PasswordHash: "hash"},
	} {
		if err := database.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
	}
	private, err := database.UserByUsername(ctx, "private-reader")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.UpdateUserPrivacySettings(ctx, private.ID, UserPrivacySettings{Visibility: "private"}); err != nil {
		t.Fatal(err)
	}
	suspended, err := database.UserByUsername(ctx, "suspended-reader")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserSuspended(ctx, suspended.ID, true); err != nil {
		t.Fatal(err)
	}
	first, err := database.ListPublicUsernames(ctx, 2, 0)
	if err != nil || !reflect.DeepEqual(first, []string{"alpha", "bravo"}) {
		t.Fatalf("first public username page = %v, %v", first, err)
	}
	second, err := database.ListPublicUsernames(ctx, 2, 2)
	if err != nil || !reflect.DeepEqual(second, []string{"zulu"}) {
		t.Fatalf("second public username page = %v, %v", second, err)
	}
}
