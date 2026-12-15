package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestAvatarSettingsDefaultUploadAndReset(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "avatars.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})

	user := User{Username: "avatar-reader", Email: "avatar@example.test", PasswordHash: "hash"}
	if err := database.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err = database.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	avatar, err := database.Avatar(ctx, "user", user.ID)
	if err != nil || avatar.Type != "gravatar" {
		t.Fatalf("default avatar = %+v, %v", avatar, err)
	}
	avatar.Type, avatar.Extension = "upload", "png"
	if err := database.SetAvatar(ctx, avatar); err != nil {
		t.Fatal(err)
	}
	stored, err := database.Avatar(ctx, "user", user.ID)
	if err != nil || stored.Type != "upload" || stored.Extension != "png" {
		t.Fatalf("uploaded avatar = %+v, %v", stored, err)
	}
	if err := database.SetAvatar(ctx, Avatar{OwnerType: "user", OwnerID: user.ID, Type: "gravatar"}); err != nil {
		t.Fatal(err)
	}
	reset, err := database.Avatar(ctx, "user", user.ID)
	if err != nil || reset.Type != "gravatar" || reset.Extension != "" {
		t.Fatalf("reset avatar = %+v, %v", reset, err)
	}
	if err := database.SetAvatar(ctx, Avatar{OwnerType: "user", OwnerID: user.ID, Type: "url"}); err == nil {
		t.Fatal("external avatar type was accepted")
	}
}
