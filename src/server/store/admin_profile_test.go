package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestAdminProfileFieldsAndEmailVerification(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	admin := Admin{Username: "profile-admin", Email: "old@example.test", PasswordHash: "hash"}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	if !admin.EmailVerified || admin.NotificationEmail != "" || !admin.NotificationEmailVerified {
		t.Fatalf("new administrator profile defaults = %+v", admin)
	}
	newEmail := "new@example.test"
	if err := database.CreateUserEmailVerification(ctx, UserEmailVerification{TokenHash: "admin-email-verification", UserID: admin.ID, UserType: "admin", Email: newEmail, EmailType: "account", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if ownerType, err := database.EmailVerificationUserType(ctx, "admin-email-verification", time.Now()); err != nil || ownerType != "admin" {
		t.Fatalf("verification owner type = %q, %v", ownerType, err)
	}
	if _, err := database.VerifyUserEmail(ctx, "admin-email-verification", time.Now()); err == nil {
		t.Fatal("regular-user verification consumed an administrator token")
	}
	verified, err := database.VerifyAdminEmail(ctx, "admin-email-verification", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if verified.Email != newEmail || !verified.EmailVerified {
		t.Fatalf("verified administrator = %+v", verified)
	}
}

func TestAdminProfileUpdateNormalizesAndRejectsConflicts(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	for _, admin := range []Admin{{Username: "first-admin", Email: "first@example.test", PasswordHash: "hash"}, {Username: "second-admin", Email: "second@example.test", PasswordHash: "hash"}} {
		if err := database.CreateAdmin(ctx, admin); err != nil {
			t.Fatal(err)
		}
	}
	admin, err := database.AdminByUsername(ctx, "first-admin")
	if err != nil {
		t.Fatal(err)
	}
	username := "  First-Updated  "
	notificationEmail := "ALERTS@EXAMPLE.TEST"
	if err := database.UpdateAdminProfile(ctx, admin.ID, AdminProfileUpdate{Username: &username, NotificationEmail: &notificationEmail}); err != nil {
		t.Fatal(err)
	}
	updated, err := database.AdminByID(ctx, admin.ID)
	if err != nil || updated.Username != "first-updated" || updated.NotificationEmail != "alerts@example.test" {
		t.Fatalf("updated profile = %+v, %v", updated, err)
	}
	conflictingEmail := "SECOND@example.test"
	if err := database.UpdateAdminProfile(ctx, admin.ID, AdminProfileUpdate{Email: &conflictingEmail}); err == nil {
		t.Fatal("case-insensitive account email conflict was accepted")
	}
}
