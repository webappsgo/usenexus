package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestAccountEmailChangeKeepsOldAddressUntilOneTimeVerification(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "account-email.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, User{Username: "email-change", Email: "old@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "email-change")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	verification := UserEmailVerification{TokenHash: "account-change-hash", UserID: user.ID, Email: "new@example.test", EmailType: "account_change", ExpiresAt: now.Add(time.Hour)}
	if err := database.CreateUserEmailVerification(ctx, verification); err != nil {
		t.Fatal(err)
	}
	user, err = database.UserByID(ctx, user.ID)
	if err != nil || user.Email != "old@example.test" {
		t.Fatalf("address changed before verification: %+v, %v", user, err)
	}
	verified, err := database.VerifyUserEmail(ctx, verification.TokenHash, now)
	if err != nil || verified.Email != "new@example.test" || !verified.Verified {
		t.Fatalf("verified account email = %+v, %v", verified, err)
	}
	if _, err := database.VerifyUserEmail(ctx, verification.TokenHash, now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("verification replay error = %v", err)
	}
}
