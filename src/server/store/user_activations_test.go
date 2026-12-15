package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestCreateAndConsumeUserActivation(t *testing.T) {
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

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	user, token, err := database.CreatePendingUserActivation(ctx, User{Username: "activation-user", Email: "activation@example.test"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if token == "" {
		t.Fatal("activation token is empty")
	}
	var status string
	var tokenHash string
	var createdAt, expiresAt time.Time
	if err := database.usersRead().QueryRowContext(ctx, database.Bind("SELECT account_status FROM users WHERE id = ?"), user.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if err := database.usersRead().QueryRowContext(ctx, database.Bind("SELECT token_hash, created_at, expires_at FROM user_activations WHERE user_id = ?"), user.ID).Scan(&tokenHash, &createdAt, &expiresAt); err != nil {
		t.Fatal(err)
	}
	if status != "pending_activation" || tokenHash == token || !expiresAt.Equal(createdAt.Add(24*time.Hour)) {
		t.Fatalf("pending state = %q, token hash raw=%t, created=%s expiry=%s", status, tokenHash == token, createdAt, expiresAt)
	}
	if valid, err := database.UserActivationValid(ctx, token, now.Add(23*time.Hour)); err != nil || !valid {
		t.Fatalf("activation validity before expiry = %t, %v", valid, err)
	}
	if valid, err := database.UserActivationValid(ctx, token, now.Add(24*time.Hour)); err != nil || valid {
		t.Fatalf("activation validity at expiry = %t, %v", valid, err)
	}
	if err := database.ActivateUserWithToken(ctx, token, "argon2id-hash", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	user, err = database.UserByUsername(ctx, "activation-user")
	if err != nil || user.PasswordHash != "argon2id-hash" {
		t.Fatalf("activated user = %+v, %v", user, err)
	}
	var changedAt sql.NullTime
	if err := database.usersRead().QueryRowContext(ctx, database.Bind("SELECT account_status, password_changed_at FROM users WHERE id = ?"), user.ID).Scan(&status, &changedAt); err != nil {
		t.Fatal(err)
	}
	if status != "active" || !changedAt.Valid || !changedAt.Time.Equal(now.Add(time.Minute)) {
		t.Fatalf("activated status = %q, password_changed_at = %+v", status, changedAt)
	}
	if err := database.ActivateUserWithToken(ctx, token, "replacement-hash", now.Add(2*time.Minute)); !errors.Is(err, ErrInvalidUserActivation) {
		t.Fatalf("activation replay error = %v, want ErrInvalidUserActivation", err)
	}
}

func TestUserActivationMigrationPreservesExistingAccountsAndRejectsExpiry(t *testing.T) {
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
	existing := User{Username: "existing-activation-user", Email: "existing-activation@example.test", PasswordHash: "existing-hash", Verified: true}
	if err := database.CreateUser(ctx, existing); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	_, token, err := database.CreatePendingUserActivation(ctx, User{Username: "expired-activation-user", Email: "expired-activation@example.test"}, now)
	if err != nil {
		t.Fatal(err)
	}
	old, err := database.UserByUsername(ctx, existing.Username)
	if err != nil {
		t.Fatal(err)
	}
	var status string
	if err := database.usersRead().QueryRowContext(ctx, database.Bind("SELECT account_status FROM users WHERE id = ?"), old.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "active" {
		t.Fatalf("existing account status = %q, want active", status)
	}
	if err := database.ActivateUserWithToken(ctx, token, "argon2id-hash", now.Add(24*time.Hour)); !errors.Is(err, ErrInvalidUserActivation) {
		t.Fatalf("expired activation error = %v, want ErrInvalidUserActivation", err)
	}
}
