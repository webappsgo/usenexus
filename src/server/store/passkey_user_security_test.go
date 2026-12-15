package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"testing"
)

func TestUserPasskeyOwnerMappingSupportsTextUserIDs(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	record := PasskeyRecord{ID: "credential-1", Name: "Laptop", PublicKey: "cHVibGlj", CredentialData: []byte(`{"id":"credential-1"}`), RPID: "example.test"}
	userID := "usr_text_user_id"
	if err := database.CreateUserPasskey(ctx, userID, record); err != nil {
		t.Fatal(err)
	}
	ownerID, stored, err := database.UserPasskeyOwner(ctx, record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ownerID != userID || stored.UserID != userID {
		t.Fatalf("owner mapping = %q / %q, want %q", ownerID, stored.UserID, userID)
	}
	if stored.RPID != record.RPID || string(stored.CredentialData) != string(record.CredentialData) {
		t.Fatalf("stored credential metadata = %#v", stored)
	}
	if err := database.UpdateUserPasskeyCredential(ctx, userID, record.ID, 0, 1, 123, []byte(`{"id":"credential-1","counter":1}`)); err != nil {
		t.Fatal(err)
	}
	if err := database.RenameUserPasskey(ctx, userID, record.ID, "Work laptop"); err != nil {
		t.Fatal(err)
	}
	passkeys, err := database.UserPasskeys(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if len(passkeys) != 1 || passkeys[0].Name != "Work laptop" || passkeys[0].SignCount != 1 {
		t.Fatalf("passkeys = %#v", passkeys)
	}
	if err := database.DeleteUserPasskey(ctx, userID, record.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.UserPasskeyOwner(ctx, record.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted credential lookup error = %v", err)
	}
}

func TestUserTOTPAndRecoveryKeysAreSavedAtomically(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	hashes := []string{"first-hash", "second-hash"}
	secret := []byte("encrypted-secret")
	if err := database.EnableUserTOTP(ctx, "usr_text_user_id", secret, hashes); err != nil {
		t.Fatal(err)
	}
	stored, enabled, err := database.UserTOTPSecret(ctx, "usr_text_user_id")
	if err != nil || !enabled || string(stored) != string(secret) {
		t.Fatalf("TOTP state = %q, %v, %v", stored, enabled, err)
	}
	count, err := database.UserRecoveryKeyCount(ctx, "usr_text_user_id")
	if err != nil || count != 2 {
		t.Fatalf("recovery key count = %d, %v", count, err)
	}
	consumed, err := database.ConsumeUserRecoveryKey(ctx, "usr_text_user_id", hashes[0])
	if err != nil || !consumed {
		t.Fatalf("first recovery key consume = %v, %v", consumed, err)
	}
	consumed, err = database.ConsumeUserRecoveryKey(ctx, "usr_text_user_id", hashes[0])
	if err != nil || consumed {
		t.Fatalf("replayed recovery key consume = %v, %v", consumed, err)
	}
}

func TestReservedAdminUsernameMigrationUsesNumericSuffixAndAuditLedger(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})

	result, err := database.execWriteUsers(ctx, database.Bind(`INSERT INTO admins (username, email, password_hash, is_primary) VALUES (?, ?, ?, 0)`), "security", "admin@example.test", "hash")
	if err != nil {
		t.Fatal(err)
	}
	adminID, err := result.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.execWriteUsers(ctx, database.Bind(`INSERT INTO name_registry (name, owner_type, owner_id) VALUES (?, 'admin', ?)`), "security", adminID); err != nil {
		t.Fatal(err)
	}
	if err := ensureAdminUsernameRouteConflicts(ctx, database.usersWriteDB, database.driver); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByID(ctx, strconv.FormatInt(adminID, 10))
	if err != nil {
		t.Fatal(err)
	}
	if admin.Username != "security2" {
		t.Fatalf("migrated admin username = %q, want security2", admin.Username)
	}
	pending, err := database.PendingAdminUsernameMigrations(ctx)
	if err != nil || len(pending) != 1 || pending[0].OldUsername != "security" || pending[0].NewUsername != "security2" {
		t.Fatalf("migration audit ledger = %#v, %v", pending, err)
	}
	if err := database.MarkAdminUsernameMigrationLogged(ctx, pending[0].ID); err != nil {
		t.Fatal(err)
	}
	pending, err = database.PendingAdminUsernameMigrations(ctx)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending migration events = %#v, %v", pending, err)
	}
}
