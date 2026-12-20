package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestResetPrimaryAdminMFAIsScopedAndRevokesPrimarySessions(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.CreatePrimaryAdmin(ctx, Admin{Username: "primary", Email: "primary@example.test", PasswordHash: "hash", TOTPSecret: []byte("legacy-secret")}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateAdmin(ctx, Admin{Username: "secondary", Email: "secondary@example.test", PasswordHash: "hash", TOTPSecret: []byte("secondary-secret")}); err != nil {
		t.Fatal(err)
	}
	primary, err := database.AdminByUsername(ctx, "primary")
	if err != nil {
		t.Fatal(err)
	}
	secondary, err := database.AdminByUsername(ctx, "secondary")
	if err != nil {
		t.Fatal(err)
	}
	for _, admin := range []Admin{primary, secondary} {
		if _, err := database.execWriteUsers(ctx, database.Bind(`INSERT INTO admin_recovery_keys (id, admin_id, key_hash) VALUES (?, ?, ?)`), "key-"+admin.ID, admin.ID, "hash-"+admin.ID); err != nil {
			t.Fatal(err)
		}
		id := mustAdminPreferenceID(t, admin.ID)
		if _, err := database.execWriteUsers(ctx, database.Bind(`INSERT INTO totp_secrets (user_type, user_id, secret, enabled) VALUES ('admin', ?, 'secret', 1)`), id); err != nil {
			t.Fatal(err)
		}
		if _, err := database.execWriteUsers(ctx, database.Bind(`INSERT INTO passkeys (id, user_type, user_id, owner_id, name, public_key) VALUES (?, 'admin', ?, ?, 'key', 'public')`), "passkey-"+admin.ID, id, admin.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := database.execWriteUsers(ctx, database.Bind(`INSERT INTO trusted_devices (id, user_type, user_id, device_hash, expires_at) VALUES (?, 'admin', ?, ?, ?)`), "device-"+admin.ID, id, "device-hash-"+admin.ID, time.Now().Add(time.Hour).Unix()); err != nil {
			t.Fatal(err)
		}
		if err := database.CreateSession(ctx, Session{TokenHash: "session-" + admin.ID, AdminID: admin.ID, CSRFHash: "csrf", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.ResetPrimaryAdminMFA(ctx, primary.ID); err != nil {
		t.Fatal(err)
	}
	if err := database.ResetPrimaryAdminMFA(ctx, primary.ID); err != nil {
		t.Fatalf("repeat MFA recovery: %v", err)
	}
	var primaryTOTP, secondaryTOTP []byte
	if err := database.usersRead().QueryRowContext(ctx, database.Bind(`SELECT totp_secret FROM admins WHERE id = ?`), primary.ID).Scan(&primaryTOTP); err != nil {
		t.Fatal(err)
	}
	if err := database.usersRead().QueryRowContext(ctx, database.Bind(`SELECT totp_secret FROM admins WHERE id = ?`), secondary.ID).Scan(&secondaryTOTP); err != nil {
		t.Fatal(err)
	}
	if len(primaryTOTP) != 0 || string(secondaryTOTP) != "secondary-secret" {
		t.Fatalf("administrator TOTP state: primary=%q secondary=%q", primaryTOTP, secondaryTOTP)
	}
	for _, table := range []string{"admin_recovery_keys", "totp_secrets", "passkeys", "trusted_devices"} {
		var primaryCount, allCount int
		column := "admin_id"
		if table != "admin_recovery_keys" {
			column = "owner_id"
		}
		if table == "totp_secrets" || table == "trusted_devices" {
			column = "user_id"
		}
		query := "SELECT COUNT(*) FROM " + table + " WHERE " + column + " = ?"
		if table == "totp_secrets" || table == "passkeys" || table == "trusted_devices" {
			query += " AND user_type = 'admin'"
		}
		if err := database.usersRead().QueryRowContext(ctx, database.Bind(query), primary.ID).Scan(&primaryCount); err != nil {
			t.Fatal(err)
		}
		if err := database.usersRead().QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&allCount); err != nil {
			t.Fatal(err)
		}
		if primaryCount != 0 || allCount != 1 {
			t.Fatalf("%s primary rows = %d, total = %d; expected 0 and 1", table, primaryCount, allCount)
		}
	}
	for _, tokenHash := range []string{"session-" + primary.ID, "session-" + secondary.ID} {
		_, err := database.SessionByToken(ctx, tokenHash)
		if tokenHash == "session-"+primary.ID && err == nil {
			t.Fatal("primary administrator session remained active")
		}
		if tokenHash == "session-"+secondary.ID && err != nil {
			t.Fatalf("secondary administrator session was changed: %v", err)
		}
	}
}

func TestRecoverPrimaryAdminCredentialsRetryIsIdempotent(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.CreatePrimaryAdmin(ctx, Admin{Username: "primary", Email: "primary@example.test", PasswordHash: "original-password-hash"}); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(ctx, "primary")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateSession(ctx, Session{TokenHash: "old-session", AdminID: admin.ID, CSRFHash: "csrf", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	stepHash := "setup-token-hash"
	firstTime := time.Now().UTC()
	if err := database.RecoverPrimaryAdminCredentials(ctx, admin.ID, stepHash, "new-password-hash", "first-token-hash", "adm_first", "irst", 5, false, firstTime); err != nil {
		t.Fatal(err)
	}
	if err := database.RecoverPrimaryAdminCredentials(ctx, admin.ID, stepHash, "new-password-hash", "second-token-hash", "adm_second", "cond", 5, true, firstTime.Add(time.Minute)); err != nil {
		t.Fatalf("retry after committed credential recovery: %v", err)
	}

	admin, err = database.AdminByUsername(ctx, "primary")
	if err != nil {
		t.Fatal(err)
	}
	if admin.PasswordHash != "new-password-hash" {
		t.Fatalf("password hash after retry = %q", admin.PasswordHash)
	}
	var historyCount int
	if err := database.usersRead().QueryRowContext(ctx, database.Bind(`SELECT COUNT(*) FROM password_history WHERE account_kind = 'admin' AND account_id = ?`), admin.ID).Scan(&historyCount); err != nil {
		t.Fatal(err)
	}
	if historyCount != 1 {
		t.Fatalf("password history rows after retry = %d, want 1", historyCount)
	}
	var tokenHash string
	if err := database.usersRead().QueryRowContext(ctx, database.Bind(`SELECT token_hash FROM tokens WHERE owner_type = 'admin' AND owner_id = ? AND name = 'profile'`), admin.ID).Scan(&tokenHash); err != nil {
		t.Fatal(err)
	}
	if tokenHash != "second-token-hash" {
		t.Fatalf("profile token hash after retry = %q", tokenHash)
	}
	if _, err := database.SessionByToken(ctx, "old-session"); err == nil {
		t.Fatal("pre-recovery administrator session remained active")
	}
	var operationCount int
	if err := database.usersRead().QueryRowContext(ctx, database.Bind(`SELECT COUNT(*) FROM admin_credential_recovery_steps WHERE setup_token_hash = ?`), stepHash).Scan(&operationCount); err != nil {
		t.Fatal(err)
	}
	if operationCount != 1 {
		t.Fatalf("recovery operation rows = %d, want 1", operationCount)
	}
}
