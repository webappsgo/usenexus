package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestCleanupExpiredSessionsRemovesIdleSessions(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateAdmin(ctx, Admin{Username: "idle-admin", Email: "idle-admin@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(ctx, "idle-admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, User{Username: "idle-user", Email: "idle-user@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "idle-user")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	lastActive := now.Add(-25 * time.Hour)
	adminHash, userHash := "idle-admin-session", "idle-user-session"
	if err := database.CreateSession(ctx, Session{TokenHash: adminHash, AdminID: admin.ID, CSRFHash: "admin-csrf", ExpiresAt: now.Add(time.Hour), LastActive: lastActive}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUserSession(ctx, UserSession{TokenHash: userHash, UserID: user.ID, CSRFHash: "user-csrf", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`UPDATE user_sessions SET last_active_at = ? WHERE token_hash = ?`), lastActive, userHash)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.CleanupExpiredSessionsWithIdle(ctx, now, 24*time.Hour, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := database.SessionByToken(ctx, adminHash); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("idle administrator session lookup error = %v", err)
	}
	if _, err := database.UserSessionByToken(ctx, userHash, now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("idle user session lookup error = %v", err)
	}
}
