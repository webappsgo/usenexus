package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestAdminInviteIsHashOnlyAndConsumedAtomically(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := database.Close(); err != nil {
			t.Errorf("close admin invite database: %v", err)
		}
	}()
	if err := database.CreatePrimaryAdmin(ctx, Admin{Username: "primary", Email: "primary@example.test", PasswordHash: "argon-hash"}); err != nil {
		t.Fatal(err)
	}
	primary, err := database.AdminByUsername(ctx, "primary")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	expires := now.Add(time.Hour)
	invite := AdminInvite{ID: "invite-1", TokenHash: "sha256-digest", CreatedBy: primary.ID, MaxUses: 1, ExpiresAt: &expires}
	if err := database.CreateAdminInvite(ctx, invite); err != nil {
		t.Fatal(err)
	}
	var tokenHash string
	if err := database.usersRead().QueryRowContext(ctx, `SELECT token_hash FROM admin_invites WHERE id = ?`, invite.ID).Scan(&tokenHash); err != nil || tokenHash != invite.TokenHash {
		t.Fatalf("stored invite token hash = %q, %v", tokenHash, err)
	}
	if _, err := database.AcceptAdminInvite(ctx, invite.TokenHash, "invited-admin", "invited@example.test", "argon-hash", now); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AcceptAdminInvite(ctx, invite.TokenHash, "replay-admin", "replay@example.test", "argon-hash", now); err == nil {
		t.Fatal("consumed administrator invite was accepted again")
	}
	if _, err := database.AdminByUsername(ctx, "replay-admin"); err == nil {
		t.Fatal("replayed invite created another administrator")
	}
}
