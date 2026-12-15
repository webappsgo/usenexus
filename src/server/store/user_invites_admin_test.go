package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestUserInviteListAndRevoke(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})

	now := time.Now().UTC()
	if err := database.CreateUserInvite(ctx, UserInvite{TokenHash: "invite-hash", Username: "invitee", CreatedBy: "admin-1", MaxUses: 1, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	invites, err := database.ListUserInvites(ctx)
	if err != nil || len(invites) != 1 {
		t.Fatalf("listed invites = %+v, %v", invites, err)
	}
	invite := invites[0]
	if invite.ID == "" || invite.TokenHash != "invite-hash" || invite.Username != "invitee" || invite.RevokedAt != nil {
		t.Fatalf("listed invite = %+v", invite)
	}
	if err := database.RevokeUserInvite(ctx, invite.ID, now); err != nil {
		t.Fatal(err)
	}
	invites, err = database.ListUserInvites(ctx)
	if err != nil || len(invites) != 1 || invites[0].RevokedAt == nil {
		t.Fatalf("revoked invite = %+v, %v", invites, err)
	}
	if err := database.RevokeUserInvite(ctx, invite.ID, now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("repeat revoke error = %v, want sql.ErrNoRows", err)
	}
	if _, err := database.CompleteUserInvite(ctx, "invite-hash", "invitee@example.test", "password-hash", true, now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("revoked invite acceptance error = %v, want sql.ErrNoRows", err)
	}
}
