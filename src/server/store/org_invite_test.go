package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestOrganizationInviteLifecycleAndSessionPrivacy(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "org-invites.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	for _, user := range []User{
		{Username: "invite-owner", Email: "owner@example.test", PasswordHash: "hash", Verified: true},
		{Username: "invite-member", Email: "member@example.test", PasswordHash: "hash", Verified: true},
	} {
		if err := database.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
	}
	owner, err := database.UserByUsername(ctx, "invite-owner")
	if err != nil {
		t.Fatal(err)
	}
	member, err := database.UserByUsername(ctx, "invite-member")
	if err != nil {
		t.Fatal(err)
	}
	org, err := database.CreateOrganization(ctx, Organization{Slug: "invite-org", Name: "Invite Org", DefaultMemberRole: "member"}, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	invite, err := database.CreateOrganizationInvite(ctx, org.ID, owner.ID, "member@example.test", "admin", "hashed-org-invite", now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if invite.ID == "" || invite.Status != "pending" || invite.Email != "member@example.test" {
		t.Fatalf("created invite = %+v", invite)
	}
	listed, err := database.OrganizationInvites(ctx, org.ID, now)
	if err != nil || len(listed) != 1 || listed[0].ID != invite.ID {
		t.Fatalf("listed invites = %+v, %v", listed, err)
	}
	if err := database.AcceptOrganizationInvite(ctx, "hashed-org-invite", member.ID, "other@example.test", now); err == nil {
		t.Fatal("invite with mismatched verified email was accepted")
	}
	if err := database.AcceptOrganizationInvite(ctx, "hashed-org-invite", member.ID, member.Email, now); err != nil {
		t.Fatal(err)
	}
	if _, err := database.OrganizationBySlug(ctx, org.Slug, member.ID, false); err != nil {
		t.Fatalf("accepted invite did not add membership: %v", err)
	}
	if err := database.AcceptOrganizationInvite(ctx, "hashed-org-invite", member.ID, member.Email, now); err == nil {
		t.Fatal("invite was accepted twice")
	}
	if err := database.CreateUserSession(ctx, UserSession{TokenHash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", CSRFHash: "private-csrf-hash", UserID: member.ID, IPAddress: "192.0.2.10", UserAgent: "private-agent", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	sessions, err := database.OrganizationSessions(ctx, org.ID, now)
	if err != nil || len(sessions) != 1 || sessions[0].Username != member.Username || sessions[0].UserID != member.ID || sessions[0].SessionID != "0123456789abcdef" || sessions[0].IPAddress != "192.0.2.10" || sessions[0].UserAgent != "private-agent" {
		t.Fatalf("organization sessions = %+v, %v", sessions, err)
	}
	if err := database.EndOrganizationSession(ctx, org.ID, sessions[0].SessionID, "admin", now); err != nil {
		t.Fatalf("admin could not end member session: %v", err)
	}
	if err := database.EndOrganizationSession(ctx, org.ID, sessions[0].SessionID, "owner", now); err == nil {
		t.Fatal("ended organization session remained available")
	}
	if err := database.CreateUserSession(ctx, UserSession{TokenHash: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", CSRFHash: "owner-csrf-hash", UserID: owner.ID, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	ownerSessions, err := database.OrganizationSessionsPage(ctx, org.ID, now, 25, 0)
	if err != nil || len(ownerSessions) != 1 {
		t.Fatalf("owner sessions = %+v, %v", ownerSessions, err)
	}
	if err := database.EndOrganizationSession(ctx, org.ID, ownerSessions[0].SessionID, "admin", now); err == nil {
		t.Fatal("organization admin ended the owner's session")
	}
	if _, err := database.CreateOrganizationInvite(ctx, org.ID, member.ID, "owner@example.test", "admin", "hashed-admin-invite", now.Add(time.Hour)); err == nil {
		t.Fatal("organization member was allowed to create an invitation")
	}
	if err := database.RevokeOrganizationInvite(ctx, org.ID, invite.ID); err == nil {
		t.Fatal("accepted invitation was revocable")
	}
}
