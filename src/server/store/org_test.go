package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestOrganizationLifecycleAndVisibility(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "orgs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	for _, user := range []User{{Username: "org-owner", Email: "owner@example.test", PasswordHash: "hash", Verified: true}, {Username: "org-member", Email: "member@example.test", PasswordHash: "hash", Verified: true}} {
		if err := s.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
	}
	owner, err := s.UserByUsername(ctx, "org-owner")
	if err != nil {
		t.Fatal(err)
	}
	member, err := s.UserByUsername(ctx, "org-member")
	if err != nil {
		t.Fatal(err)
	}
	org, err := s.CreateOrganization(ctx, Organization{Slug: "news-team", Name: "News Team", Description: "Community moderators", Website: "https://example.test", Visibility: "public", DefaultMemberRole: "member"}, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if org.YourRole != "owner" || org.MemberCount != 1 {
		t.Fatalf("created organization = %+v", org)
	}
	if _, err := s.CreateOrganization(ctx, Organization{Slug: "org-member", Name: "Collision"}, owner.ID); err == nil {
		t.Fatal("organization slug collided with a user name")
	}
	if _, err := s.CreateOrganization(ctx, Organization{Slug: "invalid-org-role", Name: "Invalid Role", DefaultMemberRole: "moderator"}, owner.ID); err == nil {
		t.Fatal("non-canonical organization default role was accepted")
	}
	if err := s.AddOrganizationMember(ctx, org.ID, member.ID, "moderator"); err == nil {
		t.Fatal("non-canonical organization member role was accepted")
	}
	if err := s.AddOrganizationMember(ctx, org.ID, member.ID, "member"); err != nil {
		t.Fatal(err)
	}
	stored, err := s.OrganizationBySlug(ctx, "news-team", member.ID, false)
	if err != nil || stored.YourRole != "member" || stored.MemberCount != 2 {
		t.Fatalf("member organization view = %+v, %v", stored, err)
	}
	if err := s.SetOrganizationMemberRole(ctx, org.ID, member.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetOrganizationMemberRole(ctx, org.ID, owner.ID, "admin"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("owner role changed: %v", err)
	}
	if err := s.UpdateOrganization(ctx, Organization{ID: org.ID, Name: org.Name, Description: org.Description, Website: org.Website, Location: org.Location, Visibility: "private", DefaultMemberRole: "member"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OrganizationBySlug(ctx, org.Slug, "", false); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("private organization visible publicly: %v", err)
	}
	if _, err := s.OrganizationBySlug(ctx, org.Slug, member.ID, false); err != nil {
		t.Fatalf("private organization hidden from member: %v", err)
	}
	if orgs, err := s.ListOrganizations(ctx, "", false); err != nil || len(orgs) != 0 {
		t.Fatalf("public organization list exposes private orgs: %+v, %v", orgs, err)
	}
	if members, err := s.OrganizationMembers(ctx, org.ID, true); err != nil || len(members) != 2 {
		t.Fatalf("public org member listing = %+v, %v", members, err)
	}
	prefs, err := s.OrganizationPreferences(ctx, org.ID)
	if err != nil || !prefs.NotifySecurity || !prefs.NotifyMemberJoined {
		t.Fatalf("organization preferences defaults = %+v, %v", prefs, err)
	}
	prefs.NotifySecurity = false
	prefs.NotifyActivitySummary = true
	if err := s.UpdateOrganizationPreferences(ctx, prefs); err != nil {
		t.Fatal(err)
	}
	prefs, err = s.OrganizationPreferences(ctx, org.ID)
	if err != nil || !prefs.NotifySecurity || !prefs.NotifyActivitySummary {
		t.Fatalf("organization preferences update = %+v, %v", prefs, err)
	}
	if !prefs.UseOwnerEmail || !prefs.NotifyNewMember || !prefs.NotifyActivitySummary {
		t.Fatalf("organization notification defaults = %+v", prefs)
	}
	prefs.UseOwnerEmail = false
	prefs.NotifyNewMember = false
	prefs.NotifyMemberLeave = false
	prefs.NotifyRoleChange = false
	prefs.NotifyTokenActivity = false
	prefs.NotifyActivitySummary = true
	prefs.NotifyBilling = false
	if err := s.UpdateOrganizationNotificationPreferences(ctx, prefs); err != nil {
		t.Fatal(err)
	}
	prefs, err = s.OrganizationPreferences(ctx, org.ID)
	if err != nil || prefs.UseOwnerEmail || prefs.NotifyNewMember || prefs.NotifyMemberLeave || prefs.NotifyRoleChange || prefs.NotifyTokenActivity || !prefs.NotifyActivitySummary || prefs.NotifyBilling {
		t.Fatalf("organization notification update = %+v, %v", prefs, err)
	}
	if prefs.ShowMembers != true || prefs.ShowActivity != true || !prefs.NotifySecurity {
		t.Fatalf("notification update changed general preferences: %+v", prefs)
	}
	if prefs.NotifyMemberJoined || prefs.NotifyMemberLeft || prefs.NotifyRoleChanged {
		t.Fatalf("canonical notifications were not mirrored to legacy columns: %+v", prefs)
	}
	if err := s.TransferOrganizationOwnership(ctx, org.ID, owner.ID, member.ID); err != nil {
		t.Fatal(err)
	}
	transferred, err := s.OrganizationBySlug(ctx, org.Slug, member.ID, false)
	if err != nil || transferred.YourRole != "owner" {
		t.Fatalf("organization owner transfer = %+v, %v", transferred, err)
	}
	if err := s.RemoveOrganizationMember(ctx, org.ID, owner.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteOrganization(ctx, org.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OrganizationBySlug(ctx, org.Slug, owner.ID, true); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted organization lookup = %v", err)
	}
}

func TestOrganizationEmailVerificationKeepsPreviousAddressUntilConfirmation(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "org-email.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, User{Username: "email-owner", Email: "owner@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	owner, err := database.UserByUsername(ctx, "email-owner")
	if err != nil {
		t.Fatal(err)
	}
	org, err := database.CreateOrganization(ctx, Organization{Slug: "email-team", Name: "Email Team", DefaultMemberRole: "member"}, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := database.RequestOrganizationEmail(ctx, org.ID, "new@example.test", "verification-hash", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	before, err := database.OrganizationEmailByID(ctx, org.ID)
	if err != nil || before.Email != "" || before.Verified || before.PendingEmail != "new@example.test" {
		t.Fatalf("email changed before verification: %+v, %v", before, err)
	}
	if !database.OrganizationEmailVerificationValid(ctx, org.ID, "verification-hash", now) {
		t.Fatal("valid pending verification was rejected")
	}
	if err := database.ConfirmOrganizationEmail(ctx, org.ID, "wrong-hash", now); err == nil {
		t.Fatal("invalid verification token was accepted")
	}
	if err := database.ConfirmOrganizationEmail(ctx, org.ID, "verification-hash", now); err != nil {
		t.Fatal(err)
	}
	after, err := database.OrganizationEmailByID(ctx, org.ID)
	if err != nil || after.Email != "new@example.test" || !after.Verified || after.PendingEmail != "" {
		t.Fatalf("confirmed email state = %+v, %v", after, err)
	}
	if database.OrganizationEmailVerificationValid(ctx, org.ID, "verification-hash", now) {
		t.Fatal("verification token remained reusable")
	}
}

func TestOrganizationNotificationPreferenceMigrationPreservesLegacyValues(t *testing.T) {
	database, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "org-preferences.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	if _, err := database.Exec(`CREATE TABLE org_preferences (org_id TEXT PRIMARY KEY, show_members INTEGER NOT NULL DEFAULT 1, show_activity INTEGER NOT NULL DEFAULT 1, notify_security INTEGER NOT NULL DEFAULT 1, notify_member_joined INTEGER NOT NULL DEFAULT 1, notify_member_left INTEGER NOT NULL DEFAULT 1, notify_role_changed INTEGER NOT NULL DEFAULT 1, notify_token_activity INTEGER NOT NULL DEFAULT 1, notify_activity_summary INTEGER NOT NULL DEFAULT 0, notify_billing INTEGER NOT NULL DEFAULT 1, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO org_preferences (org_id, show_members, show_activity, notify_security, notify_member_joined, notify_member_left, notify_role_changed, notify_token_activity, notify_activity_summary, notify_billing) VALUES ('legacy-org', 0, 1, 1, 0, 1, 0, 1, 1, 0)`); err != nil {
		t.Fatal(err)
	}
	if err := ensureOrganizationNotificationPreferenceColumns(context.Background(), database, "sqlite"); err != nil {
		t.Fatal(err)
	}
	var showMembers, showActivity, security, oldJoined, newMember, oldLeft, memberLeave, oldRole, roleChange, tokenActivity, summary, billing, useOwnerEmail int
	if err := database.QueryRow(`SELECT show_members, show_activity, notify_security, notify_member_joined, notify_new_member, notify_member_left, notify_member_leave, notify_role_changed, notify_role_change, notify_token_activity, notify_activity_summary, notify_billing, use_owner_email FROM org_preferences WHERE org_id = 'legacy-org'`).Scan(&showMembers, &showActivity, &security, &oldJoined, &newMember, &oldLeft, &memberLeave, &oldRole, &roleChange, &tokenActivity, &summary, &billing, &useOwnerEmail); err != nil {
		t.Fatal(err)
	}
	if showMembers != 0 || showActivity != 1 || security != 1 || oldJoined != 0 || newMember != oldJoined || oldLeft != 1 || memberLeave != oldLeft || oldRole != 0 || roleChange != oldRole || tokenActivity != 1 || summary != 1 || billing != 0 || useOwnerEmail != 1 {
		t.Fatalf("migrated organization preferences changed or lost values: %d %d %d %d %d %d %d %d %d %d %d %d %d", showMembers, showActivity, security, oldJoined, newMember, oldLeft, memberLeave, oldRole, roleChange, tokenActivity, summary, billing, useOwnerEmail)
	}
}

func TestSharedNameNamespace(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "names.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	if err := s.CreateUser(ctx, User{Username: "shared-name", Email: "user@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateAdmin(ctx, Admin{Username: "SHARED-NAME", Email: "admin@example.test", PasswordHash: "hash"}); err == nil {
		t.Fatal("administrator claimed a regular user's name")
	}
	if _, err := s.CreateOrganization(ctx, Organization{Slug: "shared-name", Name: "Collision"}, "owner"); err == nil {
		t.Fatal("organization claimed a regular user's name")
	}
	if err := s.CreateUser(ctx, User{Username: "ＡＰＩ", Email: "reserved@example.test", PasswordHash: "hash"}); err == nil {
		t.Fatal("NFKC-normalized reserved username was accepted")
	}
	if err := s.CreatePrimaryAdmin(ctx, Admin{Username: "steward", Email: "primary@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateOrganization(ctx, Organization{Slug: "steward", Name: "Collision"}, "owner"); err == nil {
		t.Fatal("organization claimed an administrator's name")
	}
}

func TestOrganizationCreationInviteIsAtomicAndSingleUse(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "org-invites.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	if err := s.CreateUser(ctx, User{Username: "invite-owner", Email: "invite-owner@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateAdmin(ctx, Admin{Username: "invite-admin", Email: "invite-admin@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	admin, err := s.AdminByUsername(ctx, "invite-admin")
	if err != nil {
		t.Fatal(err)
	}
	const hash = "one-time-org-create-hash"
	if err := s.CreateOrganizationCreationInvite(ctx, hash, admin.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	owner, err := s.UserByUsername(ctx, "invite-owner")
	if err != nil {
		t.Fatal(err)
	}
	org, err := s.CreateOrganizationWithInvite(ctx, Organization{Slug: "invite-team", Name: "Invite team"}, owner.ID, hash)
	if err != nil || org.YourRole != "owner" {
		t.Fatalf("organization from invite = %+v, %v", org, err)
	}
	if _, err := s.CreateOrganizationWithInvite(ctx, Organization{Slug: "invite-team-two", Name: "Second"}, owner.ID, hash); err == nil {
		t.Fatal("organization creation invite was reused")
	}
	if _, err := s.CreateOrganizationWithInvite(ctx, Organization{Slug: "invite-team", Name: "Invalid"}, owner.ID, "missing-hash"); err == nil {
		t.Fatal("invalid invite did not reject organization creation")
	}
}
