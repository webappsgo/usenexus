package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestExternalIdentityLinkLookupAndSync(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "identities.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close external identity store: %v", err)
		}
	})
	if err := s.CreateUser(ctx, User{Username: "identity-user", Email: "identity@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	user, err := s.UserByUsername(ctx, "identity-user")
	if err != nil {
		t.Fatal(err)
	}
	linkedAt := time.Date(2025, 7, 4, 12, 30, 0, 0, time.UTC)
	identity := ExternalIdentity{Provider: " oidc ", ExternalID: " subject-1 ", AccountType: "user", AccountID: " " + user.ID + " ", Groups: []string{"readers", "editors"}, LastSync: linkedAt}
	if err := s.LinkExternalIdentity(ctx, identity); err != nil {
		t.Fatal(err)
	}
	got, err := s.ExternalIdentityByKey(ctx, "oidc", "subject-1")
	if err != nil || got.Provider != "oidc" || got.ExternalID != "subject-1" || got.AccountID != user.ID || !reflect.DeepEqual(got.Groups, identity.Groups) || !got.LastSync.Equal(linkedAt) {
		t.Fatalf("linked external identity = %+v, %v", got, err)
	}
	byAccount, err := s.ExternalIdentityForAccount(ctx, "oidc", "user", user.ID)
	if err != nil || byAccount.ExternalID != "subject-1" || !reflect.DeepEqual(byAccount.Groups, identity.Groups) {
		t.Fatalf("identity by account = %+v, %v", byAccount, err)
	}
	syncedAt := linkedAt.Add(time.Hour)
	if err := s.SyncExternalIdentity(ctx, "oidc", "subject-1", []string{"admins"}, syncedAt); err != nil {
		t.Fatal(err)
	}
	got, err = s.ExternalIdentityByKey(ctx, "oidc", "subject-1")
	if err != nil || !reflect.DeepEqual(got.Groups, []string{"admins"}) || !got.LastSync.Equal(syncedAt) {
		t.Fatalf("synced identity = %+v, %v", got, err)
	}
	if err := s.SyncExternalIdentity(ctx, "oidc", "subject-1", nil, time.Time{}); err != nil {
		t.Fatal(err)
	}
	got, err = s.ExternalIdentityByKey(ctx, "oidc", "subject-1")
	if err != nil || got.Groups == nil || len(got.Groups) != 0 || got.LastSync.IsZero() {
		t.Fatalf("empty group sync = %+v, %v", got, err)
	}
	if _, err := s.ExternalIdentityByKey(ctx, "oidc", "missing"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing subject lookup = %v", err)
	}
	if _, err := s.ExternalIdentityForAccount(ctx, "oidc", "admin", user.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("wrong account type lookup = %v", err)
	}
	if err := s.SyncExternalIdentity(ctx, "oidc", "missing", []string{"ignored"}, syncedAt); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("sync of an unlinked identity = %v", err)
	}
}

func TestExternalIdentityUniquenessAndInvalidLinks(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "identity-unique.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close external identity store: %v", err)
		}
	})
	for _, username := range []string{"identity-first", "identity-second"} {
		if err := s.CreateUser(ctx, User{Username: username, Email: username + "@example.test", PasswordHash: "hash"}); err != nil {
			t.Fatal(err)
		}
	}
	first, err := s.UserByUsername(ctx, "identity-first")
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.UserByUsername(ctx, "identity-second")
	if err != nil {
		t.Fatal(err)
	}
	base := ExternalIdentity{Provider: "oidc", ExternalID: "subject", AccountType: "user", AccountID: first.ID}
	for _, invalid := range []ExternalIdentity{
		{},
		{ExternalID: "subject", AccountType: "user", AccountID: first.ID},
		{Provider: "oidc", AccountType: "user", AccountID: first.ID},
		{Provider: "oidc", ExternalID: "subject", AccountType: "service", AccountID: first.ID},
		{Provider: "oidc", ExternalID: "subject", AccountType: "admin"},
	} {
		if err := s.LinkExternalIdentity(ctx, invalid); err == nil {
			t.Fatalf("invalid external identity accepted: %+v", invalid)
		}
	}
	if err := s.LinkExternalIdentity(ctx, base); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkExternalIdentity(ctx, base); err == nil {
		t.Fatal("duplicate provider subject was linked")
	}
	if err := s.LinkExternalIdentity(ctx, ExternalIdentity{Provider: "other", ExternalID: "subject", AccountType: "user", AccountID: first.ID}); err == nil {
		t.Fatal("one account was linked to multiple provider identities")
	}
	if err := s.LinkExternalIdentity(ctx, ExternalIdentity{Provider: "oidc", ExternalID: "second-subject", AccountType: "user", AccountID: second.ID, Groups: nil}); err != nil {
		t.Fatal(err)
	}
	secondIdentity, err := s.ExternalIdentityByKey(ctx, "oidc", "second-subject")
	if err != nil || secondIdentity.Groups == nil || len(secondIdentity.Groups) != 0 || secondIdentity.LastSync.IsZero() {
		t.Fatalf("default group/timestamp values = %+v, %v", secondIdentity, err)
	}
}

func TestExternalUsernameAvailabilityUsesSharedRegistryCaseInsensitively(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "identity-names.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close external identity store: %v", err)
		}
	})
	if err := s.CreateUser(ctx, User{Username: "ReservedName", Email: "reserved@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"reservedname", " ReservedName "} {
		available, err := s.ExternalUsernameAvailable(ctx, name)
		if err != nil || available {
			t.Fatalf("registered name %q availability = %v, %v", name, available, err)
		}
	}
	for _, name := range []string{"free-name", ""} {
		available, err := s.ExternalUsernameAvailable(ctx, name)
		if err != nil || !available {
			t.Fatalf("unregistered name %q availability = %v, %v", name, available, err)
		}
	}
}
