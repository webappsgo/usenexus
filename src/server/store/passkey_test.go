package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestPartialSessionValidationExpiryAndOneTimeConsumption(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "partial.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	valid := PartialSession{AccountType: "user", AccountID: "user-1", ExpiresAt: time.Now().Add(time.Hour)}
	for _, tc := range []struct {
		name  string
		hash  string
		value PartialSession
	}{
		{"empty hash", "", valid},
		{"invalid account type", "bad-type", PartialSession{AccountType: "service", AccountID: "id", ExpiresAt: valid.ExpiresAt}},
		{"empty account", "empty-account", PartialSession{AccountType: "admin", ExpiresAt: valid.ExpiresAt}},
		{"expired", "expired", PartialSession{AccountType: "admin", AccountID: "1", ExpiresAt: time.Now().Add(-time.Minute)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := s.CreatePartialSession(ctx, tc.hash, tc.value); err == nil {
				t.Fatal("invalid partial session was accepted")
			}
		})
	}
	if err := s.CreatePartialSession(ctx, "token-hash", valid); err != nil {
		t.Fatal(err)
	}
	read, err := s.PartialSessionByHash(ctx, "token-hash")
	if err != nil || read.AccountType != valid.AccountType || read.AccountID != valid.AccountID {
		t.Fatalf("partial session read = %+v, %v", read, err)
	}
	consumed, err := s.ConsumePartialSession(ctx, "token-hash")
	if err != nil || consumed.AccountID != valid.AccountID {
		t.Fatalf("partial session consume = %+v, %v", consumed, err)
	}
	if _, err := s.ConsumePartialSession(ctx, "token-hash"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("replayed session consume error = %v", err)
	}
	if _, err := s.PartialSessionByHash(ctx, "token-hash"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("consumed session remained readable: %v", err)
	}
}

func TestAdminPasskeyLifecycleAndOwnership(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "admin-passkey.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	for _, username := range []string{"passkey-admin-one", "passkey-admin-two"} {
		if err := s.CreateAdmin(ctx, Admin{Username: username, Email: username + "@example.test", PasswordHash: "hash"}); err != nil {
			t.Fatal(err)
		}
	}
	first, err := s.AdminByUsername(ctx, "passkey-admin-one")
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.AdminByUsername(ctx, "passkey-admin-two")
	if err != nil {
		t.Fatal(err)
	}
	adminID := first.ID
	record := PasskeyRecord{ID: "admin-key", Name: "Laptop", PublicKey: "pub", CredentialData: []byte(`{"credential":1}`), RPID: "example.test", SignCount: 4, Transports: []string{"internal", "usb"}, AAGUID: "authenticator"}
	if err := s.CreateAdminPasskey(ctx, adminID, record); err != nil {
		t.Fatal(err)
	}
	owner, got, err := s.AdminPasskeyOwner(ctx, record.ID)
	if err != nil || owner != adminID || got.UserID != adminID || got.Transports[1] != "usb" || string(got.CredentialData) != string(record.CredentialData) {
		t.Fatalf("admin passkey owner = %q, %+v, %v", owner, got, err)
	}
	if err := s.RenameAdminPasskey(ctx, second.ID, record.ID, "stolen"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("other administrator renamed credential: %v", err)
	}
	if err := s.UpdateAdminPasskeyCredential(ctx, adminID, record.ID, 3, 5, 123, []byte(`{"credential":2}`)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("stale signature counter update succeeded: %v", err)
	}
	if err := s.UpdateAdminPasskeyCredential(ctx, adminID, record.ID, 4, 5, 123, []byte(`{"credential":2}`)); err != nil {
		t.Fatal(err)
	}
	if err := s.RenameAdminPasskey(ctx, adminID, record.ID, "Work key"); err != nil {
		t.Fatal(err)
	}
	keys, err := s.AdminPasskeys(ctx, adminID)
	if err != nil || len(keys) != 1 || keys[0].Name != "Work key" || keys[0].SignCount != 5 || !keys[0].LastUsed.Valid {
		t.Fatalf("admin passkeys after update = %+v, %v", keys, err)
	}
	if err := s.DeleteAdminPasskey(ctx, second.ID, record.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("other administrator deleted credential: %v", err)
	}
	if err := s.DeleteAdminPasskey(ctx, adminID, record.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AdminPasskeyOwner(ctx, record.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted admin credential lookup = %v", err)
	}
	if _, err := s.AdminPasskeys(ctx, "0"); err == nil {
		t.Fatal("invalid administrator ID was accepted")
	}
}

func TestAdminPasskeyEnableReplacesRecoveryKeysAtomically(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "admin-enable.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	if err := s.CreateAdmin(ctx, Admin{Username: "recovery-admin", Email: "recovery@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	admin, err := s.AdminByUsername(ctx, "recovery-admin")
	if err != nil {
		t.Fatal(err)
	}
	record := PasskeyRecord{ID: "enabled-admin-key", Name: "Key", PublicKey: "pub", RPID: "example.test"}
	if err := s.EnableAdminPasskey(ctx, admin.ID, record, []string{"old-a", "old-b"}); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableAdminPasskey(ctx, admin.ID, PasskeyRecord{ID: "enabled-admin-key-2", Name: "Key 2", PublicKey: "pub", RPID: "example.test"}, []string{"new-a"}); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableAdminPasskey(ctx, admin.ID, PasskeyRecord{ID: "enabled-admin-key-3", Name: "Key 3", PublicKey: "pub", RPID: "example.test"}, []string{"partial", "partial"}); err == nil {
		t.Fatal("duplicate recovery key hash did not fail the enable transaction")
	}
	count, err := s.AdminRecoveryKeyCount(ctx, admin.ID)
	if err != nil || count != 1 {
		t.Fatalf("replacement recovery-key count = %d, %v", count, err)
	}
	if consumed, err := s.ConsumeRecoveryKey(ctx, admin.ID, "old-a"); err != nil || consumed {
		t.Fatalf("old recovery key still valid = %v, %v", consumed, err)
	}
	if consumed, err := s.ConsumeRecoveryKey(ctx, admin.ID, "partial"); err != nil || consumed {
		t.Fatalf("partially inserted recovery key survived rollback = %v, %v", consumed, err)
	}
	if consumed, err := s.ConsumeRecoveryKey(ctx, admin.ID, "new-a"); err != nil || !consumed {
		t.Fatalf("new recovery key consumption = %v, %v", consumed, err)
	}
	if consumed, err := s.ConsumeRecoveryKey(ctx, admin.ID, "new-a"); err != nil || consumed {
		t.Fatalf("replayed recovery key consumption = %v, %v", consumed, err)
	}
	if count, err := s.AdminRecoveryKeyCount(ctx, admin.ID); err != nil || count != 0 {
		t.Fatalf("recovery-key count after consumption = %d, %v", count, err)
	}
}

func TestUserPasskeyLifecycleAndOwnership(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "user-passkey.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	for _, username := range []string{"passkey-user-one", "passkey-user-two"} {
		if err := s.CreateUser(ctx, User{Username: username, Email: username + "@example.test", PasswordHash: "hash"}); err != nil {
			t.Fatal(err)
		}
	}
	first, err := s.UserByUsername(ctx, "passkey-user-one")
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.UserByUsername(ctx, "passkey-user-two")
	if err != nil {
		t.Fatal(err)
	}
	record := PasskeyRecord{ID: "user-key", Name: "Phone", PublicKey: "pub", CredentialData: []byte(`{"credential":1}`), RPID: "example.test", SignCount: 2, Transports: []string{"internal"}}
	if err := s.CreateUserPasskey(ctx, first.ID, record); err != nil {
		t.Fatal(err)
	}
	owner, got, err := s.UserPasskeyOwner(ctx, record.ID)
	if err != nil || owner != first.ID || got.UserID != first.ID || got.Transports[0] != "internal" {
		t.Fatalf("user passkey owner = %q, %+v, %v", owner, got, err)
	}
	if err := s.RenameUserPasskey(ctx, second.ID, record.ID, "stolen"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("other user renamed credential: %v", err)
	}
	if err := s.UpdateUserPasskeyCredential(ctx, first.ID, record.ID, 1, 3, 456, []byte(`{"credential":2}`)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("stale counter update succeeded: %v", err)
	}
	if err := s.UpdateUserPasskeyCredential(ctx, first.ID, record.ID, 2, 3, 456, []byte(`{"credential":2}`)); err != nil {
		t.Fatal(err)
	}
	if err := s.RenameUserPasskey(ctx, first.ID, record.ID, "Personal phone"); err != nil {
		t.Fatal(err)
	}
	keys, err := s.UserPasskeys(ctx, first.ID)
	if err != nil || len(keys) != 1 || keys[0].Name != "Personal phone" || keys[0].SignCount != 3 || !keys[0].LastUsed.Valid {
		t.Fatalf("user passkeys after update = %+v, %v", keys, err)
	}
	if err := s.DeleteUserPasskey(ctx, second.ID, record.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("other user deleted credential: %v", err)
	}
	if err := s.DeleteUserPasskey(ctx, first.ID, record.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.UserPasskeyOwner(ctx, record.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted user credential lookup = %v", err)
	}
}

func TestEnableUserPasskeyReplacesRecoveryKeys(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "user-enable.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	if err := s.CreateUser(ctx, User{Username: "recovery-user", Email: "recovery-user@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	user, err := s.UserByUsername(ctx, "recovery-user")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.EnableUserPasskey(ctx, user.ID, PasskeyRecord{ID: "user-recovery-1", Name: "First", PublicKey: "pub", RPID: "example.test"}, []string{"old"}); err != nil {
		t.Fatal(err)
	}
	if err := s.EnableUserPasskey(ctx, user.ID, PasskeyRecord{ID: "user-recovery-2", Name: "Second", PublicKey: "pub", RPID: "example.test"}, []string{"new-a", "new-b"}); err != nil {
		t.Fatal(err)
	}
	if count, err := s.UserRecoveryKeyCount(ctx, user.ID); err != nil || count != 2 {
		t.Fatalf("user recovery-key count = %d, %v", count, err)
	}
	if used, err := s.ConsumeUserRecoveryKey(ctx, user.ID, "old"); err != nil || used {
		t.Fatalf("old user recovery key still valid = %v, %v", used, err)
	}
	for _, hash := range []string{"new-a", "new-b"} {
		if used, err := s.ConsumeUserRecoveryKey(ctx, user.ID, hash); err != nil || !used {
			t.Fatalf("user recovery key %q consumption = %v, %v", hash, used, err)
		}
	}
	if used, err := s.ConsumeUserRecoveryKey(ctx, user.ID, "new-a"); err != nil || used {
		t.Fatalf("replayed user recovery key = %v, %v", used, err)
	}
}
