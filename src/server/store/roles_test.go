package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

func TestServerRoleLifecycleAndBuiltinImmutability(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "roles.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	roles, err := s.ServerRoles(ctx)
	if err != nil || len(roles) != 3 {
		t.Fatalf("built-in roles = %+v, %v", roles, err)
	}
	var admin ServerRole
	for _, role := range roles {
		if role.Name == "admin" {
			admin = role
		}
	}
	if admin.ID == 0 || !admin.Builtin || len(admin.Permissions) != 4 {
		t.Fatalf("admin role = %+v", admin)
	}
	if err := s.UpdateServerRole(ctx, admin.ID, "changed", []string{"read"}); err == nil {
		t.Fatal("built-in role update succeeded")
	}
	if err := s.DeleteServerRole(ctx, admin.ID, 2); err == nil {
		t.Fatal("built-in role deletion succeeded")
	}

	custom, err := s.CreateServerRole(ctx, " ReadOnly ", []string{"read"})
	if err != nil || custom.Name != "readonly" || custom.Builtin {
		t.Fatalf("custom role = %+v, %v", custom, err)
	}
	if _, err := s.CreateServerRole(ctx, "readonly", []string{"read"}); err == nil {
		t.Fatal("duplicate role name succeeded")
	}
	if _, err := s.CreateServerRole(ctx, "invalid", []string{"execute"}); err == nil {
		t.Fatal("unknown permission succeeded")
	}
	if err := s.SetDefaultUserRole(ctx, custom.Name); err != nil {
		t.Fatal(err)
	}
	defaulted := User{Username: "default-role-user", Email: "default-role@example.test", PasswordHash: "hash"}
	if err := s.CreateUser(ctx, defaulted); err != nil {
		t.Fatal(err)
	}
	defaulted, err = s.UserByUsername(ctx, defaulted.Username)
	if err != nil || defaulted.Role != "readonly" {
		t.Fatalf("configured default role = %+v, %v", defaulted, err)
	}
	if err := s.UpdateServerRole(ctx, custom.ID, "writers", []string{"write", "read"}); err != nil {
		t.Fatal(err)
	}
	updated, err := s.ServerRoleByID(ctx, custom.ID)
	if err != nil || updated.Name != "writers" || len(updated.Permissions) != 2 || updated.Permissions[0] != "read" {
		t.Fatalf("updated role = %+v, %v", updated, err)
	}
	user := User{Username: "roleuser", Email: "roleuser@example.test", PasswordHash: "hash"}
	if err := s.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`UPDATE users SET role_id = ? WHERE username = ?`), custom.ID, user.Username)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteServerRole(ctx, custom.ID, admin.ID); err != nil {
		t.Fatal(err)
	}
	var assigned int64
	if err := s.Read(ctx, UsersOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, s.Bind(`SELECT role_id FROM users WHERE username = ?`), user.Username).Scan(&assigned)
	}); err != nil || assigned != admin.ID {
		t.Fatalf("replacement role ID = %d, %v", assigned, err)
	}
	if _, err := s.ServerRoleByID(ctx, custom.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted role lookup = %v", err)
	}
}

func TestServerRoleNormalizationRejectsMalformedInputs(t *testing.T) {
	for _, test := range []struct {
		name        string
		permissions []string
	}{
		{"x", []string{"read"}},
		{"invalid role", []string{"read"}},
		{"valid", []string{"unknown"}},
		{"valid", []string{"read", "read"}},
	} {
		if _, _, err := normalizeRole(test.name, test.permissions); err == nil {
			t.Errorf("normalizeRole(%q, %v) succeeded", test.name, test.permissions)
		}
	}
}
