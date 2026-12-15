package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestMoveSQLiteDatabaseFilesMovesSidecarsTogether(t *testing.T) {
	directory := t.TempDir()
	source := filepath.Join(directory, "server.db")
	target := filepath.Join(directory, "preserved.db")
	for suffix, contents := range map[string]string{"": "database", "-wal": "wal", "-shm": "shm"} {
		if err := os.WriteFile(source+suffix, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := moveSQLiteDatabaseFiles(source, target); err != nil {
		t.Fatal(err)
	}
	for suffix, expected := range map[string]string{"": "database", "-wal": "wal", "-shm": "shm"} {
		contents, err := os.ReadFile(target + suffix)
		if err != nil {
			t.Fatalf("read moved %s: %v", suffix, err)
		}
		if string(contents) != expected {
			t.Errorf("moved %s contents = %q, want %q", suffix, contents, expected)
		}
		if _, err := os.Lstat(source + suffix); !os.IsNotExist(err) {
			t.Errorf("source %s still exists or could not be checked: %v", suffix, err)
		}
	}
}

func TestMoveSQLiteDatabaseFilesDoesNotOverwriteDestinationSidecar(t *testing.T) {
	directory := t.TempDir()
	source := filepath.Join(directory, "server.db")
	target := filepath.Join(directory, "preserved.db")
	for suffix, contents := range map[string]string{"": "database", "-wal": "wal", "-shm": "shm"} {
		if err := os.WriteFile(source+suffix, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(target+"-shm", []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := moveSQLiteDatabaseFiles(source, target); err == nil {
		t.Fatal("expected existing destination sidecar to reject the move")
	}
	for suffix, expected := range map[string]string{"": "database", "-wal": "wal", "-shm": "shm"} {
		contents, err := os.ReadFile(source + suffix)
		if err != nil {
			t.Fatalf("read original %s: %v", suffix, err)
		}
		if string(contents) != expected {
			t.Errorf("original %s contents = %q, want %q", suffix, contents, expected)
		}
	}
	contents, err := os.ReadFile(target + "-shm")
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "existing" {
		t.Errorf("existing destination sidecar was replaced with %q", contents)
	}
}

func TestAdoptLegacySQLitePreservesSourceAndSplitsRows(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	serverPath := filepath.Join(directory, "server.db")
	legacyDB, err := openDatabase(ctx, "sqlite", sqliteDataSource(serverPath, true), &dbMetricObserver{})
	if err != nil {
		t.Fatal(err)
	}
	statements := []string{
		`CREATE TABLE admins (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, totp_secret BLOB, is_primary INTEGER NOT NULL DEFAULT 0, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL)`,
		`CREATE TABLE admin_invites (token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, email TEXT NOT NULL, created_by TEXT NOT NULL, FOREIGN KEY(created_by) REFERENCES admins(id))`,
		`CREATE TABLE name_registry (name TEXT PRIMARY KEY, owner_type TEXT NOT NULL, owner_id TEXT NOT NULL, UNIQUE(owner_type, owner_id))`,
		`CREATE TABLE groups (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE)`,
		`INSERT INTO admins (id, username, email, password_hash, is_primary) VALUES ('legacy-admin-id', 'legacy-admin', 'admin@example.test', 'hash', 1)`,
		`INSERT INTO users (id, username, email, password_hash) VALUES ('legacy-user-id', 'legacy-user', 'user@example.test', 'user-hash')`,
		`INSERT INTO admin_invites (token_hash, username, email, created_by) VALUES ('invite-hash', 'invited-admin', 'invite@example.test', 'legacy-admin-id')`,
		`INSERT INTO name_registry (name, owner_type, owner_id) VALUES ('legacy-admin', 'admin', 'legacy-admin-id')`,
		`INSERT INTO name_registry (name, owner_type, owner_id) VALUES ('legacy-user', 'user', 'legacy-user-id')`,
		`INSERT INTO groups (id, name) VALUES ('group-id', 'comp.adoption')`,
	}
	for _, statement := range statements {
		if _, err := legacyDB.ExecContext(ctx, statement); err != nil {
			if closeErr := legacyDB.Close(); closeErr != nil {
				t.Errorf("close legacy database after setup failure: %v", closeErr)
			}
			t.Fatalf("create legacy combined database: %v", err)
		}
	}
	if err := legacyDB.Close(); err != nil {
		t.Fatal(err)
	}

	backupPath, err := AdoptLegacySQLite(ctx, directory, AdoptionConfirmation)
	if err != nil {
		t.Fatalf("adopt legacy combined database: %v", err)
	}
	if _, err := os.Stat(backupPath); err != nil {
		t.Fatalf("pre-adoption backup is unavailable: %v", err)
	}
	backupInfo, err := os.Stat(backupPath)
	if err != nil {
		t.Fatal(err)
	}
	if backupInfo.Mode().Perm()&0077 != 0 {
		t.Errorf("backup permissions = %o, expected private mode", backupInfo.Mode().Perm())
	}
	legacyPaths, err := filepath.Glob(serverPath + ".adoption-source-*")
	if err != nil {
		t.Fatal(err)
	}
	if len(legacyPaths) != 1 {
		t.Fatalf("preserved source count = %d, want 1", len(legacyPaths))
	}
	for _, preservedPath := range []string{backupPath, legacyPaths[0]} {
		preserved, err := sql.Open("sqlite", preservedPath)
		if err != nil {
			t.Fatalf("open preserved source %s: %v", filepath.Base(preservedPath), err)
		}
		var oldAdminID string
		if err := preserved.QueryRowContext(ctx, `SELECT id FROM admins WHERE username = 'legacy-admin'`).Scan(&oldAdminID); err != nil {
			if closeErr := preserved.Close(); closeErr != nil {
				t.Errorf("close preserved database after admin query failure: %v", closeErr)
			}
			t.Fatal(err)
		}
		if oldAdminID != "legacy-admin-id" {
			if closeErr := preserved.Close(); closeErr != nil {
				t.Errorf("close preserved database after admin mismatch: %v", closeErr)
			}
			t.Errorf("preserved admin ID = %q", oldAdminID)
		}
		var inviteCount int
		if err := preserved.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_invites`).Scan(&inviteCount); err != nil {
			if closeErr := preserved.Close(); closeErr != nil {
				t.Errorf("close preserved database after invite query failure: %v", closeErr)
			}
			t.Fatal(err)
		}
		if inviteCount != 1 {
			if closeErr := preserved.Close(); closeErr != nil {
				t.Errorf("close preserved database after invite mismatch: %v", closeErr)
			}
			t.Errorf("preserved invite count = %d, want 1", inviteCount)
		}
		if err := preserved.Close(); err != nil {
			t.Fatal(err)
		}
	}

	usersDB, err := openDatabase(ctx, "sqlite", sqliteDataSource(filepath.Join(directory, "users.db"), false), &dbMetricObserver{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := usersDB.Close(); err != nil {
			t.Errorf("close adopted users database: %v", err)
		}
	}()
	var adoptedAdminID string
	if err := usersDB.QueryRowContext(ctx, `SELECT id FROM admins WHERE username = 'legacy-admin'`).Scan(&adoptedAdminID); err != nil {
		t.Fatal(err)
	}
	if adoptedAdminID == "legacy-admin-id" || adoptedAdminID == "" {
		t.Fatalf("admin key was not remapped: %q", adoptedAdminID)
	}
	var remappedInviteAdminID string
	if err := usersDB.QueryRowContext(ctx, `SELECT created_by FROM admin_invites WHERE token_hash = 'invite-hash'`).Scan(&remappedInviteAdminID); err != nil {
		t.Fatal(err)
	}
	if remappedInviteAdminID != adoptedAdminID {
		t.Errorf("invite creator = %q, want remapped admin ID %q", remappedInviteAdminID, adoptedAdminID)
	}
	var remappedRegistryAdminID string
	if err := usersDB.QueryRowContext(ctx, `SELECT owner_id FROM name_registry WHERE name = 'legacy-admin'`).Scan(&remappedRegistryAdminID); err != nil {
		t.Fatal(err)
	}
	if remappedRegistryAdminID != adoptedAdminID {
		t.Errorf("admin namespace owner = %q, want remapped admin ID %q", remappedRegistryAdminID, adoptedAdminID)
	}
	var adoptedUserCount int
	if err := usersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id = 'legacy-user-id'`).Scan(&adoptedUserCount); err != nil {
		t.Fatal(err)
	}
	if adoptedUserCount != 1 {
		t.Errorf("adopted user count = %d, want 1", adoptedUserCount)
	}
	var remappedRegistryUserID string
	if err := usersDB.QueryRowContext(ctx, `SELECT owner_id FROM name_registry WHERE name = 'legacy-user'`).Scan(&remappedRegistryUserID); err != nil {
		t.Fatal(err)
	}
	if remappedRegistryUserID != "legacy-user-id" {
		t.Errorf("user namespace owner = %q, want original user ID", remappedRegistryUserID)
	}
	var misplacedGroups int
	if err := usersDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='groups'`).Scan(&misplacedGroups); err != nil {
		t.Fatal(err)
	}
	if misplacedGroups != 0 {
		t.Errorf("users database still owns groups table")
	}
	if err := verifyForeignKeys(ctx, filepath.Join(directory, "users.db")); err != nil {
		t.Errorf("adopted users database foreign keys: %v", err)
	}

	serverDB, err := openDatabase(ctx, "sqlite", sqliteDataSource(serverPath, false), &dbMetricObserver{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := serverDB.Close(); err != nil {
			t.Errorf("close adopted server database: %v", err)
		}
	}()
	var groupCount int
	if err := serverDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM groups WHERE id = 'group-id'`).Scan(&groupCount); err != nil {
		t.Fatal(err)
	}
	if groupCount != 1 {
		t.Errorf("adopted server group count = %d, want 1", groupCount)
	}
	for _, table := range []string{"admins", "users", "admin_invites"} {
		var misplaced int
		if err := serverDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&misplaced); err != nil {
			t.Fatal(err)
		}
		if misplaced != 0 {
			t.Errorf("server database still owns user table %q", table)
		}
	}
	if err := verifyForeignKeys(ctx, serverPath); err != nil {
		t.Errorf("adopted server database foreign keys: %v", err)
	}
}
