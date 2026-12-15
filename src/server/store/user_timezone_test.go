package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func TestUserTimezoneAutoDetectPersistsAsNull(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "timezone.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	if err := s.CreateUser(ctx, User{Username: "timezone-user", Email: "timezone@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	user, err := s.UserByUsername(ctx, "timezone-user")
	if err != nil {
		t.Fatal(err)
	}
	assertTimezoneIsNull := func() {
		t.Helper()
		var timezone sql.NullString
		if err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT timezone FROM users WHERE id = ?`), user.ID).Scan(&timezone); err != nil {
			t.Fatal(err)
		}
		if timezone.Valid {
			t.Fatalf("stored timezone = %q, want SQL NULL", timezone.String)
		}
	}
	assertTimezoneIsNull()
	if _, err := s.UserByID(ctx, user.ID); err != nil {
		t.Fatalf("read user with NULL timezone: %v", err)
	}
	if users, err := s.ListUsers(ctx, 10, 0); err != nil || len(users) != 1 {
		t.Fatalf("list user with NULL timezone = %d, %v", len(users), err)
	}
	if _, err := s.SearchUsersForModeration(ctx, "timezone-user", "", "", 10, 0); err != nil {
		t.Fatalf("search user with NULL timezone: %v", err)
	}
	settings, err := s.UserAccountSettings(ctx, user.ID)
	if err != nil || settings.Timezone != "" {
		t.Fatalf("auto-detect settings = %+v, %v", settings, err)
	}
	settings.DisplayName = "Timezone User"
	if err := s.UpdateUserAccountSettings(ctx, user.ID, settings); err != nil {
		t.Fatal(err)
	}
	assertTimezoneIsNull()
	if err := s.UpdateUserProfile(ctx, user.ID, "Timezone User", "timezone@example.test", ""); err != nil {
		t.Fatal(err)
	}
	assertTimezoneIsNull()
}

func TestEnsureUserTimezoneNullableMigratesExistingRowsAndReferences(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "legacy-timezone.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if _, err := db.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, email TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL DEFAULT '', notification_email TEXT NOT NULL DEFAULT '', notification_email_verified INTEGER NOT NULL DEFAULT 0, timezone TEXT NOT NULL DEFAULT '', bio TEXT NOT NULL DEFAULT '', location TEXT NOT NULL DEFAULT '', website TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT 'user', visibility TEXT NOT NULL DEFAULT 'public', org_visibility INTEGER NOT NULL DEFAULT 1, password_changed_at TIMESTAMP, temporary_password INTEGER NOT NULL DEFAULT 0, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE timezone_references (user_id TEXT NOT NULL REFERENCES users(id))`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO users (id, username, email, timezone) VALUES ('user-iana', 'iana', 'iana@example.test', 'Europe/Paris'), ('user-auto', 'auto', 'auto@example.test', '')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO timezone_references (user_id) VALUES ('user-iana'), ('user-auto')`); err != nil {
		t.Fatal(err)
	}
	if err := ensureUserColumns(ctx, db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	if err := ensureUserColumns(ctx, db, "sqlite"); err != nil {
		t.Fatalf("repeat migration: %v", err)
	}
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(users)`)
	if err != nil {
		t.Fatal(err)
	}
	var timezoneNullable bool
	for rows.Next() {
		var cid, notNull, primary int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primary); err != nil {
			_ = rows.Close()
			t.Fatal(err)
		}
		if name == "timezone" {
			timezoneNullable = notNull == 0
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		t.Fatal(err)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if !timezoneNullable {
		t.Fatal("users.timezone remains NOT NULL")
	}
	var preserved, autoDetect sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT timezone FROM users WHERE id = 'user-iana'`).Scan(&preserved); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT timezone FROM users WHERE id = 'user-auto'`).Scan(&autoDetect); err != nil {
		t.Fatal(err)
	}
	if !preserved.Valid || preserved.String != "Europe/Paris" || autoDetect.Valid {
		t.Fatalf("migrated timezone values = %+v / %+v", preserved, autoDetect)
	}
	var references int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM timezone_references`).Scan(&references); err != nil || references != 2 {
		t.Fatalf("foreign-key rows after migration = %d, %v", references, err)
	}
	check, err := db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = check.Close() }()
	if check.Next() {
		var table string
		var rowID, parentID, foreignKeyID any
		if err := check.Scan(&table, &rowID, &parentID, &foreignKeyID); err != nil {
			t.Fatal(err)
		}
		t.Fatalf("foreign-key violation after migration: table=%s row=%v parent=%v", table, rowID, parentID)
	}
	if err := check.Err(); err != nil {
		t.Fatal(err)
	}
}
