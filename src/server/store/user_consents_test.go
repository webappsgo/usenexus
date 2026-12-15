package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestUserConsentHistoryIsAppendOnlyAndOwnerScoped(t *testing.T) {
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
	first := User{Username: "consent-first", Email: "first@example.test", PasswordHash: "hash"}
	second := User{Username: "consent-second", Email: "second@example.test", PasswordHash: "hash"}
	if err := database.CreateUser(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, second); err != nil {
		t.Fatal(err)
	}
	first, err = database.UserByUsername(ctx, first.Username)
	if err != nil {
		t.Fatal(err)
	}
	second, err = database.UserByUsername(ctx, second.Username)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.AppendUserConsents(ctx, first.ID, "1", "account_update", []UserConsentInput{{Category: "preferences", Granted: true}, {Category: "analytics", Granted: false}}); err != nil {
		t.Fatal(err)
	}
	if err := database.AppendUserConsents(ctx, first.ID, "2", "user_import", []UserConsentInput{{Category: "preferences", Granted: false}}); err != nil {
		t.Fatal(err)
	}
	history, err := database.UserConsentHistory(ctx, first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 3 {
		t.Fatalf("first account consent history length = %d, want 3", len(history))
	}
	if history[0].Category != "preferences" || history[0].Granted || history[0].PolicyVersion != "2" || history[0].Source != "user_import" {
		t.Fatalf("latest consent = %#v", history[0])
	}
	otherHistory, err := database.UserConsentHistory(ctx, second.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(otherHistory) != 0 {
		t.Fatalf("second account consent history = %#v, want empty", otherHistory)
	}
}

func TestEnsureUserConsentsTableUsesExistingUserKeyType(t *testing.T) {
	database, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "canonical.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if _, err := database.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT)`); err != nil {
		t.Fatal(err)
	}
	if err := ensureUserConsentsTable(context.Background(), database, "sqlite"); err != nil {
		t.Fatal(err)
	}
	var userIDType string
	if err := database.QueryRow(`SELECT type FROM pragma_table_info('user_consents') WHERE name = 'user_id'`).Scan(&userIDType); err != nil {
		t.Fatal(err)
	}
	if userIDType != "INTEGER" {
		t.Fatalf("user_consents.user_id type = %q, want INTEGER", userIDType)
	}
	legacyDB, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := legacyDB.Close(); err != nil {
			t.Errorf("close legacy consent database: %v", err)
		}
	})
	if _, err := legacyDB.Exec(`CREATE TABLE users (id TEXT PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if err := ensureUserConsentsTable(context.Background(), legacyDB, "sqlite"); err != nil {
		t.Fatal(err)
	}
	if err := legacyDB.QueryRow(`SELECT type FROM pragma_table_info('user_consents') WHERE name = 'user_id'`).Scan(&userIDType); err != nil {
		t.Fatal(err)
	}
	if userIDType != "TEXT" {
		t.Fatalf("legacy user_consents.user_id type = %q, want TEXT", userIDType)
	}
}

func TestUserConsentHistoryRejectsInvalidEntries(t *testing.T) {
	database, err := Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	for _, test := range []struct {
		name    string
		version string
		source  string
		values  []UserConsentInput
	}{
		{name: "unknown category", version: "1", source: "account_update", values: []UserConsentInput{{Category: "marketing", Granted: true}}},
		{name: "duplicate category", version: "1", source: "account_update", values: []UserConsentInput{{Category: "analytics"}, {Category: "analytics", Granted: true}}},
		{name: "unknown source", version: "1", source: "client", values: []UserConsentInput{{Category: "analytics"}}},
		{name: "missing version", source: "account_update", values: []UserConsentInput{{Category: "analytics"}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := database.AppendUserConsents(context.Background(), "owner", test.version, test.source, test.values); err == nil {
				t.Fatal("invalid consent entry was accepted")
			}
		})
	}
}
