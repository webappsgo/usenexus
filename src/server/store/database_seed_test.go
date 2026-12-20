package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestRestoreRemoteStateSeedsAndImportsSecretsIndependently(t *testing.T) {
	tests := []struct {
		name                string
		preseedApplication  bool
		preseedSecrets      bool
		wantSeeded          bool
		wantSecretsImported bool
		wantGroupCount      int
		wantOriginalSecret  bool
	}{
		{
			name:       "empty remote receives SQLite state and secrets",
			wantSeeded: true, wantSecretsImported: true, wantGroupCount: 1,
		},
		{
			name:               "existing application data blocks seed but missing secrets import",
			preseedApplication: true, wantSecretsImported: true,
			wantGroupCount: 0,
		},
		{
			name:           "existing secrets do not block SQLite seed",
			preseedSecrets: true, wantSeeded: true, wantGroupCount: 1,
			wantOriginalSecret: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			remote, remoteDB := newRemoteRestoreTestStore(t, ctx)
			if test.preseedApplication {
				if _, err := remoteDB.ExecContext(ctx, `INSERT INTO srv_groups (id, name) VALUES ('existing', 'comp.existing')`); err != nil {
					t.Fatal(err)
				}
			}
			if test.preseedSecrets {
				if _, err := remoteDB.ExecContext(ctx, `INSERT INTO srv_app_secrets (name, value, version, updated_at) VALUES ('installation_secret', 'existing-secret', 1, '2026-01-01T00:00:00Z')`); err != nil {
					t.Fatal(err)
				}
			}
			serverPath, usersPath := createSQLiteRestoreSeed(t, ctx)
			secretData, err := json.Marshal([]AppSecret{{Name: "installation_secret", Value: "backup-secret", Version: 1}})
			if err != nil {
				t.Fatal(err)
			}
			seeded, secretsImported, err := remote.RestoreRemoteState(ctx, serverPath, usersPath, secretData)
			if err != nil {
				t.Fatal(err)
			}
			if seeded != test.wantSeeded || secretsImported != test.wantSecretsImported {
				t.Fatalf("RestoreRemoteState() = seeded %t, secrets %t; want %t, %t", seeded, secretsImported, test.wantSeeded, test.wantSecretsImported)
			}
			var groupCount int
			if err := remoteDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM srv_groups WHERE name = 'comp.restore'`).Scan(&groupCount); err != nil {
				t.Fatal(err)
			}
			if groupCount != test.wantGroupCount {
				t.Fatalf("seeded group count = %d; want %d", groupCount, test.wantGroupCount)
			}
			var secret string
			if err := remoteDB.QueryRowContext(ctx, `SELECT value FROM srv_app_secrets WHERE name = 'installation_secret'`).Scan(&secret); err != nil {
				t.Fatal(err)
			}
			wantSecret := "backup-secret"
			if test.wantOriginalSecret {
				wantSecret = "existing-secret"
			}
			if secret != wantSecret {
				t.Fatalf("restored app secret = %q; want %q", secret, wantSecret)
			}
		})
	}
}

func newRemoteRestoreTestStore(t *testing.T, ctx context.Context) (*Store, *sql.DB) {
	t.Helper()
	remotePath := filepath.Join(t.TempDir(), "remote.db")
	database, err := openDatabase(ctx, "sqlite", sqliteDataSource(remotePath, false), &dbMetricObserver{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	for table := range serverOwnedTables {
		definition := `id TEXT`
		switch table {
		case "groups":
			definition = `id TEXT, name TEXT`
		case "app_secrets":
			definition = `name TEXT, value TEXT, version INTEGER, updated_at TEXT`
		case "secrets":
			definition = `key TEXT, value_enc TEXT, version INTEGER, updated_at TEXT, updated_by TEXT`
		case "secrets_meta":
			definition = `id INTEGER, version INTEGER, updated_at TEXT`
		}
		if _, err := database.ExecContext(ctx, `CREATE TABLE "srv_`+table+`" (`+definition+`)`); err != nil {
			t.Fatalf("create remote test table %s: %v", table, err)
		}
	}
	for table := range userOwnedTables {
		definition := `id TEXT`
		if table == "users" {
			definition = `id TEXT, username TEXT`
		}
		if _, err := database.ExecContext(ctx, `CREATE TABLE "usr_`+table+`" (`+definition+`)`); err != nil {
			t.Fatalf("create remote test table %s: %v", table, err)
		}
	}
	return &Store{driver: "pgx", serverWriteDB: database}, database
}

func createSQLiteRestoreSeed(t *testing.T, ctx context.Context) (string, string) {
	t.Helper()
	root := t.TempDir()
	serverPath := filepath.Join(root, "server.db")
	usersPath := filepath.Join(root, "users.db")
	for path, statement := range map[string]string{
		serverPath: `CREATE TABLE groups (id TEXT, name TEXT)`,
		usersPath:  `CREATE TABLE users (id TEXT, username TEXT)`,
	} {
		database, err := openDatabase(ctx, "sqlite", sqliteDataSource(path, false), &dbMetricObserver{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := database.ExecContext(ctx, statement); err != nil {
			_ = database.Close()
			t.Fatal(err)
		}
		if path == serverPath {
			if _, err := database.ExecContext(ctx, `INSERT INTO groups (id, name) VALUES ('restore', 'comp.restore')`); err != nil {
				_ = database.Close()
				t.Fatal(err)
			}
		} else if _, err := database.ExecContext(ctx, `INSERT INTO users (id, username) VALUES ('restore-user', 'restore-user')`); err != nil {
			_ = database.Close()
			t.Fatal(err)
		}
		if err := database.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return serverPath, usersPath
}
