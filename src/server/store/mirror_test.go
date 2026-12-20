package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEnsureMirrorSchemaUsesOnePrefixedNamespace(t *testing.T) {
	ctx := context.Background()
	database, err := openDatabase(ctx, "sqlite", sqliteDataSource(filepath.Join(t.TempDir(), "cache.db"), true), &dbMetricObserver{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := ensureMirrorSchema(ctx, database, "pgx"); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"srv_app_secrets", "srv_groups", "usr_users", "usr_admins", "mirror_journal", "cache_meta"} {
		var count int
		if err := database.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Errorf("mirror table %q count = %d", table, count)
		}
	}
	var rateLimitCount int
	if err := database.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='srv_rate_limits'`).Scan(&rateLimitCount); err != nil {
		t.Fatal(err)
	}
	if rateLimitCount != 0 {
		t.Fatalf("rate-limit counters were mirrored: %d table(s)", rateLimitCount)
	}
}

func TestDegradedTransitionUsesSanitizedErrorAndEmitsOnce(t *testing.T) {
	store := &Store{}
	events := make(chan MirrorEvent, 2)
	store.SetMirrorEventHandler(func(event MirrorEvent) { events <- event })
	store.setDegradedWithError(errors.New("postgres://dbuser:topsecret@db.example.test/app connection refused?password=topsecret"))
	store.setDegradedWithError(errors.New("connection reset by peer"))
	select {
	case event := <-events:
		if event.Type != "database.degraded" || event.Error != "connection refused" {
			t.Fatalf("degraded transition event = %#v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("degraded transition event was not emitted")
	}
	select {
	case event := <-events:
		t.Fatalf("duplicate degraded transition event = %#v", event)
	case <-time.After(10 * time.Millisecond):
	}
	message := store.DegradedMessage()
	if !strings.Contains(message, "(connection refused)") || strings.Contains(message, "topsecret") || strings.Contains(message, "dbuser") {
		t.Fatalf("degraded message contains unexpected connection details: %q", message)
	}
}

func TestMirrorEventsAreDeliveredWhenHandlerRegistersLate(t *testing.T) {
	store := &Store{}
	store.reportMirrorEvent(MirrorEvent{Type: "database.sync_conflict", Table: "app_secrets", RowKey: `{"name":"session"}`})
	store.setDegradedWithError(errors.New("connection refused"))
	store.setDegraded(false)
	var events []MirrorEvent
	store.SetMirrorEventHandler(func(event MirrorEvent) { events = append(events, event) })
	if len(events) != 3 || events[0].Type != "database.sync_conflict" || events[1].Type != "database.degraded" || events[2].Type != "database.recovered" {
		t.Fatalf("queued mirror events = %#v", events)
	}
}

func TestEveryStandardTableHasOneDatabaseOwner(t *testing.T) {
	for _, statement := range schema {
		table := schemaTableName(statement)
		if table == "" {
			continue
		}
		_, server := serverOwnedTables[table]
		_, users := userOwnedTables[table]
		if server == users {
			t.Errorf("schema table %q must have exactly one database owner", table)
		}
	}
}

func TestSQLiteSchemaOwnershipKeepsUserRolesAndServerTablesSeparate(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	for _, item := range []struct {
		db    *sql.DB
		table string
		want  bool
	}{
		{database.serverWriteDB, "server_roles", false},
		{database.usersWriteDB, "server_roles", true},
		{database.serverWriteDB, "captcha_challenges", true},
		{database.usersWriteDB, "captcha_challenges", false},
		{database.usersWriteDB, "password_history", true},
		{database.serverWriteDB, "password_history", false},
	} {
		var count int
		if err := item.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, item.table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if (count == 1) != item.want {
			t.Errorf("table %q exists in unexpected database (count=%d, want=%t)", item.table, count, item.want)
		}
	}
}

func TestSyncMirrorTableReplacesRowsAndRecordsFreshnessAtomically(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	remote, err := openDatabase(ctx, "sqlite", sqliteDataSource(filepath.Join(dir, "remote.db"), true), &dbMetricObserver{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = remote.Close() })
	mirror, err := openDatabase(ctx, "sqlite", sqliteDataSource(filepath.Join(dir, "mirror.db"), true), &dbMetricObserver{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mirror.Close() })
	for _, database := range []*sql.DB{remote, mirror} {
		if _, err := database.ExecContext(ctx, `CREATE TABLE srv_app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO srv_app_secrets (name, value, version, updated_at) VALUES (?, ?, ?, ?)`, "session", "enc:v1:ciphertext", 2, "2026-12-07T12:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.ExecContext(ctx, `INSERT INTO srv_app_secrets (name, value, version, updated_at) VALUES (?, ?, ?, ?)`, "stale", "enc:v1:old", 1, "2026-12-06T12:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.ExecContext(ctx, `CREATE TABLE cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, watermark TEXT NOT NULL DEFAULT '')`); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.ExecContext(ctx, `CREATE TABLE mirror_journal (seq INTEGER PRIMARY KEY AUTOINCREMENT, table_name TEXT NOT NULL, row_key TEXT NOT NULL, op TEXT NOT NULL, row_data TEXT NOT NULL, base_updated_at TEXT, base_row TEXT, written_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.ExecContext(ctx, `CREATE TABLE mirror_control (id INTEGER PRIMARY KEY, syncing INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := mirror.ExecContext(ctx, `INSERT INTO mirror_control(id, syncing) VALUES (1, 0)`); err != nil {
		t.Fatal(err)
	}
	store := &Store{serverWriteDB: remote, mirrorDB: mirror, driver: "pgx"}
	if err := store.syncMirrorTable(ctx, "app_secrets", "srv_app_secrets"); err != nil {
		t.Fatal(err)
	}
	var name, value, updatedAt string
	var version int
	if err := mirror.QueryRowContext(ctx, `SELECT name, value, version, updated_at FROM srv_app_secrets`).Scan(&name, &value, &version, &updatedAt); err != nil {
		t.Fatal(err)
	}
	if name != "session" || value != "enc:v1:ciphertext" || version != 2 || updatedAt != "2026-12-07T12:00:00Z" {
		t.Fatalf("mirrored secret = %q, %q, %d, %q", name, value, version, updatedAt)
	}
	var watermark string
	var syncedAt string
	if err := mirror.QueryRowContext(ctx, `SELECT synced_at, watermark FROM cache_meta WHERE table_name='app_secrets'`).Scan(&syncedAt, &watermark); err != nil {
		t.Fatal(err)
	}
	if watermark != updatedAt {
		t.Fatalf("mirror watermark = %q, want %q", watermark, updatedAt)
	}
	if _, err := time.Parse(time.RFC3339Nano, syncedAt); err != nil {
		t.Fatalf("mirror synced_at is not UTC RFC3339: %q (%v)", syncedAt, err)
	}
}

func TestMirrorJournalTriggersCaptureAtomicRowChangesAndHonorSyncGuard(t *testing.T) {
	ctx := context.Background()
	database, err := openDatabase(ctx, "sqlite", sqliteDataSource(filepath.Join(t.TempDir(), "journal.db"), true), &dbMetricObserver{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	for _, statement := range []string{
		`CREATE TABLE srv_app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL, updated_at TEXT NOT NULL)`,
		`CREATE TABLE mirror_journal (seq INTEGER PRIMARY KEY AUTOINCREMENT, table_name TEXT NOT NULL, row_key TEXT NOT NULL, op TEXT NOT NULL, row_data TEXT NOT NULL, base_updated_at TEXT, base_row TEXT, written_at TEXT NOT NULL)`,
		`CREATE TABLE mirror_control (id INTEGER PRIMARY KEY, syncing INTEGER NOT NULL DEFAULT 0)`,
		`INSERT INTO mirror_control(id, syncing) VALUES (1, 0)`,
	} {
		if _, err := database.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if err := ensureMirrorJournalTriggers(ctx, database, "srv_app_secrets"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, `INSERT INTO srv_app_secrets(name, value, version, updated_at) VALUES (?, ?, ?, ?)`, "session", "enc:v1:one", 1, "2026-12-07T12:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, `UPDATE srv_app_secrets SET value=?, version=?, updated_at=? WHERE name=?`, "enc:v1:two", 2, "2026-12-07T12:01:00Z", "session"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, `DELETE FROM srv_app_secrets WHERE name=?`, "session"); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := database.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("journal entry count = %d, want 3", count)
	}
	var operation, baseUpdatedAt, rowData, baseRow string
	if err := database.QueryRowContext(ctx, `SELECT op, base_updated_at, row_data, base_row FROM mirror_journal WHERE seq=2`).Scan(&operation, &baseUpdatedAt, &rowData, &baseRow); err != nil {
		t.Fatal(err)
	}
	if operation != "update" || baseUpdatedAt != "2026-12-07T12:00:00Z" || !strings.Contains(rowData, "enc:v1:two") || !strings.Contains(baseRow, "enc:v1:one") {
		t.Fatalf("update journal entry = %q, %q, %q, %q", operation, baseUpdatedAt, rowData, baseRow)
	}
	if _, err := database.ExecContext(ctx, `UPDATE mirror_control SET syncing=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, `INSERT INTO srv_app_secrets(name, value, version, updated_at) VALUES (?, ?, ?, ?)`, "sync", "enc:v1:sync", 1, "2026-12-07T12:02:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("journal entries during sync = %d, want 3", count)
	}
}

func TestReplayMirrorJournalAppliesMatchingRowsAndKeepsRemoteConflicts(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		name := "matching remote row applies"
		if conflict {
			name = "changed remote row wins"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			remote, err := openDatabase(ctx, "sqlite", sqliteDataSource(filepath.Join(dir, "remote.db"), true), &dbMetricObserver{})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = remote.Close() }()
			mirror, err := openDatabase(ctx, "sqlite", sqliteDataSource(filepath.Join(dir, "mirror.db"), true), &dbMetricObserver{})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = mirror.Close() }()
			if err := ensureMirrorSchema(ctx, remote, "pgx"); err != nil {
				t.Fatal(err)
			}
			if err := ensureMirrorSchema(ctx, mirror, "pgx"); err != nil {
				t.Fatal(err)
			}
			if _, err := remote.ExecContext(ctx, `INSERT INTO srv_app_secrets(name, value, version, updated_at) VALUES (?, ?, ?, ?)`, "session", "enc:v1:base", 1, "2026-12-07T12:00:00Z"); err != nil {
				t.Fatal(err)
			}
			store := &Store{serverWriteDB: remote, mirrorDB: mirror, driver: "pgx"}
			if err := store.syncMirror(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := mirror.ExecContext(ctx, `UPDATE srv_app_secrets SET value=?, version=?, updated_at=? WHERE name=?`, "enc:v1:local", 2, "2026-12-07T12:01:00Z", "session"); err != nil {
				t.Fatal(err)
			}
			if conflict {
				if _, err := remote.ExecContext(ctx, `UPDATE srv_app_secrets SET value=?, version=?, updated_at=? WHERE name=?`, "enc:v1:remote", 3, "2026-12-07T12:02:00Z", "session"); err != nil {
					t.Fatal(err)
				}
			}
			conflicts, err := store.replayMirrorJournal(ctx)
			if err != nil {
				t.Fatal(err)
			}
			wantConflicts := int64(0)
			wantValue := "enc:v1:local"
			if conflict {
				wantConflicts = 1
				wantValue = "enc:v1:remote"
			}
			if conflicts != wantConflicts || store.MirrorConflictCount() != wantConflicts {
				t.Fatalf("replay conflicts = %d (count=%d), want %d", conflicts, store.MirrorConflictCount(), wantConflicts)
			}
			var value string
			if err := remote.QueryRowContext(ctx, `SELECT value FROM srv_app_secrets WHERE name='session'`).Scan(&value); err != nil {
				t.Fatal(err)
			}
			if value != wantValue {
				t.Fatalf("remote secret after replay = %q, want %q", value, wantValue)
			}
			var journalCount int
			if err := mirror.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&journalCount); err != nil {
				t.Fatal(err)
			}
			if journalCount != 0 {
				t.Fatalf("journal entries after replay = %d, want 0", journalCount)
			}
		})
	}
}

func TestConfigureMirrorCreatesPrivateSnapshotAndUsesFreshMirrorReads(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	remote, err := openDatabase(ctx, "sqlite", sqliteDataSource(filepath.Join(dir, "remote.db"), true), &dbMetricObserver{})
	if err != nil {
		t.Fatal(err)
	}
	store := &Store{serverWriteDB: remote, serverReadDB: remote, usersWriteDB: remote, usersReadDB: remote, driver: "pgx", dataDir: dir}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	if err := ensureMirrorSchema(ctx, remote, "pgx"); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO srv_app_secrets (name, value, version, updated_at) VALUES (?, ?, ?, ?)`, "session", "enc:v1:secret", 1, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "db", "cache.db")
	if err := store.configureMirror(ctx, path, time.Hour, time.Hour); err != nil {
		t.Fatal(err)
	}
	if store.serverRead() != store.mirrorDB || store.usersRead() != store.mirrorDB {
		t.Fatal("fresh server and users reads did not select the shared SQLite mirror")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("mirror file permissions = %04o, want 0600", info.Mode().Perm())
	}
	info, err = os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0700 {
		t.Fatalf("mirror directory permissions = %04o, want 0700", info.Mode().Perm())
	}
	var value string
	if err := store.mirrorDB.QueryRowContext(ctx, `SELECT value FROM srv_app_secrets WHERE name=?`, "session").Scan(&value); err != nil {
		t.Fatal(err)
	}
	if value != "enc:v1:secret" {
		t.Fatalf("mirrored secret = %q", value)
	}
}

func TestOpenDegradedStoreStartsFromCompletedLocalMirror(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	remote, err := openDatabase(ctx, "sqlite", sqliteDataSource(filepath.Join(dir, "source.db"), true), &dbMetricObserver{})
	if err != nil {
		t.Fatal(err)
	}
	seed := &Store{serverWriteDB: remote, serverReadDB: remote, usersWriteDB: remote, usersReadDB: remote, driver: "pgx", dataDir: dir}
	if err := ensureMirrorSchema(ctx, remote, "pgx"); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.ExecContext(ctx, `INSERT INTO srv_app_secrets(name, value, version, updated_at) VALUES (?, ?, ?, ?)`, "session", "enc:v1:offline-start", 1, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`INSERT INTO srv_config ("key", value, revision, updated_by, updated_at) VALUES ('branding.title', '"Offline title"', 1, 'node:node-1', CURRENT_TIMESTAMP)`,
		`INSERT INTO srv_config_meta (id, version, updated_at) VALUES (1, 1, CURRENT_TIMESTAMP)`,
		`INSERT INTO srv_secrets ("key", value_enc, version, updated_at, updated_by) VALUES ('notify.email.smtp_password', 'enc:v1:offline-smtp', 1, CURRENT_TIMESTAMP, 'node-1')`,
		`INSERT INTO srv_secrets_meta (id, version, updated_at) VALUES (1, 1, CURRENT_TIMESTAMP)`,
	} {
		if _, err := remote.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "db", "cache.db")
	if err := seed.configureMirror(ctx, path, time.Hour, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}
	degraded, err := openDegradedStore(ctx, "pgx", "postgres://usenexus@127.0.0.1:1/usenexus?connect_timeout=1", dir, path, time.Hour, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := degraded.Close(); err != nil {
			t.Errorf("close degraded store: %v", err)
		}
	})
	if !degraded.IsDegraded() || degraded.serverRead() != degraded.mirrorDB {
		t.Fatal("completed local mirror did not start in degraded mode")
	}
	var value string
	if err := degraded.serverRead().QueryRowContext(ctx, `SELECT value FROM srv_app_secrets WHERE name='session'`).Scan(&value); err != nil {
		t.Fatal(err)
	}
	if value != "enc:v1:offline-start" {
		t.Fatalf("degraded startup secret = %q", value)
	}
	configSnapshot, err := degraded.LoadConfigSnapshot(ctx)
	if err != nil {
		t.Fatalf("load shared configuration from degraded mirror: %v", err)
	}
	if configSnapshot.Values["branding.title"].Value != `"Offline title"` {
		t.Fatalf("degraded shared configuration snapshot = %#v", configSnapshot.Values)
	}
	secretSnapshot, err := degraded.LoadSharedSecretSnapshot(ctx)
	if err != nil {
		t.Fatalf("load shared secrets from degraded mirror: %v", err)
	}
	if secretSnapshot.Values["notify.email.smtp_password"].Value != "enc:v1:offline-smtp" {
		t.Fatalf("degraded shared secret snapshot = %#v", secretSnapshot.Values)
	}
	if err := degraded.WriteConfigChanges(ctx, configSnapshot, map[string]string{"branding.title": `"Changed offline"`}, "node:node-1"); err == nil {
		t.Fatal("degraded shared configuration write unexpectedly succeeded")
	}
	if err := degraded.WriteSharedSecretChanges(ctx, secretSnapshot, map[string]string{"notify.email.smtp_password": "enc:v1:changed-offline"}, nil, "node-1"); err == nil {
		t.Fatal("degraded shared secret write unexpectedly succeeded")
	}
	configSnapshot, err = degraded.LoadConfigSnapshot(ctx)
	if err != nil || configSnapshot.Values["branding.title"].Value != `"Offline title"` {
		t.Fatalf("degraded shared configuration changed after rejected write: %#v, %v", configSnapshot.Values, err)
	}
	secretSnapshot, err = degraded.LoadSharedSecretSnapshot(ctx)
	if err != nil || secretSnapshot.Values["notify.email.smtp_password"].Value != "enc:v1:offline-smtp" {
		t.Fatalf("degraded shared secrets changed after rejected write: %#v, %v", secretSnapshot.Values, err)
	}
}

func TestStoreWriteUpdatesRemoteAndMirrorThenJournalsOfflineWrite(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	remote, err := openDatabase(ctx, "sqlite", sqliteDataSource(filepath.Join(dir, "remote.db"), true), &dbMetricObserver{})
	if err != nil {
		t.Fatal(err)
	}
	store := &Store{serverWriteDB: remote, serverReadDB: remote, usersWriteDB: remote, usersReadDB: remote, driver: "pgx", dataDir: dir}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	if err := ensureMirrorSchema(ctx, remote, "pgx"); err != nil {
		t.Fatal(err)
	}
	if err := store.configureMirror(ctx, filepath.Join(dir, "db", "cache.db"), time.Hour, time.Hour); err != nil {
		t.Fatal(err)
	}
	writeSecret := func(value string) error {
		return store.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
			_, err := tx.ExecContext(ctx, store.Bind(`INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET value=excluded.value, version=excluded.version, updated_at=excluded.updated_at`), "session", value, 1, time.Now().UTC())
			return err
		})
	}
	if err := writeSecret("enc:v1:online"); err != nil {
		t.Fatal(err)
	}
	var remoteValue, mirrorValue string
	if err := remote.QueryRowContext(ctx, `SELECT value FROM srv_app_secrets WHERE name='session'`).Scan(&remoteValue); err != nil {
		t.Fatal(err)
	}
	if err := store.mirrorDB.QueryRowContext(ctx, `SELECT value FROM srv_app_secrets WHERE name='session'`).Scan(&mirrorValue); err != nil {
		t.Fatal(err)
	}
	if remoteValue != "enc:v1:online" || mirrorValue != remoteValue {
		t.Fatalf("online remote/mirror values = %q/%q", remoteValue, mirrorValue)
	}
	directOnlineTx, err := store.beginWrite(ctx, ServerOwner)
	if err != nil {
		t.Fatalf("begin direct online transaction: %v", err)
	}
	if _, err := directOnlineTx.ExecContext(ctx, store.Bind(`INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, ?, ?)`), "direct", "enc:v1:direct-online", 1, time.Now().UTC()); err != nil {
		_ = directOnlineTx.Rollback()
		t.Fatalf("write through direct online transaction: %v", err)
	}
	if err := directOnlineTx.Commit(); err != nil {
		t.Fatalf("commit direct online transaction: %v", err)
	}
	if err := remote.QueryRowContext(ctx, `SELECT value FROM srv_app_secrets WHERE name='direct'`).Scan(&remoteValue); err != nil {
		t.Fatal(err)
	}
	if err := store.mirrorDB.QueryRowContext(ctx, `SELECT value FROM srv_app_secrets WHERE name='direct'`).Scan(&mirrorValue); err != nil {
		t.Fatal(err)
	}
	if remoteValue != "enc:v1:direct-online" || mirrorValue != remoteValue {
		t.Fatalf("direct online remote/mirror values = %q/%q", remoteValue, mirrorValue)
	}
	var journalCount int
	if err := store.mirrorDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&journalCount); err != nil {
		t.Fatal(err)
	}
	if journalCount != 0 {
		t.Fatalf("online write journal count = %d, want 0", journalCount)
	}
	if err := remote.Close(); err != nil {
		t.Fatal(err)
	}
	if err := writeSecret("enc:v1:offline"); err != nil {
		t.Fatal(err)
	}
	if !store.IsDegraded() || store.serverRead() != store.mirrorDB {
		t.Fatal("offline write did not switch the store to degraded mirror mode")
	}
	if err := store.mirrorDB.QueryRowContext(ctx, `SELECT value FROM srv_app_secrets WHERE name='session'`).Scan(&mirrorValue); err != nil {
		t.Fatal(err)
	}
	if mirrorValue != "enc:v1:offline" {
		t.Fatalf("offline mirrored value = %q", mirrorValue)
	}
	if err := store.mirrorDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&journalCount); err != nil {
		t.Fatal(err)
	}
	if journalCount != 1 {
		t.Fatalf("offline write journal count = %d, want 1", journalCount)
	}
	directTx, err := store.beginWrite(ctx, ServerOwner)
	if err != nil {
		t.Fatalf("begin direct degraded transaction: %v", err)
	}
	if _, err := directTx.ExecContext(ctx, store.Bind(`UPDATE app_secrets SET value = ?, version = version + 1, updated_at = ? WHERE name = ?`), "enc:v1:direct", time.Now().UTC(), "session"); err != nil {
		_ = directTx.Rollback()
		t.Fatalf("write through direct degraded transaction: %v", err)
	}
	if err := directTx.Commit(); err != nil {
		t.Fatalf("commit direct degraded transaction: %v", err)
	}
	if err := store.mirrorDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&journalCount); err != nil {
		t.Fatal(err)
	}
	if journalCount != 2 {
		t.Fatalf("direct offline write journal count = %d, want 2", journalCount)
	}
	store.setMirrorSyncing(true)
	if err := store.Write(ctx, ServerOwner, func(context.Context, WriteTx) error { return nil }); !errors.Is(err, ErrDatabaseSync) {
		t.Fatalf("write during mirror recovery = %v, want ErrDatabaseSync", err)
	}
	if _, err := store.beginWrite(ctx, ServerOwner); !errors.Is(err, ErrDatabaseSync) {
		t.Fatalf("direct write during mirror recovery = %v, want ErrDatabaseSync", err)
	}
	store.setMirrorSyncing(false)
}
