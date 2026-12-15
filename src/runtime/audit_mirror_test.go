package runtime

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestMigrateLegacyAuditMirrorPreservesAuditIDsExactlyOnce(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "mirror.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := ensureAuditMirrorSchema(context.Background(), database, "sqlite"); err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 11, 25, 10, 30, 0, 0, time.UTC)
	legacy := audit.Entry{ID: "audit_01HABC", Time: created.Format(time.RFC3339Nano), Event: "user.login", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "user", ID: "user-1"}, Result: "success", Details: map[string]any{"method": "password"}}
	encoded, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Write(context.Background(), store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO audit_logs (id, actor_id, event, resource_type, resource_id, details, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`, legacy.ID, legacy.Actor.ID, legacy.Event, legacy.Category, "", string(encoded), created)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := AdoptLegacyAuditMirror(context.Background(), database); err != nil {
		t.Fatal(err)
	}
	if err := migrateLegacyAuditMirror(context.Background(), database); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := database.Read(context.Background(), store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log`).Scan(&count)
	}); err != nil || count != 1 {
		t.Fatalf("migrated row count = %d, err=%v", count, err)
	}
	var details string
	if err := database.Read(context.Background(), store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, `SELECT details FROM audit_log`).Scan(&details)
	}); err != nil {
		t.Fatal(err)
	}
	var migrated audit.Entry
	if err := json.Unmarshal([]byte(details), &migrated); err != nil {
		t.Fatal(err)
	}
	if migrated.ID != legacy.ID || migrated.Details["audit_id"] != legacy.ID {
		t.Fatalf("migrated identifiers = %q / %#v", migrated.ID, migrated.Details["audit_id"])
	}
}

func TestAuditMirrorSchemaCanBeRecreatedAfterDrop(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "mirror.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := ensureAuditMirrorSchema(context.Background(), database, "sqlite"); err != nil {
		t.Fatal(err)
	}
	if err := database.Write(context.Background(), store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `DROP TABLE audit_log`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := ensureAuditMirrorSchema(context.Background(), database, "sqlite"); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := database.Read(context.Background(), store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log`).Scan(&count)
	}); err != nil || count != 0 {
		t.Fatalf("recreated audit mirror rows = %d, err=%v", count, err)
	}
}
