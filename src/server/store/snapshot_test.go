package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestSnapshotSQLiteUsesConsistentDatabaseSnapshot(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	data, err := Open(ctx, "sqlite", "", filepath.Join(directory, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := data.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := data.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO groups (name, description, visibility, posting_policy) VALUES ('snapshot-group', 'snapshot', 'public', 'open')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	privateDir := filepath.Join(directory, "private")
	if err := os.Mkdir(privateDir, 0700); err != nil {
		t.Fatal(err)
	}
	snapshotPath := filepath.Join(privateDir, "server.db")
	if err := data.SnapshotSQLite(ctx, ServerOwner, snapshotPath); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("snapshot permissions = %04o, want 0600", info.Mode().Perm())
	}
	snapshot, err := sql.Open("sqlite", snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snapshot.Close(); err != nil {
			t.Errorf("close SQLite snapshot: %v", err)
		}
	})
	var groupCount int
	if err := snapshot.QueryRowContext(ctx, `SELECT COUNT(*) FROM groups WHERE name = 'snapshot-group'`).Scan(&groupCount); err != nil {
		t.Fatal(err)
	}
	if groupCount != 1 {
		t.Fatalf("snapshot group count = %d, want 1", groupCount)
	}
	if err := data.SnapshotSQLite(ctx, ServerOwner, snapshotPath); err == nil {
		t.Fatal("snapshot unexpectedly overwrote an existing destination")
	}
}
