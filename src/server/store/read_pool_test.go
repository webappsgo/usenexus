package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestCombinedReadDoesNotExhaustReadPool(t *testing.T) {
	database, err := Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})

	if got := database.Stats(ServerOwner).MaxOpenConnections; got < 2 {
		t.Fatalf("SQLite read pool max open connections = %d, want at least 2", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := database.Read(ctx, ServerOwner, func(ctx context.Context, queryer ReadOnlyDatabase) error {
		var one int
		return queryer.QueryRowContext(ctx, "SELECT 1").Scan(&one)
	}); err != nil {
		t.Fatalf("read with combined connection pinned: %v", err)
	}
}
