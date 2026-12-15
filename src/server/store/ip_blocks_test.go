package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestIPBlockPersistenceAndExpiry(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	now := time.Now().UTC().Truncate(time.Second)
	expires := now.Add(time.Hour)
	block := IPBlock{IP: "192.0.2.0/24", CIDR: "192.0.2.0/24", Type: BlockTypePermanent, Reason: "manual", BlockedAt: now, ExpiresAt: &expires, OffenseCount: 2, BlockedBy: "operator"}
	if err := database.SaveIPBlock(ctx, block); err != nil {
		t.Fatal(err)
	}
	loaded, err := database.GetIPBlock(ctx, block.IP)
	if err != nil || loaded.IP != block.IP || loaded.Type != block.Type || loaded.OffenseCount != block.OffenseCount || loaded.ExpiresAt == nil || !loaded.ExpiresAt.Equal(expires) {
		t.Fatalf("loaded block = %+v, error = %v", loaded, err)
	}
	listed, err := database.ListIPBlocks(ctx, false)
	if err != nil || len(listed) != 1 {
		t.Fatalf("active blocks = %+v, error = %v", listed, err)
	}
	if _, err := database.PurgeExpiredIPBlocks(ctx); err != nil {
		t.Fatal(err)
	}
	removed, err := database.DeleteIPBlock(ctx, block.IP)
	if err != nil || !removed {
		t.Fatalf("delete result = %v, error = %v", removed, err)
	}
	released, err := database.GetIPBlock(ctx, block.IP)
	if err != nil || released.ReleasedAt == nil {
		t.Fatalf("released block history = %+v, error = %v", released, err)
	}
	active, err := database.ListIPBlocks(ctx, false)
	if err != nil || len(active) != 0 {
		t.Fatalf("active blocks after release = %+v, error = %v", active, err)
	}
}

func TestExpiredBlockPurgePreservesManuallyReleasedHistory(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test database: %v", err)
		}
	})
	now := time.Now().UTC().Truncate(time.Second)
	oldExpiry := now.Add(-time.Hour)
	oldRelease := now.Add(-time.Hour)
	for _, block := range []IPBlock{
		{IP: "192.0.2.1", Type: BlockTypeTemporary, Reason: "expired", BlockedAt: now.Add(-2 * time.Hour), ExpiresAt: &oldExpiry},
		{IP: "192.0.2.2", Type: BlockTypeTemporary, Reason: "manual release", BlockedAt: now.Add(-2 * time.Hour), ExpiresAt: &oldExpiry, ReleasedAt: &oldRelease},
	} {
		if err := database.SaveIPBlock(ctx, block); err != nil {
			t.Fatal(err)
		}
	}
	deleted, err := database.PurgeExpiredIPBlocks(ctx)
	if err != nil || deleted != 1 {
		t.Fatalf("purged expired blocks = %d, error = %v", deleted, err)
	}
	if _, err := database.GetIPBlock(ctx, "192.0.2.2"); err != nil {
		t.Fatalf("manual release history was purged: %v", err)
	}
}
