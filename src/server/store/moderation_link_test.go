package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestModerationLinkIsStoredAsHashAndCanBeConsumedOnce(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	now := time.Now().UTC()
	link := ModerationLink{QueueID: "queue-1", GroupID: "group-1", UserID: "user-1", Decision: "approved", Expires: now.Add(time.Hour)}
	if err := database.CreateModerationLink(ctx, "sha256-token-hash", link); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := database.serverRead().QueryRowContext(ctx, database.Bind(`SELECT token_hash FROM moderation_link_tokens WHERE queue_id = ?`), link.QueueID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != "sha256-token-hash" {
		t.Fatalf("stored token hash = %q", stored)
	}
	got, err := database.ConsumeModerationLink(ctx, stored, now)
	if err != nil || got.QueueID != link.QueueID || got.GroupID != link.GroupID || got.UserID != link.UserID || got.Decision != link.Decision {
		t.Fatalf("consumed link = %+v, %v", got, err)
	}
	if _, err := database.ConsumeModerationLink(ctx, stored, now); !errors.Is(err, ErrModerationLinkInvalid) {
		t.Fatalf("replayed moderation link error = %v", err)
	}
}

func TestModerationLinkRejectsExpiredAndInvalidValues(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	now := time.Now().UTC()
	if err := database.CreateModerationLink(ctx, "expired-hash", ModerationLink{QueueID: "queue-expired", GroupID: "group-1", UserID: "user-1", Decision: "rejected", Expires: now.Add(-time.Minute)}); err == nil {
		t.Fatal("expired moderation link was created")
	}
	if _, err := database.ConsumeModerationLink(ctx, "missing-hash", now); !errors.Is(err, ErrModerationLinkInvalid) {
		t.Fatalf("missing moderation link error = %v", err)
	}
}
