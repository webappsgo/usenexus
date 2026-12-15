package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestUpdateCheckStateUpsertAndRead(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close update state store: %v", err)
		}
	})
	if _, found, err := db.ReadUpdateCheckState(ctx); err != nil || found {
		t.Fatalf("initial update check state = found %t, error %v", found, err)
	}
	first := UpdateCheckState{Channel: "stable", CurrentVersion: "v1.0.0", LatestVersion: "v1.1.0", Available: true, CheckedAt: time.Unix(1700000000, 0)}
	if err := db.SaveUpdateCheckState(ctx, first); err != nil {
		t.Fatal(err)
	}
	first.CheckedAt = first.CheckedAt.UTC()
	if got, found, err := db.ReadUpdateCheckState(ctx); err != nil || !found || got != first {
		t.Fatalf("stored update state = %+v, found %t, error %v; want %+v", got, found, err, first)
	}
	second := UpdateCheckState{Channel: "beta", CurrentVersion: "v1.0.0", LatestVersion: "v1.0.1-beta", Available: true, CheckedAt: time.Unix(1700001000, 0)}
	if err := db.SaveUpdateCheckState(ctx, second); err != nil {
		t.Fatal(err)
	}
	second.CheckedAt = second.CheckedAt.UTC()
	if got, found, err := db.ReadUpdateCheckState(ctx); err != nil || !found || got != second {
		t.Fatalf("updated state = %+v, found %t, error %v; want %+v", got, found, err, second)
	}
}

func TestSaveUpdateCheckStateRequiresCompleteResult(t *testing.T) {
	db, err := Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Errorf("close update state store: %v", err)
		}
	})
	if err := db.SaveUpdateCheckState(context.Background(), UpdateCheckState{Channel: "stable"}); err == nil {
		t.Fatal("incomplete update state was accepted")
	}
}
