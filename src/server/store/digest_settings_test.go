package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func TestGroupDigestSettingsLifecycleAndDefaults(t *testing.T) {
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
	if err := database.CreateGroup(ctx, Group{Name: "comp.digest", Visibility: "public", Posting: "open"}); err != nil {
		t.Fatal(err)
	}
	group, err := database.GroupByName(ctx, "comp.digest")
	if err != nil {
		t.Fatal(err)
	}
	defaults, err := database.GroupDigestSettings(ctx, group.ID)
	if err != nil || defaults != DefaultDigestSettings() {
		t.Fatalf("digest defaults = %+v, %v", defaults, err)
	}
	settings := DigestSettings{Window: "threshold", CountThreshold: 25, SizeThreshold: 1 << 20}
	if err := database.SaveGroupDigestSettings(ctx, group.ID, settings); err != nil {
		t.Fatal(err)
	}
	loaded, err := database.GroupDigestSettings(ctx, group.ID)
	if err != nil || loaded != settings {
		t.Fatalf("digest settings = %+v, %v", loaded, err)
	}
	if _, err := database.ListGroups(ctx); err != nil {
		t.Fatal(err)
	}
	if err := database.SaveGroupDigestSettings(ctx, group.ID, DigestSettings{Window: "threshold"}); err == nil {
		t.Fatal("empty threshold settings were accepted")
	}
	if err := database.SaveGroupDigestSettings(ctx, "missing", DigestSettings{Window: "weekly"}); err != sql.ErrNoRows {
		t.Fatalf("settings for a missing group error = %v, want sql.ErrNoRows", err)
	}
	if err := database.DeleteGroup(ctx, group.Name); err != nil {
		t.Fatal(err)
	}
}

func TestSaveGroupDigestSettingsRejectsInvalidBounds(t *testing.T) {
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
	if err := database.CreateGroup(ctx, Group{Name: "comp.digest.invalid", Visibility: "public", Posting: "open"}); err != nil {
		t.Fatal(err)
	}
	group, err := database.GroupByName(ctx, "comp.digest.invalid")
	if err != nil {
		t.Fatal(err)
	}
	for _, settings := range []DigestSettings{
		{Window: "monthly"},
		{Window: "threshold", CountThreshold: -1},
		{Window: "threshold", CountThreshold: 10001},
		{Window: "threshold", SizeThreshold: -1},
		{Window: "threshold"},
	} {
		if err := database.SaveGroupDigestSettings(ctx, group.ID, settings); err == nil {
			t.Errorf("invalid digest settings were accepted: %+v", settings)
		}
	}
	if err := database.SaveGroupDigestSettings(ctx, "", DigestSettings{Window: "weekly"}); err == nil {
		t.Fatal("empty group ID was accepted")
	}
}

func TestDigestThresholdSkipsMissingArticlesAndReportsMissingFiles(t *testing.T) {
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
	if err := database.CreateGroup(ctx, Group{Name: "comp.digest.files", Visibility: "public", Posting: "open"}); err != nil {
		t.Fatal(err)
	}
	group, err := database.GroupByName(ctx, "comp.digest.files")
	if err != nil {
		t.Fatal(err)
	}
	insertQueueItem := func(messageID string) {
		t.Helper()
		if err := database.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
			_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO digest_queue (id, message_id, group_id, user_id) VALUES (?, ?, ?, ?)`), "digest-"+messageID, messageID, group.ID, "missing-user")
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	settings := DigestSettings{Window: "threshold", SizeThreshold: 1}
	insertQueueItem("missing-article")
	due, err := database.digestThresholdReached(ctx, "missing-user", group.ID, settings)
	if err != nil || due {
		t.Fatalf("threshold with missing article = %t, %v; want false", due, err)
	}
	if err := database.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO articles (message_id, body_path, origin) VALUES (?, ?, ?)`), "missing-file", filepath.Join(t.TempDir(), "not-created"), "test")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	insertQueueItem("missing-file")
	if _, err := database.digestThresholdReached(ctx, "missing-user", group.ID, settings); err == nil {
		t.Fatal("missing article file did not fail threshold size evaluation")
	}
}
