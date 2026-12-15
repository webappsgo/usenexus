package store

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExpireGroupArticlesHonorsPerGroupRetentionAndRemovesOrphans(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	spool := filepath.Join(root, "spool")
	database, err := Open(ctx, "sqlite", "", filepath.Join(root, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateGroup(ctx, Group{Name: "expire.retained", Visibility: "public", RetentionDays: 1}); err != nil {
		t.Fatal(err)
	}
	retained, err := database.GroupByName(ctx, "expire.retained")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateGroup(ctx, Group{Name: "expire.indefinite", Visibility: "public", RetentionDays: 0}); err != nil {
		t.Fatal(err)
	}
	indefinite, err := database.GroupByName(ctx, "expire.indefinite")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, User{Username: "expiry-reader", Email: "expiry-reader@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	reader, err := database.UserByUsername(ctx, "expiry-reader")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	old := now.Add(-48 * time.Hour)
	fresh := now.Add(-12 * time.Hour)
	articles := []struct {
		id      string
		created time.Time
		groups  []Group
	}{
		{id: "<expired@example.test>", created: old, groups: []Group{retained}},
		{id: "<shared@example.test>", created: old, groups: []Group{retained, indefinite}},
		{id: "<fresh@example.test>", created: fresh, groups: []Group{retained}},
		{id: "<indefinite@example.test>", created: old, groups: []Group{indefinite}},
	}
	paths := make(map[string]string, len(articles))
	for index, article := range articles {
		digest := fmt.Sprintf("%x", sha256.Sum256([]byte(article.id)))
		bodyPath := filepath.Join(spool, digest[:2], digest[2:4], digest)
		if err := os.MkdirAll(filepath.Dir(bodyPath), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(bodyPath, []byte(article.id), 0600); err != nil {
			t.Fatal(err)
		}
		paths[article.id] = bodyPath
		if _, err := database.serverWriteDB.ExecContext(ctx, database.Bind(`INSERT INTO articles (message_id, body_path, origin, state, created_at) VALUES (?, ?, 'test', 'active', ?)`), article.id, bodyPath, article.created); err != nil {
			t.Fatal(err)
		}
		switch index {
		case 0:
			if _, err := database.serverWriteDB.ExecContext(ctx, database.Bind(`INSERT INTO article_message_ids (message_id) VALUES (?)`), article.id); err != nil {
				t.Fatal(err)
			}
			if _, err := database.usersWriteDB.ExecContext(ctx, database.Bind(`INSERT INTO outbound_deliveries (id, message_id, group_id, user_id) VALUES (?, ?, ?, ?)`), "delivery", article.id, retained.ID, "user"); err != nil {
				t.Fatal(err)
			}
			if _, err := database.usersWriteDB.ExecContext(ctx, database.Bind(`INSERT INTO digest_queue (id, message_id, group_id, user_id) VALUES (?, ?, ?, ?)`), "digest", article.id, retained.ID, "user"); err != nil {
				t.Fatal(err)
			}
		case 1:
			if _, err := database.usersWriteDB.ExecContext(ctx, database.Bind(`INSERT INTO outbound_deliveries (id, message_id, group_id, user_id) VALUES (?, ?, ?, ?)`), "shared-delivery", article.id, retained.ID, "shared-user"); err != nil {
				t.Fatal(err)
			}
			for id, group := range map[string]Group{"shared-digest-expired": retained, "shared-digest-retained": indefinite} {
				if _, err := database.usersWriteDB.ExecContext(ctx, database.Bind(`INSERT INTO digest_queue (id, message_id, group_id, user_id) VALUES (?, ?, ?, ?)`), id, article.id, group.ID, "shared-user"); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := database.usersWriteDB.ExecContext(ctx, database.Bind(`INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, confirmed) VALUES (?, ?, ?, 'realtime', 1)`), "shared-subscription", reader.ID, retained.ID); err != nil {
				t.Fatal(err)
			}
		}
		for groupIndex, group := range article.groups {
			if _, err := database.serverWriteDB.ExecContext(ctx, database.Bind(`INSERT INTO group_articles (group_id, message_id, article_number) VALUES (?, ?, ?)`), group.ID, article.id, index*2+groupIndex+1); err != nil {
				t.Fatal(err)
			}
			if _, err := database.serverWriteDB.ExecContext(ctx, database.Bind(`INSERT INTO article_delivery_fanout (message_id, group_id) VALUES (?, ?)`), article.id, group.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	pendingFanout, err := database.PendingArticleFanout(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	var staleFanout ArticleFanout
	for _, item := range pendingFanout {
		if item.MessageID == "<shared@example.test>" && item.GroupID == retained.ID {
			staleFanout = item
			break
		}
	}
	if staleFanout.MessageID == "" {
		t.Fatal("test did not create fanout for the soon-to-expire group membership")
	}
	count, err := database.ExpireGroupArticles(ctx, spool, now)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("expired article count = %d, want 1", count)
	}
	assertRowCount := func(query string, args ...any) int {
		t.Helper()
		var count int
		if err := database.serverReadDB.QueryRowContext(ctx, database.Bind(query), args...).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	if got := assertRowCount(`SELECT COUNT(*) FROM articles WHERE message_id = ?`, "<expired@example.test>"); got != 0 {
		t.Fatalf("expired article rows = %d", got)
	}
	if _, err := os.Stat(paths["<expired@example.test>"]); !os.IsNotExist(err) {
		t.Fatalf("expired article spool still exists: %v", err)
	}
	if got := assertRowCount(`SELECT COUNT(*) FROM article_message_ids WHERE message_id = ?`, "<expired@example.test>"); got != 1 {
		t.Fatalf("expired Message-ID deduplication rows = %d, want 1", got)
	}
	if got := assertRowCount(`SELECT COUNT(*) FROM group_articles WHERE group_id = ? AND message_id = ?`, retained.ID, "<shared@example.test>"); got != 0 {
		t.Fatalf("expired shared-group membership rows = %d", got)
	}
	if got := assertRowCount(`SELECT COUNT(*) FROM group_articles WHERE group_id = ? AND message_id = ?`, indefinite.ID, "<shared@example.test>"); got != 1 {
		t.Fatalf("indefinite shared-group membership rows = %d", got)
	}
	if got := assertRowCount(`SELECT COUNT(*) FROM article_delivery_fanout WHERE group_id = ? AND message_id = ?`, retained.ID, "<shared@example.test>"); got != 0 {
		t.Fatalf("expired shared-group fanout rows = %d", got)
	}
	if got := assertRowCount(`SELECT COUNT(*) FROM article_delivery_fanout WHERE group_id = ? AND message_id = ?`, indefinite.ID, "<shared@example.test>"); got != 1 {
		t.Fatalf("retained shared-group fanout rows = %d", got)
	}
	if err := database.FanoutArticle(ctx, staleFanout); err != nil {
		t.Fatalf("stale expired-group fanout returned an error: %v", err)
	}
	for _, id := range []string{"<shared@example.test>", "<fresh@example.test>", "<indefinite@example.test>"} {
		if got := assertRowCount(`SELECT COUNT(*) FROM articles WHERE message_id = ?`, id); got != 1 {
			t.Fatalf("retained article %s rows = %d", id, got)
		}
		if _, err := os.Stat(paths[id]); err != nil {
			t.Fatalf("retained article %s spool missing: %v", id, err)
		}
	}
	for _, table := range []string{"outbound_deliveries", "digest_queue"} {
		var count int
		if err := database.usersReadDB.QueryRowContext(ctx, database.Bind(`SELECT COUNT(*) FROM `+table+` WHERE message_id = ?`), "<expired@example.test>").Scan(&count); err != nil || count != 0 {
			t.Fatalf("expired article %s rows = %d, %v", table, count, err)
		}
	}
	for _, table := range []string{"outbound_deliveries", "digest_queue"} {
		var count int
		if err := database.usersReadDB.QueryRowContext(ctx, database.Bind(`SELECT COUNT(*) FROM `+table+` WHERE message_id = ? AND group_id = ?`), "<shared@example.test>", retained.ID).Scan(&count); err != nil || count != 0 {
			t.Fatalf("expired shared-group %s rows = %d, %v", table, count, err)
		}
	}
	var retainedDigests int
	if err := database.usersReadDB.QueryRowContext(ctx, database.Bind(`SELECT COUNT(*) FROM digest_queue WHERE message_id = ? AND group_id = ?`), "<shared@example.test>", indefinite.ID).Scan(&retainedDigests); err != nil || retainedDigests != 1 {
		t.Fatalf("indefinite shared-group digest rows = %d, %v", retainedDigests, err)
	}
}
