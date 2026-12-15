package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAnnouncementFanoutRequiresAuthenticatedModeratorIdentity(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	if err := database.CreateGroup(ctx, Group{Name: "comp.announcement", Visibility: "public", Posting: "open"}); err != nil {
		t.Fatal(err)
	}
	group, err := database.GroupByName(ctx, "comp.announcement")
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range []User{
		{Username: "announcement-mod", Email: "mod@example.test", PasswordHash: "unused", Verified: true},
		{Username: "announcement-reader", Email: "reader@example.test", PasswordHash: "unused", Verified: true},
		{Username: "announcement-regular", Email: "regular@example.test", PasswordHash: "unused", Verified: true},
	} {
		if err := database.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
	}
	moderator, err := database.UserByUsername(ctx, "announcement-mod")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := database.UserByUsername(ctx, "announcement-reader")
	if err != nil {
		t.Fatal(err)
	}
	regular, err := database.UserByUsername(ctx, "announcement-regular")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SetGroupModerator(ctx, group.ID, moderator.ID, "admin-id", true); err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, confirmed) VALUES (?, ?, ?, 'announcement', 1)`), "announcement-subscription", reader.ID, group.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	articleNumber := int64(0)
	seedArticle := func(messageID, origin, authorUserID, sender string) {
		t.Helper()
		if err := database.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
			articleNumber++
			if _, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO articles (message_id, sender, body_path, origin, state, author_user_id) VALUES (?, ?, 'unused', ?, 'active', ?)`), messageID, sender, origin, authorUserID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO group_articles (group_id, message_id, article_number) VALUES (?, ?, ?)`), group.ID, messageID, articleNumber); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO article_delivery_fanout (message_id, group_id) VALUES (?, ?)`), messageID, group.ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := database.FanoutArticle(ctx, ArticleFanout{MessageID: messageID, GroupID: group.ID}); err != nil {
			t.Fatal(err)
		}
	}
	assertQueued := func(want int64) {
		t.Helper()
		count, err := database.OutboundDeliveryCount(ctx)
		if err != nil || count != want {
			t.Fatalf("announcement delivery queue count = %d, %v; want %d", count, err, want)
		}
	}

	seedArticle("<spoofed-mod@example.test>", "email", "", "mod@example.test")
	assertQueued(0)
	seedArticle("<unauthenticated-user@example.test>", "nntp", regular.ID, "mod@example.test")
	assertQueued(0)
	seedArticle("<peer-mod@example.test>", "peer", moderator.ID, "mod@example.test")
	assertQueued(0)
	seedArticle("<authenticated-mod@example.test>", "nntp", moderator.ID, "mod@example.test")
	assertQueued(1)
	delivery, err := database.NextOutboundDelivery(ctx)
	if err != nil || delivery.To != reader.Email || delivery.MessageID != "<authenticated-mod@example.test>" {
		t.Fatalf("moderator announcement delivery = %+v, %v", delivery, err)
	}
}

func TestFanoutQueuesRealtimeAndDigestIdempotently(t *testing.T) {
	ctx := context.Background()
	database := openPeerTestStore(t)
	if err := database.CreateGroup(ctx, Group{Name: "comp.delivery", Visibility: "public", Posting: "open"}); err != nil {
		t.Fatal(err)
	}
	group, err := database.GroupByName(ctx, "comp.delivery")
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range []User{
		{Username: "realtime-reader", Email: "realtime@example.test", PasswordHash: "unused", Verified: true},
		{Username: "digest-reader", Email: "digest@example.test", PasswordHash: "unused", Verified: true},
		{Username: "unconfirmed-reader", Email: "unconfirmed@example.test", PasswordHash: "unused", Verified: true},
	} {
		if err := database.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
	}
	realtime, err := database.UserByUsername(ctx, "realtime-reader")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := database.UserByUsername(ctx, "digest-reader")
	if err != nil {
		t.Fatal(err)
	}
	unconfirmed, err := database.UserByUsername(ctx, "unconfirmed-reader")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		for _, sub := range []struct {
			id, user, mode string
			confirmed      int
		}{
			{"realtime-sub", realtime.ID, "realtime", 1},
			{"digest-sub", digest.ID, "digest", 1},
			{"unconfirmed-sub", unconfirmed.ID, "realtime", 0},
		} {
			if _, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, confirmed) VALUES (?, ?, ?, ?, ?)`), sub.id, sub.user, group.ID, sub.mode, sub.confirmed); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	body := filepath.Join(t.TempDir(), "article")
	if err := os.WriteFile(body, []byte("digest body"), 0600); err != nil {
		t.Fatal(err)
	}
	messageID := "<fanout@example.test>"
	if err := database.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO articles (message_id, subject, sender, body_path, origin, state) VALUES (?, ?, ?, ?, ?, ?)`), messageID, "Digest subject", "author@example.test", body, "nntp", "active"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO group_articles (group_id, message_id, article_number) VALUES (?, ?, ?)`), group.ID, messageID, 1); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO article_delivery_fanout (message_id, group_id) VALUES (?, ?)`), messageID, group.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	item := ArticleFanout{MessageID: messageID, GroupID: group.ID}
	pending, err := database.PendingArticleFanout(ctx, 0)
	if err != nil || len(pending) != 1 || pending[0] != item {
		t.Fatalf("pending fanout = %+v, %v", pending, err)
	}
	if err := database.FanoutArticle(ctx, item); err != nil {
		t.Fatal(err)
	}
	if err := database.FanoutArticle(ctx, item); err != nil {
		t.Fatalf("repeated fanout: %v", err)
	}
	if count, err := database.OutboundDeliveryCount(ctx); err != nil || count != 1 {
		t.Fatalf("realtime deliveries = %d, %v; want one", count, err)
	}
	delivery, err := database.NextOutboundDelivery(ctx)
	if err != nil || delivery.To != realtime.Email || delivery.MessageID != messageID {
		t.Fatalf("realtime delivery = %+v, %v", delivery, err)
	}
	if _, err := database.NextDigestDelivery(ctx, time.Now().UTC(), time.Now().UTC().Add(-time.Hour), 10); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("daily digest before cutoff became due: %v", err)
	}
	if err := database.SaveGroupDigestSettings(ctx, group.ID, DigestSettings{Window: "daily"}); err != nil {
		t.Fatal(err)
	}
	digestDelivery, err := database.NextDigestDelivery(ctx, time.Now().UTC(), time.Now().UTC().Add(time.Minute), 10)
	if err != nil || digestDelivery.UserID != digest.ID || digestDelivery.To != digest.Email || len(digestDelivery.ItemIDs) != 1 || len(digestDelivery.Articles) != 1 || string(digestDelivery.Articles[0].Raw) != "digest body" {
		t.Fatalf("digest delivery = %+v, %v", digestDelivery, err)
	}
	if err := database.RetryDigestDelivery(ctx, digestDelivery.ItemIDs, time.Now().UTC().Add(time.Hour), "smtp unavailable"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.NextDigestDelivery(ctx, time.Now().UTC(), time.Now().UTC().Add(time.Minute), 10); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("future digest retry became due: %v", err)
	}
	if err := database.CompleteDigestDelivery(ctx, digestDelivery.ItemIDs); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteDigestDelivery(ctx, digestDelivery.ItemIDs); err != nil {
		t.Fatalf("repeated digest completion: %v", err)
	}
	pending, err = database.PendingArticleFanout(ctx, 10)
	if err != nil || len(pending) != 0 {
		t.Fatalf("fanout still pending after processing: %+v, %v", pending, err)
	}
	if err := database.RetryDigestDelivery(ctx, nil, time.Now(), "failure"); err == nil {
		t.Fatal("empty digest retry IDs were accepted")
	}
}
