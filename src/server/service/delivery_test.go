package service

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/server/store"
)

type deliveryTestSender struct {
	messages []EmailMessage
	err      error
}

func TestFormatOutboundArticleAppliesGroupMailSettings(t *testing.T) {
	delivery := store.OutboundDelivery{
		To: "subscriber@example.test", GroupName: "comp.announce", Subject: "Original subject", ReplyTo: "list@example.test",
		HeaderPrefix: "[announce] ", FooterText: "List footer",
		Article: "From: sender@example.test\r\nReply-To: original@example.test\r\nSubject: Original subject\r\n\r\nArticle body\r\n",
	}
	message, err := formatOutboundArticle(delivery, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	if message.To != delivery.To || message.Subject != "[announce] Original subject" || message.ReplyTo != delivery.ReplyTo || message.Text != "Article body\n\nList footer" {
		t.Fatalf("formatted message = %+v", message)
	}
	message.Headers = mailingListHeaders(delivery.GroupName, "example.test", "https://news.example.test", delivery.ReplyTo, "")
	for key, expected := range map[string]string{
		"List-Id":      "<comp.announce.example.test>",
		"List-Post":    "<mailto:list+comp.announce@example.test>",
		"List-Archive": "<https://news.example.test/groups/comp.announce/articles>",
	} {
		if message.Headers[key] != expected {
			t.Errorf("%s = %q; want %q", key, message.Headers[key], expected)
		}
	}
	if !strings.Contains(message.Headers["List-Unsubscribe"], "body=UNSUBSCRIBE+comp.announce") || !strings.Contains(message.Headers["List-Subscribe"], "body=SUBSCRIBE+comp.announce") {
		t.Fatalf("mailing-list command headers do not include their commands: %+v", message.Headers)
	}
	oneClick := mailingListHeaders(delivery.GroupName, "example.test", "https://news.example.test", delivery.ReplyTo, "https://news.example.test/users/unsubscribe/token")
	if !strings.Contains(oneClick["List-Unsubscribe"], "<https://news.example.test/users/unsubscribe/token>") || oneClick["List-Unsubscribe-Post"] != "List-Unsubscribe=One-Click" {
		t.Fatalf("one-click unsubscribe headers = %+v", oneClick)
	}
	for _, invalid := range []string{"http://news.example.test/users/unsubscribe/token", "https://user@news.example.test/users/unsubscribe/token", "https://news.example.test/users/unsubscribe/token?next=/"} {
		headers := mailingListHeaders(delivery.GroupName, "example.test", "https://news.example.test", delivery.ReplyTo, invalid)
		if _, ok := headers["List-Unsubscribe-Post"]; ok {
			t.Errorf("invalid one-click URL %q emitted the POST header", invalid)
		}
	}
	delivery.ReplyTo = "original"
	message, err = formatOutboundArticle(delivery, "example.test")
	if err != nil || message.ReplyTo != "original@example.test" {
		t.Fatalf("original reply-to = %q, %v", message.ReplyTo, err)
	}
	delivery.ReplyTo = "list"
	message, err = formatOutboundArticle(delivery, "lists.example.test")
	if err != nil || message.ReplyTo != "list+"+delivery.GroupName+"@lists.example.test" {
		t.Fatalf("list reply-to = %q, %v", message.ReplyTo, err)
	}
}

func (s *deliveryTestSender) Send(_ context.Context, message EmailMessage) error {
	if s.err != nil {
		return s.err
	}
	s.messages = append(s.messages, message)
	return nil
}

func TestArticleFanoutQueuesDurableRetries(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.delivery", Description: "Delivery test", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"}); err != nil {
		t.Fatal(err)
	}
	group, err := database.GroupByName(ctx, "comp.delivery")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "delivery-reader", Email: "reader@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "delivery-reader")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, confirmed) VALUES (?, ?, ?, 'realtime', 1)`), "subscription-1", user.ID, group.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	articles := ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	article := []byte("From: poster@example.test\r\nSubject: Queue test\r\nMessage-ID: <delivery@example.test>\r\nNewsgroups: comp.delivery\r\n\r\narticle body\r\n")
	if _, err := articles.Ingest(ctx, article, "nntp"); err != nil {
		t.Fatal(err)
	}
	if _, err := articles.Ingest(ctx, article, "nntp"); err != nil {
		t.Fatal(err)
	}
	if count, err := database.OutboundDeliveryCount(ctx); err != nil || count != 1 {
		t.Fatalf("queued deliveries = %d, %v; duplicate ingest must not enqueue again", count, err)
	}
	sender := &deliveryTestSender{err: errors.New("temporary SMTP failure")}
	worker := OutboundDeliveryWorker{Store: database, Sender: sender, FQDN: "example.test", PublicOrigin: "https://lists.example.test", OneClickUnsubscribeURL: func(_ context.Context, userID, groupID string) (string, bool) {
		if userID != user.ID || groupID != group.ID {
			t.Fatalf("one-click callback received user=%q group=%q", userID, groupID)
		}
		return "https://lists.example.test/users/unsubscribe/token", true
	}}
	if processed, err := worker.DeliverBatch(ctx, 1); err != nil || processed != 1 {
		t.Fatalf("failed delivery batch = %d, %v", processed, err)
	}
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `UPDATE outbound_deliveries SET next_attempt_at = CURRENT_TIMESTAMP`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	sender.err = nil
	if processed, err := worker.DeliverBatch(ctx, 1); err != nil || processed != 1 {
		t.Fatalf("retry delivery batch = %d, %v", processed, err)
	}
	if len(sender.messages) != 1 || sender.messages[0].To != user.Email || sender.messages[0].Subject != "Queue test" || sender.messages[0].Text != "article body" {
		t.Fatalf("delivered email = %+v", sender.messages)
	}
	if sender.messages[0].Headers["List-Unsubscribe-Post"] != "List-Unsubscribe=One-Click" {
		t.Fatalf("delivered message lacks RFC 8058 headers: %+v", sender.messages[0].Headers)
	}
	if count, err := database.OutboundDeliveryCount(ctx); err != nil || count != 0 {
		t.Fatalf("remaining queued deliveries = %d, %v", count, err)
	}
}

func TestOutboundDeliveryWorkerValidatesDependenciesAndEmptyQueue(t *testing.T) {
	ctx := context.Background()
	if processed, err := (&OutboundDeliveryWorker{}).DeliverBatch(ctx, 1); err == nil || processed != 0 {
		t.Fatalf("delivery without dependencies = %d, %v", processed, err)
	}
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	worker := OutboundDeliveryWorker{Store: database, Sender: &deliveryTestSender{}}
	if processed, err := worker.DeliverBatch(ctx, 0); err != nil || processed != 0 {
		t.Fatalf("empty delivery batch with defaulted limit = %d, %v", processed, err)
	}
}

func TestCrosspostDeliverySurvivesUnsubscribeAndGroupRemoval(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	for _, name := range []string{"comp.cross.one", "comp.cross.two"} {
		if err := database.CreateGroup(ctx, store.Group{Name: name, Visibility: "public", Posting: "open", NonMemberPolicy: "accept"}); err != nil {
			t.Fatal(err)
		}
	}
	firstGroup, err := database.GroupByName(ctx, "comp.cross.one")
	if err != nil {
		t.Fatal(err)
	}
	secondGroup, err := database.GroupByName(ctx, "comp.cross.two")
	if err != nil {
		t.Fatal(err)
	}
	for _, username := range []string{"cross-unsub", "cross-delete"} {
		if err := database.CreateUser(ctx, store.User{Username: username, Email: username + "@example.test", PasswordHash: "unused", Verified: true}); err != nil {
			t.Fatal(err)
		}
		user, err := database.UserByUsername(ctx, username)
		if err != nil {
			t.Fatal(err)
		}
		for _, group := range []store.Group{firstGroup, secondGroup} {
			if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
				_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, confirmed) VALUES (?, ?, ?, 'realtime', 1)`), username+group.ID, user.ID, group.ID)
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	articles := ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	for _, messageID := range []string{"cross-unsubscribe@example.test", "cross-delete@example.test"} {
		article := []byte("From: poster@example.test\r\nSubject: Cross-post delivery\r\nMessage-ID: <" + messageID + ">\r\nNewsgroups: comp.cross.one,comp.cross.two\r\n\r\narticle body\r\n")
		if _, err := articles.Ingest(ctx, article, "nntp"); err != nil {
			t.Fatal(err)
		}
	}
	unsubscribed, err := database.UserByUsername(ctx, "cross-unsub")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.DeleteSubscription(ctx, unsubscribed.ID, firstGroup.ID); err != nil {
		t.Fatal(err)
	}
	if err := database.DeleteGroup(ctx, firstGroup.Name); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		delivery, err := database.NextOutboundDelivery(ctx)
		if err != nil || delivery.GroupName != secondGroup.Name {
			t.Fatalf("cross-post delivery was lost when its original group was removed: %+v, %v", delivery, err)
		}
		if err := database.CompleteOutboundDelivery(ctx, delivery.ID); err != nil {
			t.Fatal(err)
		}
	}
	if count, err := database.OutboundDeliveryCount(ctx); err != nil || count != 0 {
		t.Fatalf("remaining cross-post deliveries = %d, %v", count, err)
	}
}
