package service

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/store"
)

func TestDigestDeliveryWaitsForDailyWindowAndRetriesDurably(t *testing.T) {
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
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.digest", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", ReplyTo: "list", HeaderPrefix: "[Daily] ", FooterText: "List footer"}); err != nil {
		t.Fatal(err)
	}
	group, err := database.GroupByName(ctx, "comp.digest")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "digest-reader", Email: "digest@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "digest-reader")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, confirmed) VALUES (?, ?, ?, 'digest', 1)`), "digest-subscription", user.ID, group.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	article := []byte("From: Poster <poster@example.test>\r\nSubject: Digest article\r\nMessage-ID: <digest-article@example.test>\r\nNewsgroups: comp.digest\r\n\r\nArticle body\r\n")
	articles := ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	if _, err := articles.Ingest(ctx, article, "nntp"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ProcessArticleFanout(ctx, 10); err != nil {
		t.Fatal(err)
	}
	sender := &deliveryTestSender{}
	worker := OutboundDeliveryWorker{Store: database, Sender: sender, FQDN: "lists.example.test"}
	if processed, err := worker.DeliverDigestBatch(ctx, 10); err != nil || processed != 0 {
		t.Fatalf("digest sent before its daily window: processed=%d error=%v", processed, err)
	}
	old := time.Now().UTC().Add(-25 * time.Hour)
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`UPDATE digest_queue SET created_at = ?, next_attempt_at = ?`), old, old)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	sender.err = errors.New("temporary SMTP failure")
	if processed, err := worker.DeliverDigestBatch(ctx, 10); err != nil || processed != 1 {
		t.Fatalf("failed digest batch = %d, %v", processed, err)
	}
	var remaining int
	if err := database.Read(ctx, store.UsersOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, database.Bind(`SELECT COUNT(*) FROM digest_queue`)).Scan(&remaining)
	}); err != nil || remaining != 1 {
		t.Fatalf("queued digest after failure = %d, %v", remaining, err)
	}
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`UPDATE digest_queue SET next_attempt_at = ?`), old)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	sender.err = nil
	if processed, err := worker.DeliverDigestBatch(ctx, 10); err != nil || processed != 1 {
		t.Fatalf("retried digest batch = %d, %v", processed, err)
	}
	if len(sender.messages) != 1 || sender.messages[0].To != user.Email || !strings.Contains(sender.messages[0].Text, "Digest article") || len(sender.messages[0].Digest) != 1 || !bytes.Equal(sender.messages[0].Digest[0].Raw, article) {
		t.Fatalf("sent digest = %+v", sender.messages)
	}
	if sender.messages[0].Subject != "[Daily] comp.digest daily digest" || sender.messages[0].ReplyTo != "list+comp.digest@lists.example.test" || !strings.HasSuffix(sender.messages[0].Text, "List footer\n") || !strings.Contains(sender.messages[0].HTML, "List footer") {
		t.Fatalf("digest group email settings were not applied: %+v", sender.messages[0])
	}
	if err := database.Read(ctx, store.UsersOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, database.Bind(`SELECT COUNT(*) FROM digest_queue`)).Scan(&remaining)
	}); err != nil || remaining != 0 {
		t.Fatalf("queued digest after success = %d, %v", remaining, err)
	}
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO digest_queue (id, message_id, group_id, user_id, created_at, next_attempt_at) VALUES (?, ?, ?, ?, ?, ?)`), "missing-article-digest", "<missing-digest@example.test>", group.ID, user.ID, old, old)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if processed, err := worker.DeliverDigestBatch(ctx, 10); err != nil || processed != 1 || len(sender.messages) != 1 {
		t.Fatalf("digest with missing archived article = %d, messages=%d, error=%v", processed, len(sender.messages), err)
	}
	if processed, err := worker.DeliverDigestBatch(ctx, 10); err != nil || processed != 0 {
		t.Fatalf("empty digest batch = %d, %v", processed, err)
	}
	if err := database.RetryDigestDelivery(ctx, nil, time.Now(), "failure"); err == nil {
		t.Fatal("digest retry accepted an empty item list")
	}
	if err := database.CompleteDigestDelivery(ctx, nil); err != nil {
		t.Fatalf("complete empty digest batch: %v", err)
	}
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		if _, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO digest_queue (id, message_id, group_id, user_id) VALUES (?, ?, ?, ?)`), "inactive-digest", "<inactive@example.test>", group.ID, user.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, database.Bind(`UPDATE subscriptions SET delivery_mode = 'nomail' WHERE user_id = ? AND group_id = ?`), user.ID, group.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if removed, err := database.CleanupInactiveDigestQueue(ctx, 501); err != nil || removed != 1 {
		t.Fatalf("inactive digest cleanup = %d, %v", removed, err)
	}
}

func TestDigestWeeklyAndCountOrSizeThresholds(t *testing.T) {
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
	for _, name := range []string{"comp.weekly", "comp.count", "comp.size"} {
		if err := database.CreateGroup(ctx, store.Group{Name: name, Visibility: "public", Posting: "open", NonMemberPolicy: "accept"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.CreateUser(ctx, store.User{Username: "window-reader", Email: "window@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "window-reader")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"comp.weekly", "comp.count", "comp.size"} {
		group, err := database.GroupByName(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
			_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, confirmed) VALUES (?, ?, ?, 'digest', 1)`), "sub-"+name, user.ID, group.ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	weekly, _ := database.GroupByName(ctx, "comp.weekly")
	countGroup, _ := database.GroupByName(ctx, "comp.count")
	sizeGroup, _ := database.GroupByName(ctx, "comp.size")
	if err := database.SaveGroupDigestSettings(ctx, weekly.ID, store.DigestSettings{Window: "weekly"}); err != nil {
		t.Fatal(err)
	}
	if err := database.SaveGroupDigestSettings(ctx, countGroup.ID, store.DigestSettings{Window: "threshold", CountThreshold: 2}); err != nil {
		t.Fatal(err)
	}
	if err := database.SaveGroupDigestSettings(ctx, sizeGroup.ID, store.DigestSettings{Window: "threshold", SizeThreshold: 1}); err != nil {
		t.Fatal(err)
	}
	articles := ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	post := func(group, messageID string) {
		t.Helper()
		raw := []byte("From: Poster <poster@example.test>\r\nSubject: " + group + "\r\nMessage-ID: <" + messageID + "@example.test>\r\nNewsgroups: " + group + "\r\n\r\nBody\r\n")
		if _, err := articles.Ingest(ctx, raw, "nntp"); err != nil {
			t.Fatal(err)
		}
		if _, err := database.ProcessArticleFanout(ctx, 10); err != nil {
			t.Fatal(err)
		}
	}
	post("comp.weekly", "weekly-one")
	weekQueue := time.Now().UTC().Add(-48 * time.Hour)
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`UPDATE digest_queue SET created_at = ?, next_attempt_at = ? WHERE group_id = ?`), weekQueue, weekQueue, weekly.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	sender := &deliveryTestSender{}
	worker := OutboundDeliveryWorker{Store: database, Sender: sender}
	if processed, err := worker.DeliverDigestBatch(ctx, 10); err != nil || processed != 0 {
		t.Fatalf("weekly digest delivered before its window: %d, %v", processed, err)
	}
	weekQueue = time.Now().UTC().Add(-8 * 24 * time.Hour)
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`UPDATE digest_queue SET created_at = ?, next_attempt_at = ? WHERE group_id = ?`), weekQueue, weekQueue, weekly.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if processed, err := worker.DeliverDigestBatch(ctx, 10); err != nil || processed != 1 || !strings.Contains(sender.messages[0].Subject, "weekly digest") {
		t.Fatalf("weekly digest delivery = %d, %v; messages=%+v", processed, err, sender.messages)
	}
	post("comp.count", "count-one")
	if processed, err := worker.DeliverDigestBatch(ctx, 10); err != nil || processed != 0 {
		t.Fatalf("count digest delivered before threshold: %d, %v", processed, err)
	}
	post("comp.count", "count-two")
	if processed, err := worker.DeliverDigestBatch(ctx, 10); err != nil || processed != 1 || !strings.Contains(sender.messages[len(sender.messages)-1].Subject, "threshold digest") {
		t.Fatalf("count threshold delivery = %d, %v", processed, err)
	}
	post("comp.size", "size-one")
	if processed, err := worker.DeliverDigestBatch(ctx, 10); err != nil || processed != 1 {
		t.Fatalf("size threshold delivery = %d, %v", processed, err)
	}
}

func TestDigestEmailEmbedsRFC2046MessagePartsInAlternativeBody(t *testing.T) {
	rawArticle := []byte("From: Poster <poster@example.test>\r\nSubject: Original post\r\nMessage-ID: <original@example.test>\r\n\r\nArticle body\r\n")
	sender := EmailSender{Config: SMTPConfig{FromName: "usenexus", FromEmail: "noreply@example.test", FQDN: "news.example.test"}}
	encoded, err := sender.message("noreply@example.test", "digest@example.test", EmailMessage{
		To: "digest@example.test", Subject: "comp.digest daily digest", Text: "Digest summary", HTML: "<p>Digest summary</p>", Digest: []DigestArticle{{Raw: rawArticle}},
	})
	if err != nil {
		t.Fatal(err)
	}
	message, err := mail.ReadMessage(bytes.NewReader(encoded))
	if err != nil {
		t.Fatal(err)
	}
	contentType, parameters, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
	if err != nil || contentType != "multipart/alternative" {
		t.Fatalf("outer email content type = %q, %v", contentType, err)
	}
	parts := multipart.NewReader(message.Body, parameters["boundary"])
	plain, err := parts.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	plainBody, err := io.ReadAll(plain)
	if err != nil || !strings.Contains(string(plainBody), "Digest summary") {
		t.Fatalf("plain alternative = %q, %v", plainBody, err)
	}
	htmlPart, err := parts.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	htmlBody, err := io.ReadAll(htmlPart)
	if err != nil || !strings.Contains(string(htmlBody), "Digest summary") {
		t.Fatalf("HTML alternative = %q, %v", htmlBody, err)
	}
	digestPart, err := parts.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	digestType, digestParameters, err := mime.ParseMediaType(digestPart.Header.Get("Content-Type"))
	if err != nil || digestType != "multipart/digest" {
		t.Fatalf("digest alternative type = %q, %v", digestType, err)
	}
	articlePart, err := multipart.NewReader(digestPart, digestParameters["boundary"]).NextPart()
	if err != nil || articlePart.Header.Get("Content-Type") != "message/rfc822" {
		t.Fatalf("nested digest article part = %v, %v", articlePart, err)
	}
	if articlePart.Header.Get("Content-Transfer-Encoding") != "8bit" {
		t.Fatalf("nested article transfer encoding = %q", articlePart.Header.Get("Content-Transfer-Encoding"))
	}
	decoded, err := io.ReadAll(articlePart)
	if err != nil || !bytes.Equal(decoded, rawArticle) {
		t.Fatalf("nested article payload = %q, %v", decoded, err)
	}
}

func TestDigestEmailRejectsEmptyArticle(t *testing.T) {
	sender := EmailSender{Config: SMTPConfig{FromName: "usenexus", FromEmail: "noreply@example.test", FQDN: "news.example.test"}}
	if _, err := sender.message("noreply@example.test", "digest@example.test", EmailMessage{
		To: "digest@example.test", Subject: "Empty digest", Text: "Digest summary", Digest: []DigestArticle{{}},
	}); err == nil {
		t.Fatal("empty digest article was encoded")
	}
}
