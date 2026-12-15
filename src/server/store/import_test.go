package store

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/importer"
)

func TestImportGroupAndMemberAreIdempotent(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	group := importer.Group{
		Name: "comp.imported", Description: "Imported group", High: 21, Low: 4,
		Posting: "moderated", Visibility: "public", Moderated: true,
		ReplyTo: "list", RetentionDays: 30, MaxMessageBytes: 1048576,
		AllowedMIMETypes: []string{"text/plain", "text/html"},
		AnnouncementOnly: true, HeaderPrefix: "[Imported] ", FooterText: "List footer",
	}
	welcome := "Welcome"
	goodbye := "Goodbye"
	autoresponse := "Received"
	group.WelcomeTemplate, group.GoodbyeTemplate, group.AutoresponseTemplate = &welcome, &goodbye, &autoresponse
	if imported, err := database.ImportGroup(ctx, group); err != nil || !imported {
		t.Fatalf("first group import = %v, %v", imported, err)
	}
	if imported, err := database.ImportGroup(ctx, group); err != nil || imported {
		t.Fatalf("duplicate group import = %v, %v", imported, err)
	}
	storedGroup, err := database.GroupByName(ctx, group.Name)
	if err != nil || storedGroup.Description != group.Description || storedGroup.Posting != group.Posting || storedGroup.ArticleHigh != group.High || storedGroup.ArticleLow != group.Low || !storedGroup.Moderated || storedGroup.ReplyTo != group.ReplyTo || storedGroup.RetentionDays != group.RetentionDays || storedGroup.MaxMessageBytes != group.MaxMessageBytes || len(storedGroup.AllowedMIMETypes) != 2 || !storedGroup.AnnouncementOnly || storedGroup.HeaderPrefix != group.HeaderPrefix || storedGroup.FooterText != group.FooterText || storedGroup.WelcomeTemplate == nil || *storedGroup.WelcomeTemplate != welcome || storedGroup.GoodbyeTemplate == nil || *storedGroup.GoodbyeTemplate != goodbye || storedGroup.AutoresponseTemplate == nil || *storedGroup.AutoresponseTemplate != autoresponse {
		t.Fatalf("imported group = %+v, %v", storedGroup, err)
	}

	member := importer.Member{Group: group.Name, Email: "Reader@Example.test", DeliveryMode: "digest"}
	if imported, err := database.ImportMember(ctx, member); err != nil || !imported {
		t.Fatalf("first member import = %v, %v", imported, err)
	}
	if imported, err := database.ImportMember(ctx, member); err != nil || imported {
		t.Fatalf("duplicate member import = %v, %v", imported, err)
	}
	user, err := database.UserByEmail(ctx, "reader@example.test")
	if err != nil || user.Email != "reader@example.test" || !user.Verified {
		t.Fatalf("imported member account = %+v, %v", user, err)
	}
	subscription, err := database.SubscriptionByUserGroup(ctx, user.ID, storedGroup.ID)
	if err != nil || subscription.DeliveryMode != "digest" || !subscription.Confirmed || subscription.MembershipStatus != "active" {
		t.Fatalf("imported subscription = %+v, %v", subscription, err)
	}
	var count int
	if err := database.usersReadDB.QueryRowContext(ctx, database.Bind(`SELECT COUNT(*) FROM subscriptions WHERE user_id = ? AND group_id = ?`), user.ID, storedGroup.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("imported subscription count = %d, %v", count, err)
	}
}

func TestImportPeerIsIdempotentAndDoesNotImportCredentials(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})

	peer := importer.Peer{Name: "peer.example.test", Hostname: "peer.example.test", Port: 563, TLS: true, Direction: "out", Wildmat: "*"}
	if imported, err := database.ImportPeer(ctx, peer); err != nil || !imported {
		t.Fatalf("first peer import = %v, %v", imported, err)
	}
	if imported, err := database.ImportPeer(ctx, peer); err != nil || imported {
		t.Fatalf("duplicate peer import = %v, %v", imported, err)
	}
	peers, err := database.ListPeers(ctx)
	if err != nil || len(peers) != 1 || peers[0].Hostname != peer.Hostname || peers[0].Port != peer.Port || !peers[0].TLS || peers[0].HasCredentials {
		t.Fatalf("imported peers = %+v, %v", peers, err)
	}
}

func TestImportArticlePersistsBodyAndDeduplicates(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
	})
	group := importer.Group{Name: "comp.imported", Visibility: "public", Posting: "open"}
	if imported, err := database.ImportGroup(ctx, group); err != nil || !imported {
		t.Fatalf("group import = %v, %v", imported, err)
	}

	raw := []byte("Message-ID: <imported@example.test>\nFrom: sender@example.test\nSubject: Imported archive\nDate: Tue, 01 Jan 2019 00:00:00 +0000\nNewsgroups: comp.imported\n\nImported article body\n")
	article := importer.Article{
		Group: group.Name, MessageID: "<imported@example.test>", Subject: "Imported archive",
		From: "sender@example.test", Date: time.Date(2019, time.January, 1, 0, 0, 0, 0, time.UTC), Raw: raw,
	}
	spoolRoot := filepath.Join(t.TempDir(), "spool")
	if imported, err := database.ImportArticle(ctx, article, spoolRoot); err != nil || !imported {
		t.Fatalf("first article import = %v, %v", imported, err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(article.MessageID)))
	bodyPath := filepath.Join(spoolRoot, digest[:2], digest[2:4], digest)
	storedBody, err := os.ReadFile(bodyPath)
	if err != nil || string(storedBody) != string(raw) {
		t.Fatalf("article spool body = %q, %v", storedBody, err)
	}
	info, err := os.Stat(bodyPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("article spool permissions = %v, %v", info, err)
	}
	stored, body, err := database.PublicArticle(ctx, article.MessageID)
	if err != nil || stored.Group != group.Name || stored.Origin != "import" || !strings.Contains(string(body), "Imported article body") {
		t.Fatalf("persisted article = %+v, body %q, %v", stored, body, err)
	}
	if imported, err := database.ImportArticle(ctx, article, spoolRoot); err != nil || imported {
		t.Fatalf("duplicate article import = %v, %v", imported, err)
	}
	if _, err := os.Stat(bodyPath); err != nil {
		t.Fatalf("duplicate import removed stored spool body: %v", err)
	}
	var articleCount, messageIDCount, groupArticleCount int
	if err := database.serverRead().QueryRowContext(ctx, database.Bind(`SELECT COUNT(*) FROM articles WHERE message_id = ?`), article.MessageID).Scan(&articleCount); err != nil {
		t.Fatal(err)
	}
	if err := database.serverRead().QueryRowContext(ctx, database.Bind(`SELECT COUNT(*) FROM article_message_ids WHERE message_id = ?`), article.MessageID).Scan(&messageIDCount); err != nil {
		t.Fatal(err)
	}
	if err := database.serverRead().QueryRowContext(ctx, database.Bind(`SELECT COUNT(*) FROM group_articles WHERE message_id = ?`), article.MessageID).Scan(&groupArticleCount); err != nil {
		t.Fatal(err)
	}
	if articleCount != 1 || messageIDCount != 1 || groupArticleCount != 1 {
		t.Fatalf("duplicate article rows = articles:%d message_ids:%d group_articles:%d", articleCount, messageIDCount, groupArticleCount)
	}
}
