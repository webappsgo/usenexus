package service

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/store"
)

func TestArticleIngestAndDeduplicate(t *testing.T) {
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
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.test", Description: "Test group", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"}); err != nil {
		t.Fatal(err)
	}
	service := ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	article := []byte("From: User <user@example.test>\r\nSubject: A test article\r\nMessage-ID: <test-1@example.test>\r\nNewsgroups: comp.test\r\nDate: Tue, 01 Jan 2019 00:00:00 +0000\r\n\r\nHello from usenexus.\r\n")
	first, err := service.Ingest(ctx, article, "nntp")
	if err != nil {
		t.Fatal(err)
	}
	if first.Duplicate || first.MessageID != "<test-1@example.test>" {
		t.Fatalf("unexpected first ingest result: %+v", first)
	}
	second, err := service.Ingest(ctx, article, "nntp")
	if err != nil {
		t.Fatal(err)
	}
	if !second.Duplicate {
		t.Fatalf("repeated Message-ID was not deduplicated: %+v", second)
	}
	articles, err := database.ListArticles(ctx, "comp.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(articles) != 1 || articles[0].MessageID != "<test-1@example.test>" || articles[0].Number != 1 {
		t.Fatalf("unexpected stored article list: %+v", articles)
	}
}

func TestArticleIngestPersistsOnlyAuthenticatedLocalAuthorIdentity(t *testing.T) {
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
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.identity", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", Peering: true}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "identity-user", Email: "identity@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "identity-user")
	if err != nil {
		t.Fatal(err)
	}
	articles := ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	local := []byte("From: moderator@example.test\r\nSubject: Local post\r\nMessage-ID: <local-identity@example.test>\r\nNewsgroups: comp.identity\r\n\r\nBody\r\n")
	if _, err := articles.IngestAs(ctx, local, "nntp", user.ID); err != nil {
		t.Fatal(err)
	}
	peer := []byte("From: moderator@example.test\r\nSubject: Peer post\r\nMessage-ID: <peer-identity@example.test>\r\nNewsgroups: comp.identity\r\n\r\nBody\r\n")
	if _, err := articles.IngestPeer(ctx, peer, store.Peer{ID: "peer-id", Wildmat: "*"}); err != nil {
		t.Fatal(err)
	}
	for messageID, want := range map[string]string{
		"<local-identity@example.test>": user.ID,
		"<peer-identity@example.test>":  "",
	} {
		var got string
		err := database.Read(ctx, store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
			return db.QueryRowContext(ctx, database.Bind(`SELECT author_user_id FROM articles WHERE message_id = ?`), messageID).Scan(&got)
		})
		if err != nil || got != want {
			t.Errorf("article %s authenticated author = %q, want %q: %v", messageID, got, want, err)
		}
	}
}

func TestPeerIngestAppliesWildmatAndGroupPeeringPolicy(t *testing.T) {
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
	for _, group := range []store.Group{
		{Name: "comp.allowed", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", Peering: true},
		{Name: "misc.excluded", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", Peering: true},
		{Name: "comp.disabled", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", Peering: false},
	} {
		if err := database.CreateGroup(ctx, group); err != nil {
			t.Fatal(err)
		}
	}
	articleService := ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	peer := store.Peer{Wildmat: "comp.*,!comp.disabled"}
	article := []byte("From: User <user@example.test>\r\nSubject: Peer article\r\nMessage-ID: <peer-filter@example.test>\r\nNewsgroups: comp.allowed,misc.excluded\r\n\r\nbody\r\n")
	if _, err := articleService.IngestPeer(ctx, article, peer); err != nil {
		t.Fatal(err)
	}
	allowed, err := database.ListArticles(ctx, "comp.allowed", 10)
	if err != nil || len(allowed) != 1 {
		t.Fatalf("allowed peer group articles = %d, %v", len(allowed), err)
	}
	excluded, err := database.ListArticles(ctx, "misc.excluded", 10)
	if err != nil || len(excluded) != 0 {
		t.Fatalf("wildmat-excluded group articles = %d, %v", len(excluded), err)
	}
	disabledArticle := []byte("From: User <user@example.test>\r\nSubject: Peer article\r\nMessage-ID: <peer-disabled@example.test>\r\nNewsgroups: comp.disabled\r\n\r\nbody\r\n")
	if _, err := articleService.IngestPeer(ctx, disabledArticle, store.Peer{Wildmat: "*"}); err == nil {
		t.Fatal("peer article was accepted into a group with peering disabled")
	}
}

func TestPeerControlMessagesAreHeldForReviewAndDeduplicated(t *testing.T) {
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
	articleService := ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	peer := store.Peer{ID: "peer-control-source", Wildmat: "*"}
	article := []byte("From: remote@example.test\r\nSubject: control\r\nMessage-ID: <newgroup-control@example.test>\r\nNewsgroups: control\r\nControl: newgroup comp.held moderated\r\n\r\nA group awaiting review.\r\n")
	result, err := articleService.IngestPeer(ctx, article, peer)
	if err != nil || result.Duplicate || result.MessageID != "<newgroup-control@example.test>" {
		t.Fatalf("peer control hold = %+v, %v", result, err)
	}
	controls, err := database.ListPeerControlMessages(ctx, "pending")
	if err != nil || len(controls) != 1 || controls[0].ControlType != "newgroup" || controls[0].ControlValue != "comp.held moderated" || controls[0].PeerID != peer.ID {
		t.Fatalf("held peer controls = %+v, %v", controls, err)
	}
	if _, err := database.ArticleByMessageID(ctx, result.MessageID); err == nil {
		t.Fatal("peer control article was published as an ordinary article")
	}
	duplicate, err := articleService.IngestPeer(ctx, article, peer)
	if err != nil || !duplicate.Duplicate {
		t.Fatalf("repeated control message = %+v, %v", duplicate, err)
	}
}

func TestPeerIngestRejectsPathLoopAndAddsLocalPath(t *testing.T) {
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
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.path", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", Peering: true}); err != nil {
		t.Fatal(err)
	}
	articleService := ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool"), ServerPath: "news.local.test"}
	looped := []byte("From: User <user@example.test>\r\nSubject: loop\r\nMessage-ID: <peer-loop@example.test>\r\nNewsgroups: comp.path\r\nPath: upstream!news.local.test!origin\r\n\r\nbody\r\n")
	if _, err := articleService.IngestPeer(ctx, looped, store.Peer{Wildmat: "*"}); err == nil {
		t.Fatal("peer article containing this server in Path was accepted")
	}
	accepted := []byte("From: User <user@example.test>\r\nSubject: forwarded\r\nMessage-ID: <peer-path@example.test>\r\nNewsgroups: comp.path\r\nPath: upstream!origin\r\n\r\nbody\r\n")
	if _, err := articleService.IngestPeer(ctx, accepted, store.Peer{Wildmat: "*"}); err != nil {
		t.Fatal(err)
	}
	_, stored, err := database.PublicArticle(ctx, "<peer-path@example.test>")
	if err != nil || !strings.Contains(string(stored), "Path: news.local.test!upstream!origin") {
		t.Fatalf("forwarded article Path = %q, %v", stored, err)
	}
}

func TestPeerIngestRejectsArticlesPastConfiguredAge(t *testing.T) {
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
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.age", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", Peering: true}); err != nil {
		t.Fatal(err)
	}
	articleService := ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool"), PeerMaxAge: time.Hour}
	article := []byte("From: User <user@example.test>\r\nSubject: stale article\r\nMessage-ID: <peer-stale@example.test>\r\nNewsgroups: comp.age\r\nDate: Tue, 01 Jan 2019 00:00:00 +0000\r\n\r\nbody\r\n")
	if _, err := articleService.IngestPeer(ctx, article, store.Peer{Wildmat: "*"}); !errors.Is(err, ErrStalePeerArticle) {
		t.Fatalf("stale peer article error = %v", err)
	}
}

func TestArticleIngestQueuesMatchingOutboundPeersWithoutSendingBackToSource(t *testing.T) {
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
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.feed", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", Peering: true}); err != nil {
		t.Fatal(err)
	}
	peers := []store.Peer{
		{Hostname: "out.example.test", Port: 563, Direction: "out", Wildmat: "comp.*", Enabled: true},
		{Hostname: "both.example.test", Port: 563, Direction: "both", Wildmat: "comp.*", Enabled: true},
		{Hostname: "in.example.test", Port: 563, Direction: "in", Wildmat: "comp.*", Enabled: true},
		{Hostname: "other.example.test", Port: 563, Direction: "out", Wildmat: "misc.*", Enabled: true},
	}
	for index := range peers {
		created, err := database.CreatePeer(ctx, peers[index])
		if err != nil {
			t.Fatal(err)
		}
		peers[index] = created
	}
	articleService := ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	localArticle := []byte("From: User <user@example.test>\r\nSubject: local feed article\r\nMessage-ID: <local-feed@example.test>\r\nNewsgroups: comp.feed\r\n\r\nbody\r\n")
	if _, err := articleService.Ingest(ctx, localArticle, "nntp"); err != nil {
		t.Fatal(err)
	}
	queuedHosts := map[string]bool{}
	for range 2 {
		delivery, err := database.NextPeerDelivery(ctx)
		if err != nil || delivery.MessageID != "<local-feed@example.test>" {
			t.Fatalf("queued delivery = %+v, %v", delivery, err)
		}
		queuedHosts[delivery.Peer.Hostname] = true
		if err := database.CompletePeerDelivery(ctx, delivery.ID); err != nil {
			t.Fatal(err)
		}
	}
	if !queuedHosts["both.example.test"] || !queuedHosts["out.example.test"] || len(queuedHosts) != 2 {
		t.Fatalf("matching outbound peer deliveries = %v", queuedHosts)
	}
	if _, err := database.NextPeerDelivery(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unexpected unmatched or inbound peer delivery: %v", err)
	}
	peerArticle := []byte("From: User <user@example.test>\r\nSubject: inbound feed article\r\nMessage-ID: <inbound-feed@example.test>\r\nNewsgroups: comp.feed\r\nPath: upstream!origin\r\n\r\nbody\r\n")
	if _, err := articleService.IngestPeer(ctx, peerArticle, peers[1]); err != nil {
		t.Fatal(err)
	}
	delivery, err := database.NextPeerDelivery(ctx)
	if err != nil || delivery.Peer.ID != peers[0].ID || delivery.MessageID != "<inbound-feed@example.test>" {
		t.Fatalf("forwarded peer delivery = %+v, %v", delivery, err)
	}
}

func TestArticleIngestRejectsInvalidOriginAndMessageID(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	service := ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	if _, err := service.Ingest(context.Background(), []byte("bad"), "unknown"); err == nil {
		t.Fatal("malformed article was accepted")
	}
	article := []byte("From: User <user@example.test>\r\nSubject: A test article\r\nMessage-ID: invalid\r\nNewsgroups: comp.test\r\n\r\nbody")
	if _, err := service.Ingest(context.Background(), article, "nntp"); !errors.Is(err, ErrRejectedArticle) {
		t.Fatal("article with malformed Message-ID was accepted")
	}
}

func TestArticleIngestQueuesAndPublishesModeratedPosting(t *testing.T) {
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
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.moderated", Visibility: "public", Posting: "moderated", Peering: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreatePeer(ctx, store.Peer{Hostname: "moderation-peer.example.test", Port: 563, Direction: "out", Wildmat: "comp.*", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	service := ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	article := []byte("From: User <user@example.test>\r\nSubject: A moderated article\r\nMessage-ID: <moderated@example.test>\r\nNewsgroups: comp.moderated\r\n\r\nbody\r\n")
	result, err := service.Ingest(ctx, article, "nntp")
	if err != nil || !result.Held {
		t.Fatalf("moderated article was not held for review: result=%+v error=%v", result, err)
	}
	articles, err := database.ListArticles(ctx, "comp.moderated", 50)
	if err != nil || len(articles) != 0 {
		t.Fatalf("held article appeared in the public archive: %+v, %v", articles, err)
	}
	items, err := database.ListPendingModeration(ctx, "comp.moderated", 50)
	if err != nil || len(items) != 1 || items[0].MessageID != result.MessageID || !strings.Contains(items[0].Article, "A moderated article") {
		t.Fatalf("moderation queue = %+v, %v", items, err)
	}
	if _, err := database.ReviewModeration(ctx, items[0].ID, "wrong-group", "approved", ""); !errors.Is(err, store.ErrModerationItemNotFound) {
		t.Fatalf("cross-group moderation review error = %v", err)
	}
	if _, err := database.ReviewModeration(ctx, items[0].ID, "group", "pending", ""); err == nil {
		t.Fatal("invalid moderation decision was accepted")
	}
	group, err := database.GroupByName(ctx, "comp.moderated")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ReviewModeration(ctx, items[0].ID, group.ID, "approved", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ProcessArticleFanout(ctx, 50); err != nil {
		t.Fatalf("process approved article fanout: %v", err)
	}
	articles, err = database.ListArticles(ctx, "comp.moderated", 50)
	if err != nil || len(articles) != 1 || articles[0].MessageID != result.MessageID {
		t.Fatalf("approved article did not appear in the archive: %+v, %v", articles, err)
	}
	peerDelivery, err := database.NextPeerDelivery(ctx)
	if err != nil || peerDelivery.MessageID != result.MessageID {
		t.Fatalf("approved article peer delivery = %+v, %v", peerDelivery, err)
	}
}

func TestArticleIngestAppliesSubscriberTrustSenderOverridesAndEmergencyModeration(t *testing.T) {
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
	if err := database.CreateUser(ctx, store.User{Username: "trusted-poster", Email: "trusted@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "allowlisted-poster", Email: "poster@trusted-org.example", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "trusted-poster")
	if err != nil {
		t.Fatal(err)
	}
	allowlistedUser, err := database.UserByUsername(ctx, "allowlisted-poster")
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range []store.Group{
		{Name: "comp.trusted-subscriber", Visibility: "public", Posting: "moderated"},
		{Name: "comp.trusted-address", Visibility: "public", Posting: "moderated", AcceptSenders: []string{"*@trusted-org.example"}},
		{Name: "comp.emergency", Visibility: "public", Posting: "moderated", EmergencyModeration: true, AcceptSenders: []string{"trusted@example.test"}},
		{Name: "comp.emergency-reject", Visibility: "public", Posting: "open", EmergencyModeration: true, NonMemberPolicy: "reject"},
		{Name: "comp.emergency-discard", Visibility: "public", Posting: "open", EmergencyModeration: true, NonMemberPolicy: "discard"},
		{Name: "comp.sender-hold", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", HoldSenders: []string{"*@hold.example"}},
		{Name: "comp.sender-reject", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", RejectSenders: []string{"blocked@example.test"}},
		{Name: "comp.sender-discard", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", DiscardSenders: []string{"discard@example.test"}},
	} {
		if err := database.CreateGroup(ctx, group); err != nil {
			t.Fatalf("create %s: %v", group.Name, err)
		}
	}
	subscriberGroup, err := database.GroupByName(ctx, "comp.trusted-subscriber")
	if err != nil {
		t.Fatal(err)
	}
	confirmationHash := "trusted-subscriber-confirmation"
	if _, err := database.CreatePendingSubscription(ctx, user.ID, subscriberGroup.ID, "realtime", "[]", confirmationHash, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ConfirmSubscription(ctx, confirmationHash, time.Now()); err != nil {
		t.Fatal(err)
	}
	service := ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	post := func(messageID, group, from string) []byte {
		return []byte("From: " + from + "\r\nSubject: Trust policy\r\nMessage-ID: <" + messageID + "@example.test>\r\nNewsgroups: " + group + "\r\n\r\nbody\r\n")
	}
	for _, test := range []struct {
		name, group, from string
		userID            string
		wantHeld          bool
	}{
		{name: "authenticated subscriber bypass", group: "comp.trusted-subscriber", from: "trusted@example.test", userID: user.ID},
		{name: "authenticated allowlisted address bypass", group: "comp.trusted-address", from: "Sender <poster@trusted-org.example>", userID: allowlistedUser.ID},
		{name: "spoofed allowlisted address remains held", group: "comp.trusted-address", from: "poster@trusted-org.example", wantHeld: true},
		{name: "emergency moderation overrides both trust paths", group: "comp.emergency", from: "trusted@example.test", userID: user.ID, wantHeld: true},
		{name: "emergency moderation overrides reject", group: "comp.emergency-reject", from: "stranger@example.test", wantHeld: true},
		{name: "emergency moderation overrides discard", group: "comp.emergency-discard", from: "stranger@example.test", wantHeld: true},
		{name: "hold override", group: "comp.sender-hold", from: "poster@hold.example", wantHeld: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			messageID := strings.ReplaceAll(strings.ReplaceAll(test.group, ".", "-")+"-"+strings.ReplaceAll(test.name, " ", "-"), ".", "-")
			result, err := service.IngestAs(ctx, post(messageID, test.group, test.from), "nntp", test.userID)
			if err != nil || result.Held != test.wantHeld {
				t.Fatalf("ingest = %+v, %v; want held=%t", result, err, test.wantHeld)
			}
		})
	}
	if _, err := service.Ingest(ctx, post("sender-reject", "comp.sender-reject", "blocked@example.test"), "nntp"); !errors.Is(err, ErrRejectedArticle) || !strings.Contains(err.Error(), "not permitted") {
		t.Fatalf("reject override error = %v", err)
	}
	result, err := service.Ingest(ctx, post("sender-discard", "comp.sender-discard", "discard@example.test"), "nntp")
	if err != nil || result.Held {
		t.Fatalf("discard override = %+v, %v", result, err)
	}
	articles, err := database.ListArticles(ctx, "comp.sender-discard", 10)
	if err != nil || len(articles) != 0 {
		t.Fatalf("discarded article became visible: %+v, %v", articles, err)
	}
}

func TestArticleIngestUsesProtocolSpecificSizeLimits(t *testing.T) {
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
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.mail", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"}); err != nil {
		t.Fatal(err)
	}
	service := ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	article := append([]byte("From: User <user@example.test>\r\nSubject: Large email article\r\nMessage-ID: <large-email@example.test>\r\nNewsgroups: comp.mail\r\n\r\n"), bytes.Repeat([]byte("x"), MaxArticleBytes+1)...)
	if _, err := service.Ingest(ctx, article, "email"); err != nil {
		t.Fatalf("email article larger than the NNTP cap was rejected: %v", err)
	}
	oversizedNNTP := append([]byte("From: User <user@example.test>\r\nSubject: Large NNTP article\r\nMessage-ID: <large-nntp@example.test>\r\nNewsgroups: comp.mail\r\n\r\n"), bytes.Repeat([]byte("x"), MaxArticleBytes+1)...)
	if _, err := service.Ingest(ctx, oversizedNNTP, "nntp"); err == nil {
		t.Fatal("NNTP article above the 1 MiB limit was accepted")
	}
}

func TestArticleIngestAppliesNonMemberPolicy(t *testing.T) {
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
	for _, group := range []store.Group{
		{Name: "comp.policy-default", Visibility: "public", Posting: "open"},
		{Name: "comp.policy-reject", Visibility: "public", Posting: "open", NonMemberPolicy: "reject"},
		{Name: "comp.policy-discard", Visibility: "public", Posting: "open", NonMemberPolicy: "discard"},
		{Name: "comp.policy-accept", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"},
	} {
		if err := database.CreateGroup(ctx, group); err != nil {
			t.Fatalf("create %s: %v", group.Name, err)
		}
	}
	defaultGroup, err := database.GroupByName(ctx, "comp.policy-default")
	if err != nil || defaultGroup.NonMemberPolicy != "hold" {
		t.Fatalf("default group policy = %q, %v; want hold", defaultGroup.NonMemberPolicy, err)
	}
	service := ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	post := func(id, group string) []byte {
		return []byte("From: stranger@example.test\r\nSubject: Policy test\r\nMessage-ID: <" + id + "@example.test>\r\nNewsgroups: " + group + "\r\n\r\nbody\r\n")
	}
	held, err := service.Ingest(ctx, post("default-hold", defaultGroup.Name), "nntp")
	if err != nil || !held.Held {
		t.Fatalf("default policy result = %+v, %v; want held", held, err)
	}
	if _, err := service.Ingest(ctx, post("policy-reject", "comp.policy-reject"), "nntp"); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Fatalf("reject policy error = %v", err)
	}
	discarded, err := service.Ingest(ctx, post("policy-discard", "comp.policy-discard"), "nntp")
	if err != nil || discarded.Held {
		t.Fatalf("discard policy result = %+v, %v", discarded, err)
	}
	accepted, err := service.Ingest(ctx, post("policy-accept", "comp.policy-accept"), "nntp")
	if err != nil || accepted.Held {
		t.Fatalf("accept policy result = %+v, %v", accepted, err)
	}
	articles, err := database.ListArticles(ctx, "comp.policy-accept", 10)
	if err != nil || len(articles) != 1 {
		t.Fatalf("accepted article list = %+v, %v", articles, err)
	}
}

func TestArticleIngestEnforcesGroupSizeMIMEAndAnnouncementSettings(t *testing.T) {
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
	for _, group := range []store.Group{
		{Name: "comp.size", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", MaxMessageBytes: 120},
		{Name: "comp.mime", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", AllowedMIMETypes: []string{"text/plain"}},
		{Name: "comp.announce", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", AnnouncementOnly: true},
	} {
		if err := database.CreateGroup(ctx, group); err != nil {
			t.Fatalf("create %s: %v", group.Name, err)
		}
	}
	service := ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	article := func(id, group, contentType, body string) []byte {
		typeHeader := ""
		if contentType != "" {
			typeHeader = "Content-Type: " + contentType + "\r\n"
		}
		return []byte("From: sender@example.test\r\nSubject: Settings test\r\nMessage-ID: <" + id + "@example.test>\r\nNewsgroups: " + group + "\r\n" + typeHeader + "\r\n" + body + "\r\n")
	}
	if _, err := service.Ingest(ctx, article("too-large", "comp.size", "", strings.Repeat("x", 200)), "nntp"); !errors.Is(err, ErrRejectedArticle) || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("size policy error = %v", err)
	}
	if _, err := service.Ingest(ctx, article("wrong-type", "comp.mime", "text/html", "body"), "nntp"); !errors.Is(err, ErrRejectedArticle) || !strings.Contains(err.Error(), "not permitted") {
		t.Fatalf("MIME policy error = %v", err)
	}
	if _, err := service.Ingest(ctx, article("anonymous-announcement", "comp.announce", "", "body"), "nntp"); !errors.Is(err, ErrRejectedArticle) || !strings.Contains(err.Error(), "only group moderators") {
		t.Fatalf("announcement policy error = %v", err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "announce-moderator", Email: "moderator@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	moderator, err := database.UserByUsername(ctx, "announce-moderator")
	if err != nil {
		t.Fatal(err)
	}
	group, err := database.GroupByName(ctx, "comp.announce")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SetGroupModerator(ctx, group.ID, moderator.ID, "admin", true); err != nil {
		t.Fatal(err)
	}
	posted, err := service.IngestAs(ctx, article("moderator-announcement", "comp.announce", "", "body"), "nntp", moderator.ID)
	if err != nil || posted.Held {
		t.Fatalf("moderator announcement result = %+v, %v", posted, err)
	}
}
