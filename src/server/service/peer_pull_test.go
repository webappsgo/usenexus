package service

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/store"
)

func TestPeerPullWorkerRequestsAndIngestsNewArticles(t *testing.T) {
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
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.pull", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", Peering: true}); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close peer test listener: %v", err)
		}
	})
	address := listener.Addr().(*net.TCPAddr)
	peer, err := database.CreatePeer(ctx, store.Peer{Hostname: address.IP.String(), Port: address.Port, Direction: "in", Wildmat: "comp.*", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	peerResult := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			peerResult <- acceptErr
			return
		}
		defer func() {
			if err := connection.Close(); err != nil {
				t.Errorf("close peer pull test connection: %v", err)
			}
		}()
		_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
		reader := bufio.NewReader(connection)
		writer := bufio.NewWriter(connection)
		writeLine := func(line string) error {
			if _, err := writer.WriteString(line + "\r\n"); err != nil {
				return err
			}
			return writer.Flush()
		}
		if err := writeLine("200 test peer ready"); err != nil {
			peerResult <- err
			return
		}
		command, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(command, "NEWNEWS comp.* ") || !strings.HasSuffix(strings.TrimSpace(command), " GMT") {
			peerResult <- fmt.Errorf("unexpected peer command %q: %v", command, err)
			return
		}
		for _, line := range []string{"230 new articles", "<remote-pull@example.test>", "."} {
			if err := writeLine(line); err != nil {
				peerResult <- err
				return
			}
		}
		command, err = reader.ReadString('\n')
		if err != nil || strings.TrimSpace(command) != "ARTICLE <remote-pull@example.test>" {
			peerResult <- fmt.Errorf("unexpected ARTICLE command %q: %v", command, err)
			return
		}
		date := time.Now().UTC().Format(time.RFC1123Z)
		articleLines := []string{
			"220 <remote-pull@example.test> article follows",
			"From: remote@example.test",
			"Subject: pulled article",
			"Message-ID: <remote-pull@example.test>",
			"Newsgroups: comp.pull",
			"Date: " + date,
			"Path: upstream!origin",
			"",
			"..dot-prefixed body",
			".",
		}
		for _, line := range articleLines {
			if err := writeLine(line); err != nil {
				peerResult <- err
				return
			}
		}
		peerResult <- nil
	}()
	articleService := &ArticleService{Store: database, SpoolDir: t.TempDir(), ServerPath: "news.local.test", PeerMaxAge: 24 * time.Hour}
	ingestedMetric := 0
	worker := PeerPullWorker{Store: database, Articles: articleService, OnIngest: func() { ingestedMetric++ }}
	count, err := worker.PullPeer(ctx, peer)
	if err != nil || count != 1 {
		t.Fatalf("peer pull = %d, %v", count, err)
	}
	if err := <-peerResult; err != nil {
		t.Fatal(err)
	}
	if ingestedMetric != 1 {
		t.Fatalf("ingested peer metric count = %d, want 1", ingestedMetric)
	}
	articles, err := database.ListArticles(ctx, "comp.pull", 10)
	if err != nil || len(articles) != 1 || articles[0].MessageID != "<remote-pull@example.test>" {
		t.Fatalf("pulled articles = %+v, %v", articles, err)
	}
	if _, err := database.PeerPullCursor(ctx, peer.ID); err != nil {
		t.Fatalf("peer pull cursor was not saved: %v", err)
	}
}

func TestPeerPullRejectsInvalidWorkerAndPeerSettings(t *testing.T) {
	ctx := context.Background()
	if err := (&PeerPullWorker{}).SyncPeers(ctx); err == nil {
		t.Fatal("peer pull accepted a worker without dependencies")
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
	worker := &PeerPullWorker{Store: database, Articles: &ArticleService{Store: database}}
	if err := worker.SyncPeers(ctx); err != nil {
		t.Fatalf("empty peer list failed: %v", err)
	}
	for _, peer := range []store.Peer{
		{Hostname: "127.0.0.1", Port: 119, Direction: "out", Enabled: true},
		{Hostname: "127.0.0.1", Port: 119, Direction: "in", Enabled: false},
	} {
		if _, err := worker.PullPeer(ctx, peer); err == nil {
			t.Fatalf("invalid inbound peer was accepted: %+v", peer)
		}
	}
	if _, _, _, err := openPeerPullConnection(ctx, nil, store.Peer{Hostname: "127.0.0.1", Port: 119, Direction: "in", Enabled: true, AuthUser: "reader"}); err == nil {
		t.Fatal("authenticated peer without TLS was accepted")
	}
}

func TestPeerPullRejectsUnrecognizedNNTPGreeting(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close peer test listener: %v", err)
		}
	})
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			defer func() {
				if err := connection.Close(); err != nil {
					t.Errorf("close peer pull test connection: %v", err)
				}
			}()
			_, _ = connection.Write([]byte("400 temporarily unavailable\r\n"))
		}
	}()
	address := listener.Addr().(*net.TCPAddr)
	_, _, _, err = openPeerPullConnection(context.Background(), nil, store.Peer{Hostname: address.IP.String(), Port: address.Port, Direction: "in", Enabled: true})
	if err == nil || !strings.Contains(err.Error(), "peer greeting rejected") {
		t.Fatalf("unexpected greeting result: %v", err)
	}
}

func TestPeerPullDoesNotCountDuplicateArticleAsInbound(t *testing.T) {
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
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.duplicate", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", Peering: true}); err != nil {
		t.Fatal(err)
	}
	article := []byte("From: remote@example.test\r\nSubject: duplicate\r\nMessage-ID: <duplicate-pull@example.test>\r\nNewsgroups: comp.duplicate\r\n\r\nbody\r\n")
	articles := &ArticleService{Store: database, SpoolDir: t.TempDir()}
	if _, err := articles.Ingest(ctx, article, "nntp"); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close peer test listener: %v", err)
		}
	})
	peerResult := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			peerResult <- acceptErr
			return
		}
		defer func() {
			if err := connection.Close(); err != nil {
				t.Errorf("close peer pull test connection: %v", err)
			}
		}()
		_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
		reader := bufio.NewReader(connection)
		if _, err := connection.Write([]byte("200 duplicate peer\r\n")); err != nil {
			peerResult <- err
			return
		}
		if _, err := reader.ReadString('\n'); err != nil {
			peerResult <- err
			return
		}
		if _, err := connection.Write([]byte("230 article list\r\n<duplicate-pull@example.test>\r\n.\r\n")); err != nil {
			peerResult <- err
			return
		}
		if _, err := reader.ReadString('\n'); err != nil {
			peerResult <- err
			return
		}
		response := "220 <duplicate-pull@example.test> follows\r\n" + string(article) + ".\r\n"
		_, err := connection.Write([]byte(response))
		peerResult <- err
	}()
	address := listener.Addr().(*net.TCPAddr)
	peer := store.Peer{Hostname: address.IP.String(), Port: address.Port, Direction: "in", Wildmat: "*", Enabled: true, CreatedAt: time.Now().Add(-time.Hour)}
	metric := 0
	worker := PeerPullWorker{Store: database, Articles: articles, OnIngest: func() { metric++ }}
	if _, err := worker.PullPeer(ctx, peer); err != nil {
		t.Fatal(err)
	}
	if err := <-peerResult; err != nil {
		t.Fatal(err)
	}
	if metric != 0 {
		t.Fatalf("duplicate inbound article metric count = %d, want 0", metric)
	}
}
