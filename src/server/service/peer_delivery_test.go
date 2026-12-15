package service

import (
	"bufio"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/store"
)

func TestPeerDeliveryWorkerPushesQueuedArticleAndCompletesIt(t *testing.T) {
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
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.delivery", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", Peering: true}); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer checkServiceTestClose(t, listener.Close, "peer test listener")
	address := listener.Addr().(*net.TCPAddr)
	peer, err := database.CreatePeer(ctx, store.Peer{Hostname: address.IP.String(), Port: address.Port, Direction: "out", Wildmat: "comp.*", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	article := []byte("From: User <user@example.test>\r\nSubject: queued article\r\nMessage-ID: <queued-peer@example.test>\r\nNewsgroups: comp.delivery\r\n\r\n.dot-prefixed body\r\n")
	if _, err := (&ArticleService{Store: database, SpoolDir: t.TempDir()}).Ingest(ctx, article, "nntp"); err != nil {
		t.Fatal(err)
	}
	peerResult := make(chan error, 1)
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			peerResult <- acceptErr
			return
		}
		defer func() {
			if err := connection.Close(); err != nil {
				t.Errorf("close peer test connection: %v", err)
			}
		}()
		_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
		reader := bufio.NewReader(connection)
		writer := bufio.NewWriter(connection)
		if _, err := writer.WriteString("200 test peer ready\r\n"); err != nil {
			peerResult <- err
			return
		}
		if err := writer.Flush(); err != nil {
			peerResult <- err
			return
		}
		command, err := reader.ReadString('\n')
		if err != nil || strings.TrimSpace(command) != "IHAVE <queued-peer@example.test>" {
			peerResult <- fmt.Errorf("unexpected peer command %q: %w", command, err)
			return
		}
		_, _ = writer.WriteString("335 send article\r\n")
		if err := writer.Flush(); err != nil {
			peerResult <- err
			return
		}
		var received strings.Builder
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				peerResult <- readErr
				return
			}
			if strings.TrimSpace(line) == "." {
				break
			}
			received.WriteString(line)
		}
		if !strings.Contains(received.String(), "..dot-prefixed body") {
			peerResult <- fmt.Errorf("article was not dot-stuffed: %q", received.String())
			return
		}
		_, _ = writer.WriteString("235 article accepted\r\n")
		peerResult <- writer.Flush()
	}()
	deliveredMetric := 0
	worker := PeerDeliveryWorker{Store: database, OnDelivered: func() { deliveredMetric++ }}
	processed, err := worker.DeliverBatch(ctx, 10)
	if err != nil || processed != 1 {
		t.Fatalf("peer delivery batch = %d, %v", processed, err)
	}
	if err := <-peerResult; err != nil {
		t.Fatal(err)
	}
	<-peerDone
	if _, err := database.NextPeerDelivery(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("peer queue retained delivered article: %v", err)
	}
	if deliveredMetric != 1 {
		t.Fatalf("delivered peer metric count = %d, want 1", deliveredMetric)
	}
	if peer.ID == "" {
		t.Fatal("created peer has no ID")
	}
}

func TestPeerDeliveryWorkerPersistsRetryForDeferredArticle(t *testing.T) {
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
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.retry", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", Peering: true}); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer checkServiceTestClose(t, listener.Close, "peer test listener")
	address := listener.Addr().(*net.TCPAddr)
	if _, err := database.CreatePeer(ctx, store.Peer{Hostname: address.IP.String(), Port: address.Port, Direction: "out", Wildmat: "comp.*", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	article := []byte("From: User <user@example.test>\r\nSubject: retry article\r\nMessage-ID: <retry-peer@example.test>\r\nNewsgroups: comp.retry\r\n\r\nbody\r\n")
	if _, err := (&ArticleService{Store: database, SpoolDir: t.TempDir()}).Ingest(ctx, article, "nntp"); err != nil {
		t.Fatal(err)
	}
	peerResult := make(chan error, 1)
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			peerResult <- acceptErr
			return
		}
		defer func() {
			if err := connection.Close(); err != nil {
				t.Errorf("close peer test connection: %v", err)
			}
		}()
		_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
		reader := bufio.NewReader(connection)
		writer := bufio.NewWriter(connection)
		_, _ = writer.WriteString("200 test peer ready\r\n")
		if err := writer.Flush(); err != nil {
			peerResult <- err
			return
		}
		command, err := reader.ReadString('\n')
		if err != nil || strings.TrimSpace(command) != "IHAVE <retry-peer@example.test>" {
			peerResult <- fmt.Errorf("unexpected peer command %q: %v", command, err)
			return
		}
		_, _ = writer.WriteString("436 article transfer deferred\r\n")
		peerResult <- writer.Flush()
	}()
	worker := PeerDeliveryWorker{Store: database}
	if processed, err := worker.DeliverBatch(ctx, 1); err != nil || processed != 1 {
		t.Fatalf("failed peer batch = %d, %v", processed, err)
	}
	if err := <-peerResult; err != nil {
		t.Fatal(err)
	}
	<-peerDone
	if _, err := database.NextPeerDelivery(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deferred peer delivery was immediately retried: %v", err)
	}
	if err := database.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`UPDATE peer_outbound_deliveries SET next_attempt_at = ?`), time.Now().Add(-time.Second))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	delivery, err := database.NextPeerDelivery(ctx)
	if err != nil || delivery.Attempts != 1 {
		t.Fatalf("retried peer delivery = %+v, %v", delivery, err)
	}
	if err := database.CompletePeerDelivery(ctx, delivery.ID); err != nil {
		t.Fatal(err)
	}
}
