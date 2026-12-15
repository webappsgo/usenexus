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

func TestPeerDeliveryRetryCompletionAndInactiveArticles(t *testing.T) {
	ctx := context.Background()
	database := openPeerTestStore(t)
	peer, err := database.CreatePeer(ctx, Peer{ID: "peer-out", Hostname: "news.example.test", Port: 563, Direction: "both", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	body := filepath.Join(t.TempDir(), "article")
	if err := os.WriteFile(body, []byte("article body"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO articles (message_id, subject, sender, body_path, origin, state) VALUES (?, ?, ?, ?, ?, ?)`), "<delivery@example.test>", "subject", "sender", body, "nntp", "active"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO peer_outbound_deliveries (id, peer_id, message_id) VALUES (?, ?, ?)`), "delivery-1", peer.ID, "<delivery@example.test>")
		return err
	}); err != nil {
		t.Fatal(err)
	}

	delivery, err := database.NextPeerDelivery(ctx)
	if err != nil || delivery.ID != "delivery-1" || delivery.MessageID != "<delivery@example.test>" || string(delivery.Article) != "article body" || delivery.Peer.ID != peer.ID {
		t.Fatalf("next peer delivery = %+v, %v", delivery, err)
	}
	future := time.Now().UTC().Add(time.Hour)
	if err := database.RetryPeerDelivery(ctx, delivery.ID, delivery.Attempts, future, "  temporary failure  "); err != nil {
		t.Fatal(err)
	}
	if _, err := database.NextPeerDelivery(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("future retry became eligible early: %v", err)
	}
	var attempts int
	var lastError string
	if err := database.serverRead().QueryRowContext(ctx, database.Bind(`SELECT attempts, last_error FROM peer_outbound_deliveries WHERE id = ?`), delivery.ID).Scan(&attempts, &lastError); err != nil {
		t.Fatal(err)
	}
	if attempts != 1 || lastError != "temporary failure" {
		t.Fatalf("retry state = attempts %d, error %q", attempts, lastError)
	}
	if err := database.RetryPeerDelivery(ctx, "missing", 0, time.Now(), "failure"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("retry missing delivery error = %v", err)
	}
	if err := database.CompletePeerDelivery(ctx, delivery.ID); err != nil {
		t.Fatal(err)
	}
	if err := database.CompletePeerDelivery(ctx, delivery.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("second completion error = %v", err)
	}
	if err := database.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO articles (message_id, body_path, origin, state) VALUES (?, ?, ?, ?)`), "<expired@example.test>", body, "nntp", "expired"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO peer_outbound_deliveries (id, peer_id, message_id) VALUES (?, ?, ?)`), "delivery-expired", peer.ID, "<expired@example.test>")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.NextPeerDelivery(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("inactive article was delivered: %v", err)
	}
}

func TestPeerPullCursorReadSaveAndMissingPeer(t *testing.T) {
	ctx := context.Background()
	database := openPeerTestStore(t)
	if _, err := database.PeerPullCursor(ctx, "unknown"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing cursor error = %v", err)
	}
	first := time.Date(2026, 11, 1, 12, 30, 0, 0, time.FixedZone("offset", 3600))
	if err := database.SavePeerPullCursor(ctx, "peer-cursor", first); err != nil {
		t.Fatal(err)
	}
	got, err := database.PeerPullCursor(ctx, "peer-cursor")
	if err != nil || !got.Equal(first.UTC()) || got.Location() != time.UTC {
		t.Fatalf("saved cursor = %v (%v), %v", got, got.Location(), err)
	}
	second := first.Add(2 * time.Hour)
	if err := database.SavePeerPullCursor(ctx, "peer-cursor", second); err != nil {
		t.Fatal(err)
	}
	got, err = database.PeerPullCursor(ctx, "peer-cursor")
	if err != nil || !got.Equal(second.UTC()) {
		t.Fatalf("replaced cursor = %v, %v", got, err)
	}
}
