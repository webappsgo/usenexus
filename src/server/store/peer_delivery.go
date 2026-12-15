package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"time"
)

type PeerDelivery struct {
	ID        string
	MessageID string
	Attempts  int
	Peer      Peer
	Article   []byte
}

func (s *Store) NextPeerDelivery(ctx context.Context) (PeerDelivery, error) {
	var delivery PeerDelivery
	var tlsEnabled, peerEnabled int
	var bodyPath string
	var nextAttempt time.Time
	query := `SELECT d.id, d.message_id, d.attempts, d.next_attempt_at, p.id, p.hostname, p.port, p.tls, p.direction, p.auth_user, p.auth_pass_ciphertext, p.wildmat, p.enabled, p.created_at, a.body_path FROM peer_outbound_deliveries d JOIN peers p ON p.id = d.peer_id JOIN articles a ON a.message_id = d.message_id WHERE p.enabled = 1 AND p.direction IN ('out', 'both') AND a.state = 'active' ORDER BY d.next_attempt_at, d.created_at LIMIT 1`
	err := s.serverRead().QueryRowContext(ctx, s.Bind(query)).Scan(&delivery.ID, &delivery.MessageID, &delivery.Attempts, &nextAttempt, &delivery.Peer.ID, &delivery.Peer.Hostname, &delivery.Peer.Port, &tlsEnabled, &delivery.Peer.Direction, &delivery.Peer.AuthUser, &delivery.Peer.CredentialCiphertext, &delivery.Peer.Wildmat, &peerEnabled, &delivery.Peer.CreatedAt, &bodyPath)
	if err != nil {
		return PeerDelivery{}, err
	}
	if nextAttempt.After(time.Now().UTC()) {
		return PeerDelivery{}, sql.ErrNoRows
	}
	delivery.Peer.TLS = tlsEnabled != 0
	delivery.Peer.Enabled = peerEnabled != 0
	delivery.Peer.HasCredentials = len(delivery.Peer.CredentialCiphertext) > 0
	delivery.Article, err = os.ReadFile(bodyPath)
	if err != nil {
		return PeerDelivery{}, fmt.Errorf("read queued peer article: %w", err)
	}
	return delivery, nil
}

func (s *Store) CompletePeerDelivery(ctx context.Context, id string) error {
	result, err := s.execWriteServer(ctx, s.Bind(`DELETE FROM peer_outbound_deliveries WHERE id = ?`), id)
	if err != nil {
		return fmt.Errorf("complete peer delivery: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check peer delivery completion: %w", err)
	}
	if changed == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) RetryPeerDelivery(ctx context.Context, id string, attempts int, next time.Time, reason string) error {
	if len(reason) > 2048 {
		reason = reason[:2048]
	}
	result, err := s.execWriteServer(ctx, s.Bind(`UPDATE peer_outbound_deliveries SET attempts = ?, next_attempt_at = ?, last_error = ? WHERE id = ?`), attempts+1, next.UTC(), strings.TrimSpace(reason), id)
	if err != nil {
		return fmt.Errorf("schedule peer delivery retry: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check peer delivery retry: %w", err)
	}
	if changed == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) PeerPullCursor(ctx context.Context, peerID string) (time.Time, error) {
	var cursor time.Time
	err := s.serverRead().QueryRowContext(ctx, s.Bind(`SELECT last_pull_at FROM peer_sync_state WHERE peer_id = ?`), peerID).Scan(&cursor)
	if err != nil {
		return time.Time{}, err
	}
	return cursor.UTC(), nil
}

func (s *Store) SavePeerPullCursor(ctx context.Context, peerID string, cursor time.Time) error {
	err := s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM peer_sync_state WHERE peer_id = ?`), peerID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO peer_sync_state (peer_id, last_pull_at) VALUES (?, ?)`), peerID, cursor.UTC())
		return err
	})
	if err != nil {
		return fmt.Errorf("save peer pull cursor: %w", err)
	}
	return nil
}
