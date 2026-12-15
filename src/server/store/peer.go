package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

var ErrPeerNotFound = errors.New("peer not found")

// Peer contains a configured NNTP feed. CredentialCiphertext is ciphertext
// produced by the server's installation key and is never included in JSON.
type Peer struct {
	ID                   string    `json:"id"`
	Hostname             string    `json:"hostname"`
	Port                 int       `json:"port"`
	TLS                  bool      `json:"tls"`
	Direction            string    `json:"direction"`
	AuthUser             string    `json:"auth_user,omitempty"`
	CredentialCiphertext []byte    `json:"-"`
	HasCredentials       bool      `json:"has_credentials"`
	Wildmat              string    `json:"wildmat"`
	Enabled              bool      `json:"enabled"`
	CreatedAt            time.Time `json:"created_at"`
}

const peerColumns = `id, hostname, port, tls, direction, auth_user, auth_pass_ciphertext, wildmat, enabled, created_at`

func validatePeer(peer Peer) error {
	host := strings.TrimSpace(peer.Hostname)
	if host == "" || len(host) > 253 || strings.ContainsAny(host, "/\\@?# \t\r\n") {
		return errors.New("peer hostname is invalid")
	}
	if net.ParseIP(strings.Trim(host, "[]")) == nil {
		for _, label := range strings.Split(host, ".") {
			if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
				return errors.New("peer hostname is invalid")
			}
			for _, char := range label {
				if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '-' {
					return errors.New("peer hostname is invalid")
				}
			}
		}
	}
	if peer.Port < 1 || peer.Port > 65535 {
		return errors.New("peer port must be between 1 and 65535")
	}
	if peer.Direction != "in" && peer.Direction != "out" && peer.Direction != "both" {
		return errors.New("peer direction must be in, out, or both")
	}
	if len(peer.AuthUser) > 255 || strings.ContainsAny(peer.AuthUser, "\x00\r\n") {
		return errors.New("peer authentication username is invalid")
	}
	if len(peer.Wildmat) > 2048 || strings.ContainsAny(peer.Wildmat, "\x00\r\n") {
		return errors.New("peer group filter is invalid")
	}
	if len(peer.CredentialCiphertext) > 4096 {
		return errors.New("encrypted peer credential is too large")
	}
	return nil
}

func scanPeer(row interface{ Scan(...any) error }) (Peer, error) {
	var peer Peer
	var tlsEnabled, enabled int
	err := row.Scan(&peer.ID, &peer.Hostname, &peer.Port, &tlsEnabled, &peer.Direction, &peer.AuthUser, &peer.CredentialCiphertext, &peer.Wildmat, &enabled, &peer.CreatedAt)
	peer.TLS = tlsEnabled != 0
	peer.Enabled = enabled != 0
	peer.HasCredentials = len(peer.CredentialCiphertext) > 0
	return peer, err
}

// CreatePeer stores a peer definition. The caller must encrypt any credential
// with the installation key before placing it in CredentialCiphertext.
func (s *Store) CreatePeer(ctx context.Context, peer Peer) (Peer, error) {
	if err := validatePeer(peer); err != nil {
		return Peer{}, err
	}
	if peer.ID == "" {
		id, err := newID()
		if err != nil {
			return Peer{}, err
		}
		peer.ID = id
	}
	peer.Hostname = strings.ToLower(strings.TrimSpace(peer.Hostname))
	if peer.Wildmat == "" {
		peer.Wildmat = "*"
	}
	result, err := s.execWriteServer(ctx, s.Bind(`INSERT INTO peers (id, hostname, port, tls, direction, auth_user, auth_pass_ciphertext, wildmat, enabled) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`), peer.ID, peer.Hostname, peer.Port, peer.TLS, peer.Direction, peer.AuthUser, nullableBytes(peer.CredentialCiphertext), peer.Wildmat, peer.Enabled)
	if err != nil {
		return Peer{}, fmt.Errorf("create peer: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return Peer{}, err
	}
	return s.PeerByID(ctx, peer.ID)
}

// PeerByID returns a peer and encrypted credential bytes, never plaintext.
func (s *Store) PeerByID(ctx context.Context, id string) (Peer, error) {
	if strings.TrimSpace(id) == "" {
		return Peer{}, ErrPeerNotFound
	}
	var peer Peer
	err := s.Read(ctx, ServerOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		var queryErr error
		peer, queryErr = scanPeer(db.QueryRowContext(ctx, s.Bind(`SELECT `+peerColumns+` FROM peers WHERE id = ?`), id))
		return queryErr
	})
	if errors.Is(err, sql.ErrNoRows) {
		return Peer{}, ErrPeerNotFound
	}
	if err != nil {
		return Peer{}, fmt.Errorf("read peer: %w", err)
	}
	return peer, nil
}

// ListPeers returns peer definitions without exposing plaintext credentials.
func (s *Store) ListPeers(ctx context.Context) ([]Peer, error) {
	peers := make([]Peer, 0)
	err := s.Read(ctx, ServerOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		rows, err := db.QueryContext(ctx, s.Bind(`SELECT `+peerColumns+` FROM peers ORDER BY hostname, port, id`))
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			peer, err := scanPeer(rows)
			if err != nil {
				return err
			}
			peers = append(peers, peer)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("list peers: %w", err)
	}
	return peers, nil
}

// UpdatePeer updates settings. A nil CredentialCiphertext preserves the
// stored ciphertext; a non-nil value replaces it.
func (s *Store) UpdatePeer(ctx context.Context, peer Peer) (Peer, error) {
	if strings.TrimSpace(peer.ID) == "" {
		return Peer{}, ErrPeerNotFound
	}
	if err := validatePeer(peer); err != nil {
		return Peer{}, err
	}
	peer.Hostname = strings.ToLower(strings.TrimSpace(peer.Hostname))
	if peer.Wildmat == "" {
		peer.Wildmat = "*"
	}
	var result sql.Result
	var err error
	if peer.CredentialCiphertext == nil {
		result, err = s.execWriteServer(ctx, s.Bind(`UPDATE peers SET hostname = ?, port = ?, tls = ?, direction = ?, auth_user = ?, wildmat = ?, enabled = ? WHERE id = ?`), peer.Hostname, peer.Port, peer.TLS, peer.Direction, peer.AuthUser, peer.Wildmat, peer.Enabled, peer.ID)
	} else {
		result, err = s.execWriteServer(ctx, s.Bind(`UPDATE peers SET hostname = ?, port = ?, tls = ?, direction = ?, auth_user = ?, auth_pass_ciphertext = ?, wildmat = ?, enabled = ? WHERE id = ?`), peer.Hostname, peer.Port, peer.TLS, peer.Direction, peer.AuthUser, peer.CredentialCiphertext, peer.Wildmat, peer.Enabled, peer.ID)
	}
	if err != nil {
		return Peer{}, fmt.Errorf("update peer: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return Peer{}, fmt.Errorf("check peer update: %w", err)
	}
	if changed == 0 {
		return Peer{}, ErrPeerNotFound
	}
	return s.PeerByID(ctx, peer.ID)
}

func (s *Store) DeletePeer(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return ErrPeerNotFound
	}
	var result sql.Result
	err := s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM peer_outbound_deliveries WHERE peer_id = ?`), id); err != nil {
			return fmt.Errorf("delete queued peer deliveries: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM peer_sync_state WHERE peer_id = ?`), id); err != nil {
			return fmt.Errorf("delete peer sync state: %w", err)
		}
		var err error
		result, err = tx.ExecContext(ctx, s.Bind(`DELETE FROM peers WHERE id = ?`), id)
		return err
	})
	if err != nil {
		return fmt.Errorf("delete peer: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check peer deletion: %w", err)
	}
	if changed == 0 {
		return ErrPeerNotFound
	}
	return nil
}

func nullableBytes(value []byte) any {
	if value == nil {
		return nil
	}
	return value
}
