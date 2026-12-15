package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrPeerControlNotFound = errors.New("peer control message not found")

type PeerControlMessage struct {
	ID           string    `json:"id"`
	MessageID    string    `json:"message_id"`
	PeerID       string    `json:"peer_id"`
	ControlType  string    `json:"control_type"`
	ControlValue string    `json:"control_value"`
	Article      string    `json:"article"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
	ReviewedAt   time.Time `json:"reviewed_at,omitempty"`
	ReviewedBy   string    `json:"reviewed_by,omitempty"`
}

func (s *Store) HoldPeerControlMessage(ctx context.Context, message PeerControlMessage) (PeerControlMessage, bool, error) {
	if message.MessageID == "" || message.PeerID == "" || message.ControlType != "newgroup" && message.ControlType != "rmgroup" && message.ControlType != "checkgroups" {
		return PeerControlMessage{}, false, errors.New("peer control message is invalid")
	}
	if existing, err := s.PeerControlMessageByMessageID(ctx, message.MessageID); err == nil {
		return existing, true, nil
	} else if !errors.Is(err, ErrPeerControlNotFound) {
		return PeerControlMessage{}, false, err
	}
	if message.ID == "" {
		id, err := newID()
		if err != nil {
			return PeerControlMessage{}, false, err
		}
		message.ID = id
	}
	message.ControlValue = strings.TrimSpace(message.ControlValue)
	message.Status = "pending"
	err := s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO peer_control_messages (id, message_id, peer_id, control_type, control_value, article, status) VALUES (?, ?, ?, ?, ?, ?, 'pending')`), message.ID, message.MessageID, message.PeerID, message.ControlType, message.ControlValue, message.Article)
		return err
	})
	if err != nil {
		if existing, lookupErr := s.PeerControlMessageByMessageID(ctx, message.MessageID); lookupErr == nil {
			return existing, true, nil
		}
		return PeerControlMessage{}, false, fmt.Errorf("hold peer control message: %w", err)
	}
	message.CreatedAt = time.Now().UTC()
	return message, false, nil
}

func (s *Store) PeerControlMessageByMessageID(ctx context.Context, messageID string) (PeerControlMessage, error) {
	return s.peerControlMessageQuery(ctx, `SELECT id, message_id, peer_id, control_type, control_value, article, status, created_at, reviewed_at, reviewed_by FROM peer_control_messages WHERE message_id = ?`, messageID)
}

func (s *Store) PeerControlMessageByID(ctx context.Context, id string) (PeerControlMessage, error) {
	return s.peerControlMessageQuery(ctx, `SELECT id, message_id, peer_id, control_type, control_value, article, status, created_at, reviewed_at, reviewed_by FROM peer_control_messages WHERE id = ?`, id)
}

func (s *Store) ListPeerControlMessages(ctx context.Context, status string) ([]PeerControlMessage, error) {
	query := `SELECT id, message_id, peer_id, control_type, control_value, article, status, created_at, reviewed_at, reviewed_by FROM peer_control_messages`
	var rows *sql.Rows
	var err error
	if status == "" {
		rows, err = s.serverRead().QueryContext(ctx, s.Bind(query+` ORDER BY created_at DESC, id`))
	} else {
		rows, err = s.serverRead().QueryContext(ctx, s.Bind(query+` WHERE status = ? ORDER BY created_at DESC, id`), status)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	messages := make([]PeerControlMessage, 0)
	for rows.Next() {
		message, err := scanPeerControlMessage(rows)
		if err != nil {
			return nil, err
		}
		messages = append(messages, message)
	}
	return messages, rows.Err()
}

func (s *Store) ReviewPeerControlMessage(ctx context.Context, id, status, reviewer string) error {
	if strings.TrimSpace(id) == "" || status != "approved" && status != "rejected" && status != "ignored" || strings.TrimSpace(reviewer) == "" {
		return errors.New("peer control review is invalid")
	}
	result, err := s.execWriteServer(ctx, s.Bind(`UPDATE peer_control_messages SET status = ?, reviewed_at = ?, reviewed_by = ? WHERE id = ? AND status = 'pending'`), status, time.Now().UTC(), strings.TrimSpace(reviewer), id)
	if err != nil {
		return fmt.Errorf("review peer control message: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 0 {
		return ErrPeerControlNotFound
	}
	return nil
}

func (s *Store) peerControlMessageQuery(ctx context.Context, query string, args ...any) (PeerControlMessage, error) {
	message, err := scanPeerControlMessage(s.serverRead().QueryRowContext(ctx, s.Bind(query), args...))
	if errors.Is(err, sql.ErrNoRows) {
		return PeerControlMessage{}, ErrPeerControlNotFound
	}
	return message, err
}

func scanPeerControlMessage(row interface{ Scan(...any) error }) (PeerControlMessage, error) {
	var message PeerControlMessage
	var reviewedAt sql.NullTime
	err := row.Scan(&message.ID, &message.MessageID, &message.PeerID, &message.ControlType, &message.ControlValue, &message.Article, &message.Status, &message.CreatedAt, &reviewedAt, &message.ReviewedBy)
	if reviewedAt.Valid {
		message.ReviewedAt = reviewedAt.Time
	}
	return message, err
}
