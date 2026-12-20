package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/server/peering"
)

var ErrModerationItemNotFound = errors.New("moderation item not found")
var ErrModerationLinkInvalid = errors.New("moderation link is invalid")

type ModerationLink struct {
	QueueID  string
	GroupID  string
	UserID   string
	Decision string
	Expires  time.Time
}

func (s *Store) CreateModerationLink(ctx context.Context, tokenHash string, link ModerationLink) error {
	if tokenHash == "" || link.QueueID == "" || link.GroupID == "" || link.UserID == "" || link.Decision != "approved" && link.Decision != "rejected" || !link.Expires.After(time.Now()) {
		return errors.New("moderation link is invalid")
	}
	tx, err := s.beginWrite(ctx, ServerOwner)
	if err != nil {
		return fmt.Errorf("begin moderation link creation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM moderation_link_tokens WHERE expires_at <= ? OR consumed_at IS NOT NULL`), time.Now().UTC()); err != nil {
		return fmt.Errorf("prune moderation links: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO moderation_link_tokens (token_hash, queue_id, group_id, user_id, decision, expires_at) VALUES (?, ?, ?, ?, ?, ?)`), tokenHash, link.QueueID, link.GroupID, link.UserID, link.Decision, link.Expires.UTC()); err != nil {
		return fmt.Errorf("store moderation link: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit moderation link: %w", err)
	}
	return nil
}

func (s *Store) ConsumeModerationLink(ctx context.Context, tokenHash string, now time.Time) (ModerationLink, error) {
	var link ModerationLink
	if tokenHash == "" {
		return link, ErrModerationLinkInvalid
	}
	tx, err := s.beginWrite(ctx, ServerOwner)
	if err != nil {
		return link, fmt.Errorf("begin moderation link consumption: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT queue_id, group_id, user_id, decision, expires_at FROM moderation_link_tokens WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ?`), tokenHash, now.UTC()).Scan(&link.QueueID, &link.GroupID, &link.UserID, &link.Decision, &link.Expires); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ModerationLink{}, ErrModerationLinkInvalid
		}
		return ModerationLink{}, fmt.Errorf("read moderation link: %w", err)
	}
	result, err := tx.ExecContext(ctx, s.Bind(`UPDATE moderation_link_tokens SET consumed_at = ? WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > ?`), now.UTC(), tokenHash, now.UTC())
	if err != nil {
		return ModerationLink{}, fmt.Errorf("consume moderation link: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return ModerationLink{}, err
	}
	if changed != 1 {
		return ModerationLink{}, ErrModerationLinkInvalid
	}
	if err := tx.Commit(); err != nil {
		return ModerationLink{}, fmt.Errorf("commit moderation link consumption: %w", err)
	}
	return link, nil
}

type ModerationItem struct {
	ID        string
	GroupID   string
	GroupName string
	MessageID string
	Subject   string
	Sender    string
	Reason    string
	CreatedAt time.Time
	Article   string
}

func (s *Store) ListPendingModeration(ctx context.Context, groupName string, limit int) ([]ModerationItem, error) {
	if limit < 1 || limit > 100 {
		limit = 50
	}
	query := `SELECT m.id, m.group_id, g.name, m.message_id, a.subject, a.sender, m.reason, m.created_at, a.body_path FROM moderation_queue m JOIN groups g ON g.id = m.group_id JOIN articles a ON a.message_id = m.message_id WHERE m.status = 'pending' AND (? = '' OR g.name = ?) ORDER BY m.created_at, m.id LIMIT ?`
	rows, err := s.serverRead().QueryContext(ctx, s.Bind(query), groupName, groupName, limit)
	if err != nil {
		return nil, fmt.Errorf("list pending moderation: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]ModerationItem, 0)
	for rows.Next() {
		var item ModerationItem
		var bodyPath string
		if err := rows.Scan(&item.ID, &item.GroupID, &item.GroupName, &item.MessageID, &item.Subject, &item.Sender, &item.Reason, &item.CreatedAt, &bodyPath); err != nil {
			return nil, fmt.Errorf("read moderation item: %w", err)
		}
		body, err := os.ReadFile(bodyPath)
		if err != nil {
			return nil, fmt.Errorf("read held article %s: %w", item.MessageID, err)
		}
		item.Article = string(body)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pending moderation: %w", err)
	}
	return items, nil
}

func (s *Store) ReviewModeration(ctx context.Context, id, groupID, status, reason string) (ModerationItem, error) {
	if strings.TrimSpace(id) == "" || status != "approved" && status != "rejected" || len(reason) > 500 {
		return ModerationItem{}, errors.New("moderation review is invalid")
	}
	tx, err := s.beginWrite(ctx, ServerOwner)
	if err != nil {
		return ModerationItem{}, fmt.Errorf("begin moderation review: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var item ModerationItem
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT m.id, m.group_id, g.name, m.message_id, a.subject, a.sender FROM moderation_queue m JOIN groups g ON g.id = m.group_id JOIN articles a ON a.message_id = m.message_id WHERE m.id = ? AND m.group_id = ? AND m.status = 'pending'`), id, groupID).Scan(&item.ID, &item.GroupID, &item.GroupName, &item.MessageID, &item.Subject, &item.Sender); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ModerationItem{}, ErrModerationItemNotFound
		}
		return ModerationItem{}, fmt.Errorf("read moderation item: %w", err)
	}
	if status == "approved" {
		var number int64
		if err := tx.QueryRowContext(ctx, s.Bind(`UPDATE groups SET high_water = high_water + 1 WHERE id = ? RETURNING high_water`), item.GroupID).Scan(&number); err != nil {
			return ModerationItem{}, fmt.Errorf("allocate article number: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO group_articles (group_id, message_id, article_number) VALUES (?, ?, ?)`), item.GroupID, item.MessageID, number); err != nil {
			return ModerationItem{}, fmt.Errorf("publish approved article: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO article_delivery_fanout (message_id, group_id) VALUES (?, ?) ON CONFLICT (message_id, group_id) DO NOTHING`), item.MessageID, item.GroupID); err != nil {
			return ModerationItem{}, fmt.Errorf("queue approved article delivery: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE articles SET state = 'active' WHERE message_id = ?`), item.MessageID); err != nil {
			return ModerationItem{}, fmt.Errorf("activate approved article: %w", err)
		}
		var peeringEnabled int
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT peering_enabled FROM groups WHERE id = ?`), item.GroupID).Scan(&peeringEnabled); err != nil {
			return ModerationItem{}, fmt.Errorf("read approved article peering policy: %w", err)
		}
		if peeringEnabled != 0 {
			rows, err := tx.QueryContext(ctx, s.Bind(`SELECT id, wildmat FROM peers WHERE enabled = 1 AND direction IN ('out', 'both')`))
			if err != nil {
				return ModerationItem{}, fmt.Errorf("list peers for approved article: %w", err)
			}
			type outboundPeer struct{ id, wildmat string }
			peers := make([]outboundPeer, 0)
			for rows.Next() {
				var peer outboundPeer
				if err := rows.Scan(&peer.id, &peer.wildmat); err != nil {
					if closeErr := rows.Close(); closeErr != nil {
						return ModerationItem{}, fmt.Errorf("close approved article peers: %w", closeErr)
					}
					return ModerationItem{}, err
				}
				peers = append(peers, peer)
			}
			if err := rows.Err(); err != nil {
				if closeErr := rows.Close(); closeErr != nil {
					return ModerationItem{}, fmt.Errorf("close approved article peers: %w", closeErr)
				}
				return ModerationItem{}, err
			}
			if err := rows.Close(); err != nil {
				return ModerationItem{}, err
			}
			for _, peer := range peers {
				if !peering.MatchWildmat(peer.wildmat, item.GroupName) {
					continue
				}
				queueID := peer.id + ":" + item.MessageID
				if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO peer_outbound_deliveries (id, peer_id, message_id) VALUES (?, ?, ?) ON CONFLICT (peer_id, message_id) DO NOTHING`), queueID, peer.id, item.MessageID); err != nil {
					return ModerationItem{}, fmt.Errorf("queue approved peer article: %w", err)
				}
			}
		}
	}
	result, err := tx.ExecContext(ctx, s.Bind(`UPDATE moderation_queue SET status = ?, reason = ?, reviewed_at = ? WHERE id = ? AND status = 'pending'`), status, strings.TrimSpace(reason), time.Now().UTC(), id)
	if err != nil {
		return ModerationItem{}, fmt.Errorf("update moderation review: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return ModerationItem{}, err
	}
	if changed != 1 {
		return ModerationItem{}, ErrModerationItemNotFound
	}
	if err := tx.Commit(); err != nil {
		return ModerationItem{}, fmt.Errorf("commit moderation review: %w", err)
	}
	return item, nil
}
