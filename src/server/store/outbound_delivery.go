package store

import (
	"context"
	"fmt"
	"time"
)

func (s *Store) rehomeOutboundDeliveries(ctx context.Context, tx WriteTx, groupID, userID string) error {
	query := `SELECT delivery.id, delivery.message_id, delivery.user_id, article_link.group_id FROM outbound_deliveries delivery JOIN group_articles article_link ON article_link.message_id = delivery.message_id JOIN subscriptions subscription ON subscription.group_id = article_link.group_id AND subscription.user_id = delivery.user_id WHERE delivery.group_id = ? AND (? = '' OR delivery.user_id = ?) AND subscription.confirmed = 1 AND subscription.delivery_mode = 'realtime' AND article_link.group_id <> ? ORDER BY delivery.id, article_link.group_id`
	targets := make(map[string]string)
	if s.combinedRead != nil {
		err := s.ReadCombined(ctx, func(ctx context.Context, conn ReadOnlyDatabase) error {
			rows, err := conn.QueryContext(ctx, s.BindCombined(query), groupID, userID, userID, groupID)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var id, messageID, targetUser, nextGroup string
				if err := rows.Scan(&id, &messageID, &targetUser, &nextGroup); err != nil {
					return err
				}
				if _, exists := targets[id]; !exists {
					targets[id] = nextGroup
				}
			}
			return rows.Err()
		})
		if err != nil {
			return fmt.Errorf("find cross-post delivery targets: %w", err)
		}
	} else {
		rows, err := s.serverRead().QueryContext(ctx, s.Bind(query), groupID, userID, userID, groupID)
		if err != nil {
			return fmt.Errorf("find cross-post delivery targets: %w", err)
		}
		for rows.Next() {
			var id, messageID, targetUser, nextGroup string
			if err := rows.Scan(&id, &messageID, &targetUser, &nextGroup); err != nil {
				if closeErr := rows.Close(); closeErr != nil {
					return fmt.Errorf("close cross-post delivery targets: %w", closeErr)
				}
				return err
			}
			if _, exists := targets[id]; !exists {
				targets[id] = nextGroup
			}
		}
		if err := rows.Err(); err != nil {
			if closeErr := rows.Close(); closeErr != nil {
				return fmt.Errorf("close cross-post delivery targets: %w", closeErr)
			}
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
	}
	for id, targetGroup := range targets {
		if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE outbound_deliveries SET group_id = ? WHERE id = ?`), targetGroup, id); err != nil {
			return fmt.Errorf("rehome cross-post delivery: %w", err)
		}
	}
	return nil
}

type OutboundDelivery struct {
	ID           string
	UserID       string
	GroupID      string
	MessageID    string
	GroupName    string
	To           string
	Subject      string
	Article      string
	ReplyTo      string
	HeaderPrefix string
	FooterText   string
	Attempts     int
}

func (s *Store) NextOutboundDelivery(ctx context.Context) (OutboundDelivery, error) {
	var delivery OutboundDelivery
	query := `SELECT d.id, d.user_id, d.group_id, d.message_id, g.name, u.email, a.subject, a.headers, g.reply_to, g.header_prefix, g.footer_text, d.attempts FROM outbound_deliveries d JOIN groups g ON g.id = d.group_id JOIN users u ON u.id = d.user_id JOIN articles a ON a.message_id = d.message_id WHERE d.next_attempt_at <= CURRENT_TIMESTAMP AND u.verified = 1 AND u.suspended = 0 ORDER BY d.next_attempt_at, d.created_at LIMIT 1`
	var err error
	if s.combinedRead != nil {
		s.combinedMu.Lock()
		defer s.combinedMu.Unlock()
		err = s.combinedRead.QueryRowContext(ctx, s.BindCombined(query)).Scan(&delivery.ID, &delivery.UserID, &delivery.GroupID, &delivery.MessageID, &delivery.GroupName, &delivery.To, &delivery.Subject, &delivery.Article, &delivery.ReplyTo, &delivery.HeaderPrefix, &delivery.FooterText, &delivery.Attempts)
	} else {
		err = s.serverRead().QueryRowContext(ctx, s.Bind(query)).Scan(&delivery.ID, &delivery.UserID, &delivery.GroupID, &delivery.MessageID, &delivery.GroupName, &delivery.To, &delivery.Subject, &delivery.Article, &delivery.ReplyTo, &delivery.HeaderPrefix, &delivery.FooterText, &delivery.Attempts)
	}
	if err != nil {
		return OutboundDelivery{}, err
	}
	return delivery, nil
}

func (s *Store) CompleteOutboundDelivery(ctx context.Context, id string) error {
	_, err := s.execWriteUsers(ctx, s.Bind(`DELETE FROM outbound_deliveries WHERE id = ?`), id)
	if err != nil {
		return fmt.Errorf("complete outbound delivery: %w", err)
	}
	return nil
}

func (s *Store) RetryOutboundDelivery(ctx context.Context, id string, attempts int, next time.Time, sendErr string) error {
	if attempts < 0 {
		attempts = 0
	}
	if len(sendErr) > 500 {
		sendErr = sendErr[:500]
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE outbound_deliveries SET attempts = ?, next_attempt_at = ?, last_error = ? WHERE id = ?`), attempts+1, next, sendErr, id)
	if err != nil {
		return fmt.Errorf("schedule outbound delivery retry: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) OutboundDeliveryCount(ctx context.Context) (int64, error) {
	var count int64
	if err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM outbound_deliveries`)).Scan(&count); err != nil {
		return 0, fmt.Errorf("count outbound deliveries: %w", err)
	}
	return count, nil
}
