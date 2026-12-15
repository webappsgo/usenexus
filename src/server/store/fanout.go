package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

type ArticleFanout struct {
	MessageID string
	GroupID   string
}

type DigestArticle struct {
	MessageID string
	Subject   string
	Sender    string
	Date      time.Time
	Raw       []byte
}

type DigestDelivery struct {
	UserID       string
	GroupID      string
	Group        string
	Window       string
	To           string
	ReplyTo      string
	HeaderPrefix string
	FooterText   string
	ItemIDs      []string
	Attempts     int
	Articles     []DigestArticle
}

func (s *Store) PendingArticleFanout(ctx context.Context, limit int) (fanout []ArticleFanout, resultErr error) {
	if limit < 1 || limit > 500 {
		limit = 50
	}
	rows, err := s.serverRead().QueryContext(ctx, s.Bind(`SELECT message_id, group_id FROM article_delivery_fanout WHERE delivered_at IS NULL ORDER BY created_at, message_id, group_id LIMIT ?`), limit)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close pending article fanout rows: %w", err))
		}
	}()
	for rows.Next() {
		var item ArticleFanout
		if err := rows.Scan(&item.MessageID, &item.GroupID); err != nil {
			return nil, err
		}
		fanout = append(fanout, item)
	}
	return fanout, rows.Err()
}

func (s *Store) FanoutArticle(ctx context.Context, item ArticleFanout) error {
	s.articleExpiryMu.Lock()
	defer s.articleExpiryMu.Unlock()
	var member bool
	if err := s.serverRead().QueryRowContext(ctx, s.Bind(`SELECT EXISTS (SELECT 1 FROM group_articles ga JOIN articles a ON a.message_id = ga.message_id WHERE ga.message_id = ? AND ga.group_id = ? AND a.state = 'active')`), item.MessageID, item.GroupID).Scan(&member); err != nil {
		return fmt.Errorf("check article group membership before fanout: %w", err)
	}
	if !member {
		if _, err := s.execWriteServer(ctx, s.Bind(`DELETE FROM article_delivery_fanout WHERE message_id = ? AND group_id = ?`), item.MessageID, item.GroupID); err != nil {
			return fmt.Errorf("discard stale article fanout: %w", err)
		}
		return nil
	}
	authorIsModerator, err := s.articleAuthorIsModerator(ctx, item.MessageID, item.GroupID)
	if err != nil {
		return fmt.Errorf("check announcement article author: %w", err)
	}
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT subscriptions.user_id, subscriptions.delivery_mode FROM subscriptions JOIN users ON users.id = subscriptions.user_id WHERE subscriptions.group_id = ? AND subscriptions.confirmed = 1 AND subscriptions.delivery_mode IN ('realtime', 'digest', 'announcement') AND users.verified = 1 AND users.suspended = 0`), item.GroupID)
	if err != nil {
		return fmt.Errorf("read article subscribers: %w", err)
	}
	type recipient struct{ userID, mode string }
	recipients := make([]recipient, 0)
	for rows.Next() {
		var value recipient
		if err := rows.Scan(&value.userID, &value.mode); err != nil {
			closeErr := rows.Close()
			return errors.Join(fmt.Errorf("scan article subscriber: %w", err), closeErr)
		}
		recipients = append(recipients, value)
	}
	if err := rows.Err(); err != nil {
		closeErr := rows.Close()
		return errors.Join(fmt.Errorf("iterate article subscribers: %w", err), closeErr)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		for _, recipient := range recipients {
			if recipient.mode == "announcement" && !authorIsModerator {
				continue
			}
			if recipient.mode == "realtime" || recipient.mode == "announcement" {
				id := fmt.Sprintf("%x", sha256.Sum256([]byte(item.MessageID+"\x00"+item.GroupID+"\x00"+recipient.userID)))
				if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO outbound_deliveries (id, message_id, group_id, user_id) VALUES (?, ?, ?, ?) ON CONFLICT (message_id, user_id) DO NOTHING`), id, item.MessageID, item.GroupID, recipient.userID); err != nil {
					return fmt.Errorf("queue article delivery: %w", err)
				}
			} else {
				id := fmt.Sprintf("%x", sha256.Sum256([]byte("digest\x00"+item.MessageID+"\x00"+item.GroupID+"\x00"+recipient.userID)))
				if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO digest_queue (id, message_id, group_id, user_id) VALUES (?, ?, ?, ?) ON CONFLICT (message_id, group_id, user_id) DO NOTHING`), id, item.MessageID, item.GroupID, recipient.userID); err != nil {
					return fmt.Errorf("queue digest article: %w", err)
				}
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`UPDATE article_delivery_fanout SET delivered_at = CURRENT_TIMESTAMP WHERE message_id = ? AND group_id = ? AND delivered_at IS NULL`), item.MessageID, item.GroupID)
		return err
	})
}

func (s *Store) articleAuthorIsModerator(ctx context.Context, messageID, groupID string) (bool, error) {
	var authorUserID, origin string
	if err := s.serverRead().QueryRowContext(ctx, s.Bind(`SELECT author_user_id, origin FROM articles WHERE message_id = ?`), messageID).Scan(&authorUserID, &origin); err != nil {
		return false, fmt.Errorf("read authenticated article author: %w", err)
	}
	if authorUserID == "" || (origin != "nntp" && origin != "email") {
		return false, nil
	}
	var orgID string
	if err := s.serverRead().QueryRowContext(ctx, s.Bind(`SELECT org_id FROM groups WHERE id = ?`), groupID).Scan(&orgID); err != nil {
		return false, fmt.Errorf("read announcement group: %w", err)
	}
	var eligible bool
	query := `SELECT EXISTS (SELECT 1 FROM users u WHERE u.id = ? AND u.verified = 1 AND u.suspended = 0 AND (EXISTS (SELECT 1 FROM moderators m WHERE m.user_id = u.id AND m.group_id = ?) OR EXISTS (SELECT 1 FROM org_members om WHERE om.user_id = u.id AND om.org_id = ? AND om.role IN ('owner', 'admin', 'moderator'))))`
	if err := s.usersRead().QueryRowContext(ctx, s.Bind(query), authorUserID, groupID, orgID).Scan(&eligible); err != nil {
		return false, fmt.Errorf("check authenticated article author role: %w", err)
	}
	return eligible, nil
}

func (s *Store) ProcessArticleFanout(ctx context.Context, limit int) (int, error) {
	items, err := s.PendingArticleFanout(ctx, limit)
	if err != nil {
		return 0, err
	}
	processed := 0
	for _, item := range items {
		if err := s.FanoutArticle(ctx, item); err != nil {
			return processed, err
		}
		processed++
	}
	return processed, nil
}

func (s *Store) NextDigestDelivery(ctx context.Context, now, cutoff time.Time, limit int) (DigestDelivery, error) {
	if limit < 1 || limit > 10000 {
		limit = 5
	}
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT q.user_id, q.group_id FROM digest_queue q JOIN subscriptions sub ON sub.user_id = q.user_id AND sub.group_id = q.group_id JOIN users u ON u.id = q.user_id WHERE q.next_attempt_at <= ? AND sub.confirmed = 1 AND sub.delivery_mode = 'digest' AND u.verified = 1 AND u.suspended = 0 GROUP BY q.user_id, q.group_id ORDER BY MIN(q.created_at), q.user_id, q.group_id LIMIT 100`), now)
	if err != nil {
		return DigestDelivery{}, err
	}
	var delivery DigestDelivery
	for rows.Next() {
		var candidate DigestDelivery
		if err := rows.Scan(&candidate.UserID, &candidate.GroupID); err != nil {
			return DigestDelivery{}, errors.Join(err, rows.Close())
		}
		var oldest time.Time
		if err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT created_at FROM digest_queue WHERE user_id = ? AND group_id = ? ORDER BY created_at, id LIMIT 1`), candidate.UserID, candidate.GroupID).Scan(&oldest); err != nil {
			return DigestDelivery{}, errors.Join(err, rows.Close())
		}
		settings, err := s.GroupDigestSettings(ctx, candidate.GroupID)
		if err != nil {
			return DigestDelivery{}, errors.Join(err, rows.Close())
		}
		due := false
		switch settings.Window {
		case "daily":
			due = !oldest.After(cutoff)
		case "weekly":
			due = !oldest.After(now.Add(-7 * 24 * time.Hour))
		case "threshold":
			due, err = s.digestThresholdReached(ctx, candidate.UserID, candidate.GroupID, settings)
			if err != nil {
				return DigestDelivery{}, errors.Join(err, rows.Close())
			}
		default:
			return DigestDelivery{}, errors.Join(fmt.Errorf("unknown digest window %q for group %s", settings.Window, candidate.GroupID), rows.Close())
		}
		if due {
			delivery = candidate
			delivery.Window = settings.Window
			break
		}
	}
	if err := rows.Err(); err != nil {
		return DigestDelivery{}, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return DigestDelivery{}, err
	}
	if delivery.UserID == "" {
		return DigestDelivery{}, sql.ErrNoRows
	}
	queueQuery := `SELECT q.id, q.message_id, q.attempts FROM digest_queue q JOIN subscriptions sub ON sub.user_id = q.user_id AND sub.group_id = q.group_id JOIN users u ON u.id = q.user_id WHERE q.user_id = ? AND q.group_id = ? AND q.next_attempt_at <= ? AND sub.confirmed = 1 AND sub.delivery_mode = 'digest' AND u.verified = 1 AND u.suspended = 0`
	queueArgs := []any{delivery.UserID, delivery.GroupID, now}
	switch delivery.Window {
	case "daily":
		queueQuery += ` AND q.created_at <= ?`
		queueArgs = append(queueArgs, cutoff)
	case "weekly":
		queueQuery += ` AND q.created_at <= ?`
		queueArgs = append(queueArgs, now.Add(-7*24*time.Hour))
	}
	queueQuery += ` ORDER BY q.created_at, q.id LIMIT ?`
	queueArgs = append(queueArgs, limit)
	rows, err = s.usersRead().QueryContext(ctx, s.Bind(queueQuery), queueArgs...)
	if err != nil {
		return DigestDelivery{}, fmt.Errorf("list due digest articles: %w", err)
	}
	messageIDs := make([]string, 0, limit)
	delivery.ItemIDs = make([]string, 0, limit)
	for rows.Next() {
		var id, messageID string
		var attempts int
		if err := rows.Scan(&id, &messageID, &attempts); err != nil {
			return DigestDelivery{}, errors.Join(err, rows.Close())
		}
		delivery.ItemIDs = append(delivery.ItemIDs, id)
		messageIDs = append(messageIDs, messageID)
		if attempts > delivery.Attempts {
			delivery.Attempts = attempts
		}
	}
	if err := rows.Err(); err != nil {
		return DigestDelivery{}, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return DigestDelivery{}, err
	}
	if len(delivery.ItemIDs) == 0 {
		return DigestDelivery{}, sql.ErrNoRows
	}
	if err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT email FROM users WHERE id = ? AND verified = 1 AND suspended = 0`), delivery.UserID).Scan(&delivery.To); err != nil {
		return DigestDelivery{}, fmt.Errorf("read digest subscriber email: %w", err)
	}
	if err := s.serverRead().QueryRowContext(ctx, s.Bind(`SELECT name, reply_to, header_prefix, footer_text FROM groups WHERE id = ?`), delivery.GroupID).Scan(&delivery.Group, &delivery.ReplyTo, &delivery.HeaderPrefix, &delivery.FooterText); err != nil {
		return DigestDelivery{}, fmt.Errorf("read digest group: %w", err)
	}
	placeholders := strings.TrimRight(strings.Repeat("?,", len(messageIDs)), ",")
	args := make([]any, 0, len(messageIDs)+1)
	args = append(args, delivery.GroupID)
	for _, id := range messageIDs {
		args = append(args, id)
	}
	articleRows, err := s.serverRead().QueryContext(ctx, s.Bind(`SELECT a.message_id, a.subject, a.sender, a.created_at, a.body_path FROM articles a JOIN group_articles ga ON ga.message_id = a.message_id WHERE ga.group_id = ? AND a.state = 'active' AND a.message_id IN (`+placeholders+`) ORDER BY a.created_at, a.message_id`), args...)
	if err != nil {
		return DigestDelivery{}, fmt.Errorf("read digest article metadata: %w", err)
	}
	articles := make(map[string]DigestArticle, len(messageIDs))
	for articleRows.Next() {
		var article DigestArticle
		var bodyPath string
		if err := articleRows.Scan(&article.MessageID, &article.Subject, &article.Sender, &article.Date, &bodyPath); err != nil {
			return DigestDelivery{}, errors.Join(err, articleRows.Close())
		}
		article.Raw, err = os.ReadFile(bodyPath)
		if err != nil {
			return DigestDelivery{}, errors.Join(fmt.Errorf("read digest article %s: %w", article.MessageID, err), articleRows.Close())
		}
		articles[article.MessageID] = article
	}
	if err := articleRows.Err(); err != nil {
		return DigestDelivery{}, errors.Join(err, articleRows.Close())
	}
	if err := articleRows.Close(); err != nil {
		return DigestDelivery{}, err
	}
	delivery.Articles = make([]DigestArticle, 0, len(messageIDs))
	for _, messageID := range messageIDs {
		if article, ok := articles[messageID]; ok {
			delivery.Articles = append(delivery.Articles, article)
		}
	}
	return delivery, nil
}

func (s *Store) digestThresholdReached(ctx context.Context, userID, groupID string, settings DigestSettings) (bool, error) {
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT message_id FROM digest_queue WHERE user_id = ? AND group_id = ? ORDER BY created_at, id`), userID, groupID)
	if err != nil {
		return false, fmt.Errorf("read digest threshold queue: %w", err)
	}
	messageIDs := make([]string, 0)
	for rows.Next() {
		var messageID string
		if err := rows.Scan(&messageID); err != nil {
			return false, errors.Join(err, rows.Close())
		}
		messageIDs = append(messageIDs, messageID)
	}
	if err := rows.Err(); err != nil {
		return false, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return false, err
	}
	if settings.CountThreshold > 0 && len(messageIDs) >= settings.CountThreshold {
		return true, nil
	}
	if settings.SizeThreshold <= 0 || len(messageIDs) == 0 {
		return false, nil
	}
	var total int64
	for _, messageID := range messageIDs {
		var bodyPath string
		if err := s.serverRead().QueryRowContext(ctx, s.Bind(`SELECT body_path FROM articles WHERE message_id = ?`), messageID).Scan(&bodyPath); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return false, fmt.Errorf("read digest article size: %w", err)
		}
		info, err := os.Stat(bodyPath)
		if err != nil {
			return false, fmt.Errorf("inspect digest article size: %w", err)
		}
		if info.Size() >= settings.SizeThreshold-total {
			return true, nil
		}
		total += info.Size()
	}
	return false, nil
}

func (s *Store) CompleteDigestDelivery(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM digest_queue WHERE id = ?`), id); err != nil {
				return fmt.Errorf("complete digest item: %w", err)
			}
		}
		return nil
	})
}

func (s *Store) RetryDigestDelivery(ctx context.Context, ids []string, next time.Time, sendErr string) error {
	if len(ids) == 0 {
		return errors.New("digest retry requires queue item IDs")
	}
	if len(sendErr) > 500 {
		sendErr = sendErr[:500]
	}
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE digest_queue SET attempts = attempts + 1, next_attempt_at = ?, last_error = ? WHERE id = ?`), next, sendErr, id); err != nil {
				return fmt.Errorf("retry digest item: %w", err)
			}
		}
		return nil
	})
}

func (s *Store) CleanupInactiveDigestQueue(ctx context.Context, limit int) (int, error) {
	if limit < 1 || limit > 500 {
		limit = 100
	}
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT q.id FROM digest_queue q LEFT JOIN subscriptions sub ON sub.user_id = q.user_id AND sub.group_id = q.group_id LEFT JOIN users u ON u.id = q.user_id WHERE sub.id IS NULL OR sub.confirmed <> 1 OR sub.delivery_mode <> 'digest' OR u.id IS NULL OR u.verified <> 1 OR u.suspended <> 0 ORDER BY q.created_at, q.id LIMIT ?`), limit)
	if err != nil {
		return 0, fmt.Errorf("find inactive digest items: %w", err)
	}
	ids := make([]string, 0, limit)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return 0, errors.Join(err, rows.Close())
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return 0, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if err := s.CompleteDigestDelivery(ctx, ids); err != nil {
		return 0, err
	}
	return len(ids), nil
}
