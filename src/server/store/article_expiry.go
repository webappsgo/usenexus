package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

type expiredArticleBody struct {
	messageID string
	bodyPath  string
}

type expiredArticleMembership struct {
	groupID   string
	messageID string
}

// ExpireGroupArticles removes articles after every group that retains them has
// reached its configured retention period and removes their spool files.
func (s *Store) ExpireGroupArticles(ctx context.Context, spoolRoot string, now time.Time) (int, error) {
	if s == nil {
		return 0, errors.New("database store is required")
	}
	s.articleExpiryMu.Lock()
	defer s.articleExpiryMu.Unlock()
	if spoolRoot == "" {
		return 0, errors.New("article spool directory is required")
	}
	spoolRoot, err := filepath.Abs(spoolRoot)
	if err != nil {
		return 0, fmt.Errorf("resolve article spool directory: %w", err)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	var expired []expiredArticleBody
	var expiredMemberships []expiredArticleMembership
	var expiredCount int
	err = s.WriteWithTimeout(ctx, ServerOwner, 30*time.Minute, func(ctx context.Context, tx WriteTx) error {
		groups, err := tx.QueryContext(ctx, s.Bind(`SELECT id, retention_days FROM groups WHERE retention_days > 0`))
		if err != nil {
			return fmt.Errorf("list groups with article retention: %w", err)
		}
		type retainedGroup struct {
			id   string
			days int
		}
		var retainedGroups []retainedGroup
		for groups.Next() {
			var group retainedGroup
			if err := groups.Scan(&group.id, &group.days); err != nil {
				_ = groups.Close()
				return fmt.Errorf("read group article retention: %w", err)
			}
			retainedGroups = append(retainedGroups, group)
		}
		if err := groups.Err(); err != nil {
			_ = groups.Close()
			return fmt.Errorf("iterate groups with article retention: %w", err)
		}
		if err := groups.Close(); err != nil {
			return fmt.Errorf("close group article retention rows: %w", err)
		}
		expiredByID := make(map[string]string)
		for _, group := range retainedGroups {
			cutoff := now.AddDate(0, 0, -group.days)
			rows, err := tx.QueryContext(ctx, s.Bind(`SELECT a.message_id, a.body_path FROM articles a JOIN group_articles ga ON ga.message_id = a.message_id WHERE ga.group_id = ? AND a.state = 'active' AND a.created_at < ?`), group.id, cutoff)
			if err != nil {
				return fmt.Errorf("list expired articles for group %s: %w", group.id, err)
			}
			var groupMessages []string
			for rows.Next() {
				var messageID, bodyPath string
				if err := rows.Scan(&messageID, &bodyPath); err != nil {
					_ = rows.Close()
					return fmt.Errorf("read expired article for group %s: %w", group.id, err)
				}
				groupMessages = append(groupMessages, messageID)
				if _, exists := expiredByID[messageID]; !exists {
					expiredByID[messageID] = bodyPath
				}
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return fmt.Errorf("iterate expired articles for group %s: %w", group.id, err)
			}
			if err := rows.Close(); err != nil {
				return fmt.Errorf("close expired article rows for group %s: %w", group.id, err)
			}
			for _, messageID := range groupMessages {
				expiredMemberships = append(expiredMemberships, expiredArticleMembership{groupID: group.id, messageID: messageID})
				if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM moderation_link_tokens WHERE queue_id IN (SELECT id FROM moderation_queue WHERE group_id = ? AND message_id = ?)`), group.id, messageID); err != nil {
					return fmt.Errorf("remove expired moderation links for article %s in group %s: %w", messageID, group.id, err)
				}
				for _, table := range []string{"article_delivery_fanout", "moderation_queue"} {
					if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM `+table+` WHERE group_id = ? AND message_id = ?`), group.id, messageID); err != nil {
						return fmt.Errorf("remove expired article %s from group %s in %s: %w", messageID, group.id, table, err)
					}
				}
				if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM group_articles WHERE group_id = ? AND message_id = ?`), group.id, messageID); err != nil {
					return fmt.Errorf("expire article %s from group %s: %w", messageID, group.id, err)
				}
			}
		}
		orderedIDs := make([]string, 0, len(expiredByID))
		for messageID := range expiredByID {
			orderedIDs = append(orderedIDs, messageID)
		}
		sort.Strings(orderedIDs)
		for _, messageID := range orderedIDs {
			bodyPath := expiredByID[messageID]
			var references int
			if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM group_articles WHERE message_id = ?`), messageID).Scan(&references); err != nil {
				return fmt.Errorf("check remaining group references for article %s: %w", messageID, err)
			}
			if references > 0 {
				continue
			}
			digest := fmt.Sprintf("%x", sha256.Sum256([]byte(messageID)))
			expectedPath := filepath.Join(spoolRoot, digest[:2], digest[2:4], digest)
			if filepath.Clean(bodyPath) != filepath.Clean(expectedPath) {
				return fmt.Errorf("article %s has a spool path outside its content-addressed location", messageID)
			}
			if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM moderation_link_tokens WHERE queue_id IN (SELECT id FROM moderation_queue WHERE message_id = ?)`), messageID); err != nil {
				return fmt.Errorf("remove expired moderation links for article %s: %w", messageID, err)
			}
			for _, table := range []string{"peer_outbound_deliveries", "article_delivery_fanout", "moderation_queue"} {
				if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM `+table+` WHERE message_id = ?`), messageID); err != nil {
					return fmt.Errorf("remove expired article %s from %s: %w", messageID, table, err)
				}
			}
			if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM articles WHERE message_id = ?`), messageID); err != nil {
				return fmt.Errorf("delete expired article %s: %w", messageID, err)
			}
			expired = append(expired, expiredArticleBody{messageID: messageID, bodyPath: expectedPath})
			expiredCount++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	var cleanupErr error
	if len(expiredMemberships) > 0 {
		sort.Slice(expiredMemberships, func(i, j int) bool {
			if expiredMemberships[i].groupID == expiredMemberships[j].groupID {
				return expiredMemberships[i].messageID < expiredMemberships[j].messageID
			}
			return expiredMemberships[i].groupID < expiredMemberships[j].groupID
		})
		cleanupErr = s.WriteWithTimeout(ctx, UsersOwner, 30*time.Minute, func(ctx context.Context, tx WriteTx) error {
			for _, membership := range expiredMemberships {
				for _, table := range []string{"outbound_deliveries", "digest_queue"} {
					if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM `+table+` WHERE message_id = ? AND group_id = ?`), membership.messageID, membership.groupID); err != nil {
						return fmt.Errorf("remove expired article %s from group %s in %s: %w", membership.messageID, membership.groupID, table, err)
					}
				}
			}
			return nil
		})
		if cleanupErr != nil {
			cleanupErr = fmt.Errorf("remove expired article delivery records: %w", cleanupErr)
		}
	}
	var removeErr error
	for _, article := range expired {
		if err := os.Remove(article.bodyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			removeErr = errors.Join(removeErr, fmt.Errorf("remove expired article %s spool file: %w", article.messageID, err))
		}
	}
	if cleanupErr != nil || removeErr != nil {
		return expiredCount, errors.Join(cleanupErr, removeErr)
	}
	return expiredCount, nil
}
