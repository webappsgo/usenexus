package store

import (
	"context"
	"fmt"
	"time"
)

type PublicArticleSitemapEntry struct {
	MessageID string
	CreatedAt time.Time
}

func (s *Store) ListPublicArticleSitemapEntries(ctx context.Context) ([]PublicArticleSitemapEntry, error) {
	query := `SELECT a.message_id, a.created_at FROM articles a JOIN group_articles ga ON ga.message_id = a.message_id JOIN groups g ON g.id = ga.group_id WHERE g.visibility = 'public' AND a.state = 'active' AND (a.expires_at IS NULL OR a.expires_at > CURRENT_TIMESTAMP) GROUP BY a.message_id, a.created_at ORDER BY a.message_id`
	rows, err := s.serverRead().QueryContext(ctx, s.Bind(query))
	if err != nil {
		return nil, fmt.Errorf("list public articles for sitemap: %w", err)
	}
	defer func() { _ = rows.Close() }()
	entries := make([]PublicArticleSitemapEntry, 0)
	for rows.Next() {
		var entry PublicArticleSitemapEntry
		if err := rows.Scan(&entry.MessageID, &entry.CreatedAt); err != nil {
			return nil, fmt.Errorf("read public article sitemap entry: %w", err)
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate public article sitemap entries: %w", err)
	}
	return entries, nil
}
