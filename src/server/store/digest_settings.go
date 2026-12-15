package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type DigestSettings struct {
	Window         string `json:"window"`
	CountThreshold int    `json:"count_threshold"`
	SizeThreshold  int64  `json:"size_threshold_bytes"`
}

func DefaultDigestSettings() DigestSettings {
	return DigestSettings{Window: "daily"}
}

func (s *Store) GroupDigestSettings(ctx context.Context, groupID string) (DigestSettings, error) {
	var settings DigestSettings
	err := s.serverRead().QueryRowContext(ctx, s.Bind(`SELECT window, count_threshold, size_threshold_bytes FROM group_digest_settings WHERE group_id = ?`), groupID).Scan(&settings.Window, &settings.CountThreshold, &settings.SizeThreshold)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultDigestSettings(), nil
	}
	if err != nil {
		return DigestSettings{}, fmt.Errorf("read group digest settings: %w", err)
	}
	return settings, nil
}

func (s *Store) SaveGroupDigestSettings(ctx context.Context, groupID string, settings DigestSettings) error {
	if groupID == "" || (settings.Window != "daily" && settings.Window != "weekly" && settings.Window != "threshold") || settings.CountThreshold < 0 || settings.CountThreshold > 10000 || settings.SizeThreshold < 0 || (settings.Window == "threshold" && settings.CountThreshold == 0 && settings.SizeThreshold == 0) {
		return errors.New("group digest settings are invalid")
	}
	var exists bool
	if err := s.serverRead().QueryRowContext(ctx, s.Bind(`SELECT EXISTS (SELECT 1 FROM groups WHERE id = ?)`), groupID).Scan(&exists); err != nil {
		return fmt.Errorf("check group for digest settings: %w", err)
	}
	if !exists {
		return sql.ErrNoRows
	}
	query := s.Bind(`INSERT INTO group_digest_settings (group_id, window, count_threshold, size_threshold_bytes) VALUES (?, ?, ?, ?) ON CONFLICT (group_id) DO UPDATE SET window = excluded.window, count_threshold = excluded.count_threshold, size_threshold_bytes = excluded.size_threshold_bytes`)
	if _, err := s.execWriteServer(ctx, query, groupID, settings.Window, settings.CountThreshold, settings.SizeThreshold); err != nil {
		return fmt.Errorf("save group digest settings: %w", err)
	}
	return nil
}
