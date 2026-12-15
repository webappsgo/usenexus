package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type GroupModerator struct {
	UserID   string `json:"user_id"`
	Username string `json:"username"`
}

var ErrIneligibleGroupModerator = errors.New("moderator must be an active verified user")

func (s *Store) ListGroupModerators(ctx context.Context, groupID string) ([]GroupModerator, error) {
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT m.user_id, u.username FROM moderators m JOIN users u ON u.id = m.user_id WHERE m.group_id = ? ORDER BY u.username`), groupID)
	if err != nil {
		return nil, fmt.Errorf("list group moderators: %w", err)
	}
	defer func() { _ = rows.Close() }()
	moderators := make([]GroupModerator, 0)
	for rows.Next() {
		var moderator GroupModerator
		if err := rows.Scan(&moderator.UserID, &moderator.Username); err != nil {
			return nil, err
		}
		moderators = append(moderators, moderator)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read group moderators: %w", err)
	}
	return moderators, nil
}

func (s *Store) SetGroupModerator(ctx context.Context, groupID, userID, grantedBy string, enabled bool) error {
	if groupID == "" || userID == "" || grantedBy == "" {
		return errors.New("group moderator identity is incomplete")
	}
	var groupExists bool
	if err := s.serverRead().QueryRowContext(ctx, s.Bind(`SELECT EXISTS (SELECT 1 FROM groups WHERE id = ?)`), groupID).Scan(&groupExists); err != nil {
		return fmt.Errorf("check group for moderator assignment: %w", err)
	}
	if !groupExists {
		return sql.ErrNoRows
	}
	if enabled {
		var eligible bool
		if err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT EXISTS (SELECT 1 FROM users WHERE id = ? AND verified = 1 AND suspended = 0)`), userID).Scan(&eligible); err != nil {
			return fmt.Errorf("check user for moderator assignment: %w", err)
		}
		if !eligible {
			return ErrIneligibleGroupModerator
		}
		if err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
			_, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO moderators (user_id, group_id, granted_by) VALUES (?, ?, ?) ON CONFLICT (user_id, group_id) DO NOTHING`), userID, groupID, grantedBy)
			return err
		}); err != nil {
			return fmt.Errorf("grant group moderator role: %w", err)
		}
		return nil
	}
	if err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM moderators WHERE user_id = ? AND group_id = ?`), userID, groupID)
		return err
	}); err != nil {
		return fmt.Errorf("revoke group moderator role: %w", err)
	}
	return nil
}
