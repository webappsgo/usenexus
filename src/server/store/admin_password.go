package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

func (s *Store) AdminPasswordRequiresChange(ctx context.Context, id string, maxAgeDays int, now time.Time) (bool, error) {
	var changed sql.NullTime
	var temporary bool
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT password_changed_at, temporary_password FROM admins WHERE id = ?`), id).Scan(&changed, &temporary)
	if err != nil {
		return false, err
	}
	if temporary {
		return true, nil
	}
	if maxAgeDays <= 0 {
		return false, nil
	}
	return !changed.Valid || !changed.Time.Add(time.Duration(maxAgeDays)*24*time.Hour).After(now), nil
}

func (s *Store) AdminPasswordHistory(ctx context.Context, id string) ([]string, error) {
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT hash FROM password_history WHERE account_kind = 'admin' AND account_id = ? ORDER BY created_at DESC, id DESC`), id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var hashes []string
	for rows.Next() {
		var hash string
		if err := rows.Scan(&hash); err != nil {
			return nil, err
		}
		hashes = append(hashes, hash)
	}
	return hashes, rows.Err()
}

func (s *Store) CompleteAdminForcedPasswordChange(ctx context.Context, id, currentHash, nextHash string, historyCount int, now time.Time) error {
	if id == "" || currentHash == "" || nextHash == "" || historyCount < 0 {
		return errors.New("administrator password change details are invalid")
	}
	if err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		result, err := tx.ExecContext(ctx, s.Bind(`UPDATE admins SET password_hash = ?, password_changed_at = ?, temporary_password = 0, updated_at = ? WHERE id = ? AND password_hash = ? AND disabled = 0`), nextHash, now, now, id, currentHash)
		if err != nil {
			return err
		}
		if err := requireOneRow(result); err != nil {
			return err
		}
		if historyCount > 0 {
			if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO password_history (account_kind, account_id, hash, created_at) VALUES ('admin', ?, ?, ?)`), id, currentHash, now); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM password_history WHERE account_kind = 'admin' AND account_id = ? AND id NOT IN (SELECT id FROM password_history WHERE account_kind = 'admin' AND account_id = ? ORDER BY created_at DESC, id DESC LIMIT ?)`), id, id, historyCount); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, s.Bind(`DELETE FROM tokens WHERE owner_type = 'admin' AND owner_id = ?`), id)
		return err
	}); err != nil {
		return fmt.Errorf("complete forced administrator password change: %w", err)
	}
	return nil
}

func (s *Store) ChangeAdminPasswordWithHistory(ctx context.Context, id, currentHash, nextHash string, historyCount int, now time.Time, currentSessionTokenHash string) error {
	if id == "" || currentHash == "" || nextHash == "" || historyCount < 0 {
		return errors.New("administrator password change details are invalid")
	}
	if err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		result, err := tx.ExecContext(ctx, s.Bind(`UPDATE admins SET password_hash = ?, password_changed_at = ?, temporary_password = 0, updated_at = ? WHERE id = ? AND password_hash = ? AND disabled = 0`), nextHash, now, now, id, currentHash)
		if err != nil {
			return err
		}
		if err := requireOneRow(result); err != nil {
			return err
		}
		if historyCount > 0 {
			if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO password_history (account_kind, account_id, hash, created_at) VALUES ('admin', ?, ?, ?)`), id, currentHash, now); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM password_history WHERE account_kind = 'admin' AND account_id = ? AND id NOT IN (SELECT id FROM password_history WHERE account_kind = 'admin' AND account_id = ? ORDER BY created_at DESC, id DESC LIMIT ?)`), id, id, historyCount); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("update administrator password: %w", err)
	}
	if err := s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		query := `DELETE FROM admin_sessions WHERE admin_id = ?`
		args := []any{id}
		if currentSessionTokenHash != "" {
			query += ` AND token_hash <> ?`
			args = append(args, currentSessionTokenHash)
		}
		_, err := tx.ExecContext(ctx, s.Bind(query), args...)
		return err
	}); err != nil {
		return fmt.Errorf("revoke administrator sessions after password change: %w", err)
	}
	return nil
}
