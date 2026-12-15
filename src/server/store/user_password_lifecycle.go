package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

func (s *Store) UserPasswordRequiresChange(ctx context.Context, id string, maxAgeDays int, now time.Time) (bool, error) {
	var changed sql.NullTime
	var temporary bool
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT password_changed_at, temporary_password FROM users WHERE id = ?`), id).Scan(&changed, &temporary)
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

func (s *Store) UserPasswordHistory(ctx context.Context, id string) ([]string, error) {
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT hash FROM password_history WHERE account_kind = 'user' AND account_id = ? ORDER BY created_at DESC, id DESC`), id)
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

func (s *Store) CompleteForcedUserPasswordChange(ctx context.Context, id, currentHash, nextHash, previousSessionHash string, historyCount int, nextSession UserSession, now time.Time) error {
	if id == "" || currentHash == "" || nextHash == "" || previousSessionHash == "" || historyCount < 0 || nextSession.UserID != id || nextSession.TokenHash == "" || nextSession.CSRFHash == "" || nextSession.ExpiresAt.IsZero() || nextSession.MustChangePassword {
		return errors.New("regular user password change details are invalid")
	}
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		result, err := tx.ExecContext(ctx, s.Bind(`UPDATE users SET password_hash = ?, password_changed_at = ?, temporary_password = 0, updated_at = ? WHERE id = ? AND password_hash = ? AND verified = 1 AND suspended = 0`), nextHash, now, now, id, currentHash)
		if err != nil {
			return err
		}
		if err := requireOneRow(result); err != nil {
			return err
		}
		if historyCount > 0 {
			if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO password_history (account_kind, account_id, hash, created_at) VALUES ('user', ?, ?, ?)`), id, currentHash, now); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM password_history WHERE account_kind = 'user' AND account_id = ? AND id NOT IN (SELECT id FROM password_history WHERE account_kind = 'user' AND account_id = ? ORDER BY created_at DESC, id DESC LIMIT ?)`), id, id, historyCount); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM tokens WHERE owner_type = 'user' AND owner_id = ?`), id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_sessions WHERE user_id = ?`), id); err != nil {
			return err
		}
		result, err = tx.ExecContext(ctx, s.Bind(`INSERT INTO user_sessions (token_hash, user_id, csrf_hash, ip_address, user_agent, expires_at, must_change_password) SELECT ?, id, ?, ?, ?, ?, 0 FROM users WHERE id = ? AND verified = 1 AND suspended = 0`), nextSession.TokenHash, nextSession.CSRFHash, nextSession.IPAddress, nextSession.UserAgent, nextSession.ExpiresAt, id)
		if err != nil {
			return err
		}
		if err := requireOneRow(result); err != nil {
			return err
		}
		return nil
	})
}

func (s *Store) ChangeUserPasswordWithHistory(ctx context.Context, id, currentHash, nextHash string, historyCount int, now time.Time) error {
	if id == "" || currentHash == "" || nextHash == "" || historyCount < 0 {
		return errors.New("regular user password change details are invalid")
	}
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		result, err := tx.ExecContext(ctx, s.Bind(`UPDATE users SET password_hash = ?, password_changed_at = ?, temporary_password = 0, updated_at = ? WHERE id = ? AND password_hash = ? AND verified = 1 AND suspended = 0`), nextHash, now, now, id, currentHash)
		if err != nil {
			return err
		}
		if err := requireOneRow(result); err != nil {
			return err
		}
		if historyCount > 0 {
			if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO password_history (account_kind, account_id, hash, created_at) VALUES ('user', ?, ?, ?)`), id, currentHash, now); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM password_history WHERE account_kind = 'user' AND account_id = ? AND id NOT IN (SELECT id FROM password_history WHERE account_kind = 'user' AND account_id = ? ORDER BY created_at DESC, id DESC LIMIT ?)`), id, id, historyCount); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM tokens WHERE owner_type = 'user' AND owner_id = ?`), id); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.Bind(`DELETE FROM user_sessions WHERE user_id = ?`), id)
		return err
	})
}

func (s *Store) CompleteUserPasswordResetWithHistory(ctx context.Context, tokenHash, currentHash, nextHash string, historyCount int, now time.Time) error {
	if tokenHash == "" || currentHash == "" || nextHash == "" || historyCount < 0 {
		return errors.New("regular user password reset details are invalid")
	}
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		var userID, storedHash string
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT u.id, u.password_hash FROM user_password_resets r JOIN users u ON u.id = r.user_id WHERE r.token_hash = ? AND r.expires_at > ? AND r.used_at IS NULL AND u.verified = 1`), tokenHash, now).Scan(&userID, &storedHash); err != nil {
			return err
		}
		if subtle.ConstantTimeCompare([]byte(storedHash), []byte(currentHash)) != 1 {
			return sql.ErrNoRows
		}
		result, err := tx.ExecContext(ctx, s.Bind(`UPDATE user_password_resets SET used_at = ? WHERE token_hash = ? AND expires_at > ? AND used_at IS NULL`), now, tokenHash, now)
		if err != nil {
			return err
		}
		if err := requireOneRow(result); err != nil {
			return err
		}
		result, err = tx.ExecContext(ctx, s.Bind(`UPDATE users SET password_hash = ?, password_changed_at = ?, temporary_password = 0, updated_at = ? WHERE id = ? AND verified = 1`), nextHash, now, now, userID)
		if err != nil {
			return err
		}
		if err := requireOneRow(result); err != nil {
			return err
		}
		if historyCount > 0 {
			if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO password_history (account_kind, account_id, hash, created_at) VALUES ('user', ?, ?, ?)`), userID, currentHash, now); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM password_history WHERE account_kind = 'user' AND account_id = ? AND id NOT IN (SELECT id FROM password_history WHERE account_kind = 'user' AND account_id = ? ORDER BY created_at DESC, id DESC LIMIT ?)`), userID, userID, historyCount); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM tokens WHERE owner_type = 'user' AND owner_id = ?`), userID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.Bind(`DELETE FROM user_sessions WHERE user_id = ?`), userID)
		return err
	})
}

func (s *Store) SetUserPasswordTemporary(ctx context.Context, id, passwordHash string, now time.Time) error {
	if id == "" || passwordHash == "" {
		return errors.New("regular user password reset details are invalid")
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE users SET password_hash = ?, password_changed_at = ?, temporary_password = 1, updated_at = ? WHERE id = ?`), passwordHash, now, now, id)
	if err != nil {
		return fmt.Errorf("set temporary regular user password: %w", err)
	}
	return requireOneRow(result)
}
