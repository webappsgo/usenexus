package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

var ErrPrimaryAdmin = errors.New("primary administrator cannot be deleted")
var ErrLastActiveAdmin = errors.New("cannot disable the final active administrator")
var ErrAdminSessionRevocationPending = errors.New("administrator session revocation is pending")

func (s *Store) DeleteAdminSessions(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("administrator ID is required")
	}
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM admin_sessions WHERE admin_id = ?`), id)
		return err
	})
}

func (s *Store) SetAdminDisabled(ctx context.Context, id string, disabled bool) (bool, int64, error) {
	if id == "" {
		return false, 0, sql.ErrNoRows
	}
	value := 0
	if disabled {
		value = 1
	}
	changed := false
	if err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		var current int
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT disabled FROM admins WHERE id = ?`), id).Scan(&current); err != nil {
			return err
		}
		changed = (current != 0) != disabled
		if changed && disabled {
			var active int
			if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM admins WHERE disabled = 0`)).Scan(&active); err != nil {
				return err
			}
			if active <= 1 {
				return ErrLastActiveAdmin
			}
		}
		if changed {
			if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE admins SET disabled = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`), value, id); err != nil {
				return err
			}
		}
		if disabled {
			if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM tokens WHERE owner_type = 'admin' AND owner_id = ?`), id); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		if errors.Is(err, ErrLastActiveAdmin) || errors.Is(err, sql.ErrNoRows) {
			return false, 0, err
		}
		return false, 0, fmt.Errorf("update administrator state: %w", err)
	}
	var revoked int64
	if disabled {
		if err := s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
			if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM admin_sessions WHERE admin_id = ? AND expires_at > CURRENT_TIMESTAMP`), id).Scan(&revoked); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM admin_sessions WHERE admin_id = ?`), id)
			return err
		}); err != nil {
			return changed, 0, fmt.Errorf("%w: %w", ErrAdminSessionRevocationPending, err)
		}
	}
	return changed, revoked, nil
}

func (s *Store) DeleteAdmin(ctx context.Context, id string) error {
	if id == "" {
		return sql.ErrNoRows
	}
	err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		var primary bool
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT is_primary FROM admins WHERE id = ?`), id).Scan(&primary); err != nil {
			return err
		}
		if primary {
			return ErrPrimaryAdmin
		}
		for _, query := range []string{
			`DELETE FROM tokens WHERE owner_type = 'admin' AND owner_id = ?`,
			`DELETE FROM admin_recovery_keys WHERE admin_id = ?`,
			`DELETE FROM passkeys WHERE user_type = 'admin' AND owner_id = ?`,
			`DELETE FROM admin_preferences WHERE admin_id = ?`,
			`DELETE FROM admin_notifications WHERE admin_id = ?`,
			`DELETE FROM name_registry WHERE owner_type = 'admin' AND owner_id = ?`,
		} {
			if _, err := tx.ExecContext(ctx, s.Bind(query), id); err != nil {
				return err
			}
		}
		result, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM admins WHERE id = ? AND is_primary = 0`), id)
		if err != nil {
			return err
		}
		return requireOneRow(result)
	})
	if err != nil {
		return fmt.Errorf("delete administrator account: %w", err)
	}
	if err := s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM admin_sessions WHERE admin_id = ?`), id)
		return err
	}); err != nil {
		return fmt.Errorf("revoke deleted administrator sessions: %w", err)
	}
	return nil
}

// ChangeAdminPassword stores a new password and revokes the administrator's
// bearer tokens and sessions.
func (s *Store) ChangeAdminPassword(ctx context.Context, id, passwordHash string) error {
	if id == "" || passwordHash == "" {
		return errors.New("administrator ID and password hash are required")
	}
	if err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		result, err := tx.ExecContext(ctx, s.Bind(`UPDATE admins SET password_hash = ?, password_changed_at = CURRENT_TIMESTAMP, temporary_password = 0, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND disabled = 0`), passwordHash, id)
		if err != nil {
			return err
		}
		if err := requireOneRow(result); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.Bind(`DELETE FROM tokens WHERE owner_type = 'admin' AND owner_id = ?`), id)
		return err
	}); err != nil {
		return fmt.Errorf("update administrator password: %w", err)
	}
	if err := s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM admin_sessions WHERE admin_id = ?`), id)
		return err
	}); err != nil {
		return fmt.Errorf("revoke administrator sessions after password change: %w", err)
	}
	return nil
}
