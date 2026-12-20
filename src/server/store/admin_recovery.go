package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

func (s *Store) HasPrimaryCredentialRecoveryStep(ctx context.Context, id, setupTokenHash string) (bool, error) {
	if id == "" || setupTokenHash == "" {
		return false, errors.New("primary administrator recovery operation is invalid")
	}
	var exists bool
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT EXISTS(SELECT 1 FROM admin_credential_recovery_steps WHERE setup_token_hash = ? AND admin_id = ?)`), setupTokenHash, id).Scan(&exists)
	return exists, err
}

func (s *Store) RecoverPrimaryAdminCredentials(ctx context.Context, id, setupTokenHash, passwordHash, tokenHash, tokenPrefix, tokenLast4 string, historyCount int, samePassword bool, now time.Time) error {
	if id == "" || setupTokenHash == "" || passwordHash == "" || tokenHash == "" || !strings.HasPrefix(tokenPrefix, "adm_") || historyCount < 0 {
		return errors.New("primary administrator recovery details are invalid")
	}
	if err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		var oldHash string
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT password_hash FROM admins WHERE id = ? AND is_primary = 1 AND disabled = 0`), id).Scan(&oldHash); err != nil {
			return err
		}
		var operationAdminID string
		operationErr := tx.QueryRowContext(ctx, s.Bind(`SELECT admin_id FROM admin_credential_recovery_steps WHERE setup_token_hash = ?`), setupTokenHash).Scan(&operationAdminID)
		operationExists := operationErr == nil
		if operationErr != nil && !errors.Is(operationErr, sql.ErrNoRows) {
			return operationErr
		}
		if operationExists && operationAdminID != id {
			return errors.New("primary administrator recovery operation owner changed")
		}
		if samePassword && !operationExists {
			return errors.New("recovery retry was not previously committed")
		}
		if operationExists && samePassword {
			if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE admins SET updated_at = ? WHERE id = ? AND is_primary = 1 AND disabled = 0`), now, id); err != nil {
				return err
			}
		} else {
			result, err := tx.ExecContext(ctx, s.Bind(`UPDATE admins SET password_hash = ?, password_changed_at = ?, temporary_password = 0, updated_at = ? WHERE id = ? AND is_primary = 1 AND disabled = 0`), passwordHash, now, now, id)
			if err != nil {
				return err
			}
			if err := requireOneRow(result); err != nil {
				return err
			}
			if historyCount > 0 {
				if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO password_history (account_kind, account_id, hash, created_at) VALUES ('admin', ?, ?, ?)`), id, oldHash, now); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM password_history WHERE account_kind = 'admin' AND account_id = ? AND id NOT IN (SELECT id FROM password_history WHERE account_kind = 'admin' AND account_id = ? ORDER BY created_at DESC, id DESC LIMIT ?)`), id, id, historyCount); err != nil {
					return err
				}
			}
		}
		if !operationExists {
			if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO admin_credential_recovery_steps (setup_token_hash, admin_id, applied_at) VALUES (?, ?, ?)`), setupTokenHash, id, now); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM tokens WHERE owner_type = 'admin' AND owner_id = ? AND name = 'profile'`), id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope) VALUES ('admin', ?, 'profile', ?, ?, ?, 'global')`), id, tokenHash, tokenPrefix, tokenLast4)
		return err
	}); err != nil {
		return err
	}
	return s.DeleteAdminSessions(ctx, id)
}

// ResetPrimaryAdminMFA removes only the primary administrator's second factors and sessions.
func (s *Store) ResetPrimaryAdminMFA(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("primary administrator ID is required")
	}
	if err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		var exists bool
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT EXISTS(SELECT 1 FROM admins WHERE id = ? AND is_primary = 1)`), id).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return errors.New("primary administrator does not exist")
		}
		queries := []struct {
			query string
			args  []any
		}{
			{`UPDATE admins SET totp_secret = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND is_primary = 1`, []any{id}},
			{`DELETE FROM admin_recovery_keys WHERE admin_id = ?`, []any{id}},
			{`DELETE FROM totp_secrets WHERE user_type = 'admin' AND user_id = ?`, []any{id}},
			{`DELETE FROM passkeys WHERE user_type = 'admin' AND owner_id = ?`, []any{id}},
			{`DELETE FROM trusted_devices WHERE user_type = 'admin' AND user_id = ?`, []any{id}},
		}
		for _, statement := range queries {
			if _, err := tx.ExecContext(ctx, s.Bind(statement.query), statement.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return s.DeleteAdminSessions(ctx, id)
}
