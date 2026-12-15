package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

var ErrUserMFAConfirmation = errors.New("user MFA confirmation does not match")
var ErrUserMFANotEnabled = errors.New("user MFA is not enabled")

// UserTOTPSecret returns the encrypted TOTP secret and its active state.
func (s *Store) UserTOTPSecret(ctx context.Context, userID string) ([]byte, bool, error) {
	var secret []byte
	var enabled bool
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT secret, enabled FROM user_totp_secrets WHERE user_id = ?`), userID).Scan(&secret, &enabled)
	if err != nil {
		return nil, false, err
	}
	return secret, enabled, nil
}

// EnableUserTOTP stores an encrypted TOTP secret and recovery-key hashes atomically.
func (s *Store) EnableUserTOTP(ctx context.Context, userID string, secret []byte, hashes []string) error {
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_totp_secrets WHERE user_id = ?`), userID); err != nil {
			return fmt.Errorf("replace user TOTP secret: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO user_totp_secrets (user_id, secret, enabled) VALUES (?, ?, 1)`), userID, secret); err != nil {
			return fmt.Errorf("enable user TOTP: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_recovery_keys WHERE user_id = ?`), userID); err != nil {
			return fmt.Errorf("replace user recovery keys: %w", err)
		}
		for _, hash := range hashes {
			id, err := newID()
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO user_recovery_keys (id, user_id, key_hash) VALUES (?, ?, ?)`), id, userID, hash); err != nil {
				return fmt.Errorf("store user recovery key: %w", err)
			}
		}
		return nil
	})
}

// ReplaceUserRecoveryKeys atomically replaces the remaining recovery keys.
func (s *Store) ReplaceUserRecoveryKeys(ctx context.Context, userID string, hashes []string) error {
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_recovery_keys WHERE user_id = ?`), userID); err != nil {
			return fmt.Errorf("remove old user recovery keys: %w", err)
		}
		for _, hash := range hashes {
			id, err := newID()
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO user_recovery_keys (id, user_id, key_hash) VALUES (?, ?, ?)`), id, userID, hash); err != nil {
				return fmt.Errorf("save user recovery key: %w", err)
			}
		}
		return nil
	})
}

// ConsumeUserRecoveryKey atomically removes and reports one matching recovery key.
func (s *Store) ConsumeUserRecoveryKey(ctx context.Context, userID, hash string) (bool, error) {
	result, err := s.execWriteUsers(ctx, s.Bind(`DELETE FROM user_recovery_keys WHERE user_id = ? AND key_hash = ?`), userID, hash)
	if err != nil {
		return false, fmt.Errorf("consume user recovery key: %w", err)
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

// DisableUserTOTP removes the user's authenticator secret and all recovery keys.
func (s *Store) DisableUserTOTP(ctx context.Context, userID string) error {
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_totp_secrets WHERE user_id = ?`), userID); err != nil {
			return fmt.Errorf("disable user TOTP: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_recovery_keys WHERE user_id = ?`), userID); err != nil {
			return fmt.Errorf("remove user recovery keys: %w", err)
		}
		return nil
	})
}

// DisableModeratedUserMFA removes TOTP and recovery keys and revokes sessions atomically.
func (s *Store) DisableModeratedUserMFA(ctx context.Context, userID, confirmation string) (int, error) {
	passkeyCount := 0
	err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		var username string
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT username FROM users WHERE id = ?`), userID).Scan(&username); err != nil {
			return err
		}
		if confirmation != username {
			return ErrUserMFAConfirmation
		}
		var totpEnabled bool
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT EXISTS(SELECT 1 FROM user_totp_secrets WHERE user_id = ? AND enabled = 1)`), userID).Scan(&totpEnabled); err != nil {
			return fmt.Errorf("read user TOTP state: %w", err)
		}
		var recoveryCount int
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM user_recovery_keys WHERE user_id = ?`), userID).Scan(&recoveryCount); err != nil {
			return fmt.Errorf("count user recovery keys: %w", err)
		}
		if !totpEnabled && recoveryCount == 0 {
			return ErrUserMFANotEnabled
		}
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM passkeys WHERE user_type = 'user' AND owner_id = ?`), userID).Scan(&passkeyCount); err != nil {
			return fmt.Errorf("count user passkeys: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_totp_secrets WHERE user_id = ?`), userID); err != nil {
			return fmt.Errorf("disable moderated user TOTP: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_recovery_keys WHERE user_id = ?`), userID); err != nil {
			return fmt.Errorf("remove moderated user recovery keys: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_sessions WHERE user_id = ?`), userID); err != nil {
			return fmt.Errorf("revoke moderated user sessions: %w", err)
		}
		return nil
	})
	return passkeyCount, err
}

// UserRecoveryKeyCount returns the number of unused recovery keys.
func (s *Store) UserRecoveryKeyCount(ctx context.Context, userID string) (int, error) {
	var count int
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM user_recovery_keys WHERE user_id = ?`), userID).Scan(&count)
	return count, err
}

// AdminUsernameMigration describes a startup rename needed to avoid a fixed admin route.
type AdminUsernameMigration struct {
	ID          int64
	AdminID     string
	OldUsername string
	NewUsername string
}

// PendingAdminUsernameMigrations returns renames that still need an audit event.
func (s *Store) PendingAdminUsernameMigrations(ctx context.Context) ([]AdminUsernameMigration, error) {
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT id, admin_id, old_username, new_username FROM admin_username_migrations WHERE logged = 0 ORDER BY id`))
	if err != nil {
		return nil, fmt.Errorf("list administrator username migration audit events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var migrations []AdminUsernameMigration
	for rows.Next() {
		var migration AdminUsernameMigration
		if err := rows.Scan(&migration.ID, &migration.AdminID, &migration.OldUsername, &migration.NewUsername); err != nil {
			return nil, fmt.Errorf("read administrator username migration audit event: %w", err)
		}
		migrations = append(migrations, migration)
	}
	return migrations, rows.Err()
}

// MarkAdminUsernameMigrationLogged marks one successfully written startup audit event.
func (s *Store) MarkAdminUsernameMigrationLogged(ctx context.Context, id int64) error {
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE admin_username_migrations SET logged = 1 WHERE id = ? AND logged = 0`), id)
	if err != nil {
		return fmt.Errorf("mark administrator username migration audit event: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}
