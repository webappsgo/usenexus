package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	nameutil "github.com/webappsgo/usenexus/src/name"
)

type AdminProfileUpdate struct {
	Username          *string
	Email             *string
	NotificationEmail *string
}

func (s *Store) UpdateAdminProfile(ctx context.Context, id string, update AdminProfileUpdate) error {
	if strings.TrimSpace(id) == "" || update.Username == nil && update.Email == nil && update.NotificationEmail == nil {
		return errors.New("administrator profile update is empty")
	}
	var sets []string
	var args []any
	var normalizedUsername, normalizedEmail string
	if update.Username != nil {
		normalizedUsername = nameutil.Normalize(*update.Username)
		if !nameutil.ValidSlug(normalizedUsername) {
			return errors.New("administrator username is invalid")
		}
		sets = append(sets, "username = ?")
		args = append(args, normalizedUsername)
	}
	if update.Email != nil {
		normalizedEmail = strings.ToLower(strings.TrimSpace(*update.Email))
		if normalizedEmail == "" {
			return errors.New("administrator account email is required")
		}
		sets = append(sets, "email = ?, email_verified = 1")
		args = append(args, normalizedEmail)
	}
	if update.NotificationEmail != nil {
		value := strings.ToLower(strings.TrimSpace(*update.NotificationEmail))
		sets = append(sets, "notification_email = ?, notification_email_verified = 1")
		if value == "" {
			args = append(args, nil)
		} else {
			args = append(args, value)
		}
	}
	sets = append(sets, "updated_at = CURRENT_TIMESTAMP")
	args = append(args, id)
	query := "UPDATE admins SET " + strings.Join(sets, ", ") + " WHERE id = ? AND disabled = 0"
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		if update.Username != nil {
			var count int
			if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM admins WHERE LOWER(username) = LOWER(?) AND id <> ?`), normalizedUsername, id).Scan(&count); err != nil {
				return err
			}
			if count > 0 {
				return errors.New("administrator username is already in use")
			}
		}
		if update.Email != nil {
			var count int
			if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM admins WHERE LOWER(email) = LOWER(?) AND id <> ?`), normalizedEmail, id).Scan(&count); err != nil {
				return err
			}
			if count > 0 {
				return errors.New("administrator account email is already in use")
			}
		}
		result, err := tx.ExecContext(ctx, s.Bind(query), args...)
		if err != nil {
			return err
		}
		return requireOneRow(result)
	})
}

func (s *Store) VerifyAdminEmail(ctx context.Context, tokenHash string, now time.Time) (Admin, error) {
	var admin Admin
	err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		var verification UserEmailVerification
		var verifiedAt sql.NullTime
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT token_hash, user_id, user_type, email, email_type, expires_at, verified_at FROM user_email_verifications WHERE token_hash = ? AND user_type = 'admin'`), tokenHash).Scan(&verification.TokenHash, &verification.UserID, &verification.UserType, &verification.Email, &verification.EmailType, &verification.ExpiresAt, &verifiedAt); err != nil {
			return err
		}
		if verifiedAt.Valid || !verification.ExpiresAt.After(now) {
			return sql.ErrNoRows
		}
		if verification.EmailType == "account" {
			var matches int
			if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM admins WHERE LOWER(email) = LOWER(?) AND id <> ?`), verification.Email, verification.UserID).Scan(&matches); err != nil {
				return err
			}
			if matches != 0 {
				return errors.New("administrator account email is already in use")
			}
		}
		var update string
		switch verification.EmailType {
		case "account":
			update = `UPDATE admins SET email = ?, email_verified = 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?`
		case "notification":
			update = `UPDATE admins SET notification_email = ?, notification_email_verified = 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?`
		default:
			return sql.ErrNoRows
		}
		var result sql.Result
		var err error
		result, err = tx.ExecContext(ctx, s.Bind(update), verification.Email, verification.UserID)
		if err != nil {
			return err
		}
		if err := requireOneRow(result); err != nil {
			return err
		}
		result, err = tx.ExecContext(ctx, s.Bind(`UPDATE user_email_verifications SET verified_at = ? WHERE token_hash = ? AND user_type = 'admin' AND verified_at IS NULL AND expires_at > ?`), now, tokenHash, now)
		if err != nil {
			return err
		}
		if err := requireOneRow(result); err != nil {
			return err
		}
		var emailVerified, notificationEmailVerified bool
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT id, username, email, email_verified, notification_email, notification_email_verified, password_hash, totp_secret, disabled FROM admins WHERE id = ?`), verification.UserID).Scan(&admin.ID, &admin.Username, &admin.Email, &emailVerified, &admin.NotificationEmail, &notificationEmailVerified, &admin.PasswordHash, &admin.TOTPSecret, &admin.Disabled); err != nil {
			return err
		}
		admin.EmailVerified, admin.NotificationEmailVerified = emailVerified, notificationEmailVerified
		return nil
	})
	if err != nil {
		return Admin{}, fmt.Errorf("verify administrator email: %w", err)
	}
	return admin, nil
}
