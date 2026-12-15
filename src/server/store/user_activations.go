package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrUserActivationDuplicate = errors.New("user activation account already exists")
	ErrInvalidUserActivation   = errors.New("user activation is invalid or expired")
)

// EnsureUserActivationSchema applies additive activation fields and storage.
func (s *Store) EnsureUserActivationSchema(ctx context.Context) error {
	if err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		statement := "CREATE TABLE IF NOT EXISTS " + userActivationTable(s.driver) + " (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created_at TIMESTAMP NOT NULL, expires_at TIMESTAMP NOT NULL, used_at TIMESTAMP)"
		if s.driver != "sqlite" {
			statement = dialectSchema(statement, s.driver)
		}
		_, err := tx.ExecContext(ctx, s.Bind(statement))
		return err
	}); err != nil {
		return err
	}
	statusType := "TEXT NOT NULL DEFAULT 'active'"
	if s.driver == "sqlserver" {
		statusType = "NVARCHAR(32) NOT NULL DEFAULT 'active'"
	}
	for _, column := range []struct {
		name       string
		definition string
	}{
		{name: "account_status", definition: statusType},
		{name: "password_changed_at", definition: userActivationTimestampType(s.driver)},
	} {
		exists, err := tableColumnExists(ctx, s.usersWriteDB, s.driver, "users", column.name)
		if err != nil {
			return fmt.Errorf("inspect users.%s: %w", column.name, err)
		}
		if exists {
			continue
		}
		if _, err := s.usersWriteDB.ExecContext(ctx, addColumnSQL(s.driver, "users", column.name, column.definition)); err != nil && !isDuplicateColumnError(err) {
			return fmt.Errorf("add users.%s: %w", column.name, err)
		}
	}
	return nil
}

// CreatePendingUserActivation creates a user and one-use activation token atomically.
func (s *Store) CreatePendingUserActivation(ctx context.Context, user User, now time.Time) (User, string, error) {
	if err := s.EnsureUserActivationSchema(ctx); err != nil {
		return User{}, "", err
	}
	if strings.TrimSpace(user.Role) == "" {
		defaultRole, err := s.defaultUserRoleName(ctx)
		if err != nil {
			return User{}, "", fmt.Errorf("load configured default regular-user role: %w", err)
		}
		user.Role = defaultRole
	}
	user, err := normalizeUser(user)
	if err != nil {
		return User{}, "", err
	}
	if user.ID == "" {
		user.ID, err = newID()
		if err != nil {
			return User{}, "", err
		}
	}
	rawToken, err := newUserActivationToken()
	if err != nil {
		return User{}, "", err
	}
	tokenHash := hashUserActivationToken(rawToken)
	now = now.UTC()
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return User{}, "", fmt.Errorf("begin pending user creation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	claimed, err := tx.ExecContext(ctx, s.Bind("INSERT INTO name_registry (name, owner_type, owner_id) VALUES (?, 'user', ?) ON CONFLICT (name) DO NOTHING"), user.Username, user.ID)
	if err != nil {
		return User{}, "", fmt.Errorf("claim pending user name: %w", err)
	}
	if err := requireOneRow(claimed); err != nil {
		return User{}, "", ErrUserActivationDuplicate
	}
	var roleID int64
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT id FROM server_roles WHERE name = ?`), user.Role).Scan(&roleID); err != nil {
		return User{}, "", fmt.Errorf("resolve pending user role: %w", err)
	}
	_, err = tx.ExecContext(ctx, s.Bind("INSERT INTO users (id, username, email, display_name, notification_email, notification_email_verified, timezone, role, role_id, password_hash, verified, suspended, account_status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 'pending_activation')"), user.ID, user.Username, user.Email, user.DisplayName, user.NotificationEmail, boolInt(user.NotificationEmailVerified), nullableTimezone(user.Timezone), user.Role, roleID, "", boolInt(user.Suspended))
	if err != nil {
		if isUserActivationDuplicateError(err) {
			return User{}, "", ErrUserActivationDuplicate
		}
		return User{}, "", fmt.Errorf("create pending user: %w", err)
	}
	_, err = tx.ExecContext(ctx, s.Bind("INSERT INTO "+userActivationTable(s.driver)+" (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)"), tokenHash, user.ID, now, now.Add(24*time.Hour))
	if err != nil {
		return User{}, "", fmt.Errorf("create user activation token: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return User{}, "", fmt.Errorf("commit pending user creation: %w", err)
	}
	return user, rawToken, nil
}

func (s *Store) UserActivationValid(ctx context.Context, rawToken string, now time.Time) (bool, error) {
	if strings.TrimSpace(rawToken) == "" {
		return false, nil
	}
	if err := s.EnsureUserActivationSchema(ctx); err != nil {
		return false, err
	}
	var count int
	err := s.usersRead().QueryRowContext(ctx, s.Bind("SELECT COUNT(*) FROM "+userActivationTable(s.driver)+" AS a JOIN users AS u ON u.id = a.user_id WHERE a.token_hash = ? AND a.used_at IS NULL AND a.expires_at > ? AND u.account_status = 'pending_activation'"), hashUserActivationToken(rawToken), now.UTC()).Scan(&count)
	return count == 1, err
}

// ActivateUserWithToken sets the password and consumes a valid token atomically.
func (s *Store) ActivateUserWithToken(ctx context.Context, rawToken, passwordHash string, now time.Time) error {
	if strings.TrimSpace(rawToken) == "" || strings.TrimSpace(passwordHash) == "" {
		return ErrInvalidUserActivation
	}
	if err := s.EnsureUserActivationSchema(ctx); err != nil {
		return err
	}
	tokenHash := hashUserActivationToken(rawToken)
	now = now.UTC()
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin user activation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var userID string
	err = tx.QueryRowContext(ctx, s.Bind("SELECT user_id FROM "+userActivationTable(s.driver)+" WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?"), tokenHash, now).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalidUserActivation
	}
	if err != nil {
		return fmt.Errorf("read user activation: %w", err)
	}
	result, err := tx.ExecContext(ctx, s.Bind("UPDATE users SET password_hash = ?, account_status = 'active', verified = 1, password_changed_at = ?, updated_at = ? WHERE id = ? AND account_status = 'pending_activation'"), passwordHash, now, now, userID)
	if err != nil {
		return fmt.Errorf("activate user account: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return ErrInvalidUserActivation
	}
	result, err = tx.ExecContext(ctx, s.Bind("UPDATE "+userActivationTable(s.driver)+" SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?"), now, tokenHash, now)
	if err != nil {
		return fmt.Errorf("consume user activation: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return ErrInvalidUserActivation
	}
	return tx.Commit()
}

func userActivationTable(driver string) string {
	if driver == "sqlite" {
		return "user_activations"
	}
	return "usr_user_activations"
}

func userActivationTimestampType(driver string) string {
	if driver == "sqlserver" {
		return "DATETIME2"
	}
	return "TIMESTAMP"
}

func newUserActivationToken() (string, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("generate user activation token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func hashUserActivationToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

func isUserActivationDuplicateError(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique constraint") || strings.Contains(message, "duplicate key") || strings.Contains(message, "duplicate entry")
}
