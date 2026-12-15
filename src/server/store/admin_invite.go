package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/common/adminroute"
	nameutil "github.com/webappsgo/usenexus/src/name"
)

type AdminInvite struct {
	ID        string
	TokenHash string
	CreatedBy string
	MaxUses   int
	UseCount  int
	CreatedAt time.Time
	ExpiresAt *time.Time
	RevokedAt *time.Time
}

func (s *Store) CreateAdminInvite(ctx context.Context, invite AdminInvite) error {
	if invite.ID == "" {
		var err error
		invite.ID, err = newID()
		if err != nil {
			return fmt.Errorf("generate administrator invite ID: %w", err)
		}
	}
	if invite.TokenHash == "" || invite.CreatedBy == "" || invite.MaxUses < 0 || invite.MaxUses > 100 {
		return errors.New("administrator invite is incomplete or invalid")
	}
	if invite.ExpiresAt != nil {
		expiresAt := invite.ExpiresAt.UTC()
		invite.ExpiresAt = &expiresAt
	}
	_, err := s.execWriteUsers(ctx, s.Bind(`INSERT INTO admin_invites (id, token_hash, username, email, created_by, max_uses, use_count, expires_at) VALUES (?, ?, '', '', ?, ?, 0, ?)`), invite.ID, invite.TokenHash, invite.CreatedBy, invite.MaxUses, invite.ExpiresAt)
	if err != nil {
		return fmt.Errorf("create administrator invite: %w", err)
	}
	return nil
}

// AdminInvitesByCreator returns metadata for invitations created by one administrator.
func (s *Store) AdminInvitesByCreator(ctx context.Context, adminID string) ([]AdminInvite, error) {
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT id, created_by, max_uses, use_count, created_at, expires_at, revoked_at FROM admin_invites WHERE created_by = ? ORDER BY created_at DESC, id DESC`), adminID)
	if err != nil {
		return nil, fmt.Errorf("list administrator invites: %w", err)
	}
	defer func() { _ = rows.Close() }()

	invites := make([]AdminInvite, 0)
	for rows.Next() {
		var invite AdminInvite
		var expiresAt, revokedAt sql.NullTime
		if err := rows.Scan(&invite.ID, &invite.CreatedBy, &invite.MaxUses, &invite.UseCount, &invite.CreatedAt, &expiresAt, &revokedAt); err != nil {
			return nil, fmt.Errorf("read administrator invite: %w", err)
		}
		if expiresAt.Valid {
			expires := expiresAt.Time.UTC()
			invite.ExpiresAt = &expires
		}
		if revokedAt.Valid {
			revoked := revokedAt.Time.UTC()
			invite.RevokedAt = &revoked
		}
		invites = append(invites, invite)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate administrator invites: %w", err)
	}
	return invites, nil
}

// RevokeAdminInvite revokes an invitation only when it belongs to the requesting administrator.
func (s *Store) RevokeAdminInvite(ctx context.Context, id, adminID string, now time.Time) error {
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE admin_invites SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ? AND created_by = ?`), now.UTC(), id, adminID)
	if err != nil {
		return fmt.Errorf("revoke administrator invite: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return err
	}
	return nil
}

func (s *Store) AdminInviteByTokenHash(ctx context.Context, tokenHash string, now time.Time) (AdminInvite, error) {
	var invite AdminInvite
	var revokedAt sql.NullTime
	var expiresAt sql.NullTime
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT id, token_hash, created_by, max_uses, use_count, created_at, expires_at, revoked_at FROM admin_invites WHERE token_hash = ? AND (expires_at IS NULL OR expires_at > ?) AND revoked_at IS NULL AND (max_uses = 0 OR use_count < max_uses)`), tokenHash, now).Scan(&invite.ID, &invite.TokenHash, &invite.CreatedBy, &invite.MaxUses, &invite.UseCount, &invite.CreatedAt, &expiresAt, &revokedAt)
	if err != nil {
		return AdminInvite{}, err
	}
	if revokedAt.Valid {
		invite.RevokedAt = &revokedAt.Time
	}
	if expiresAt.Valid {
		invite.ExpiresAt = &expiresAt.Time
	}
	return invite, nil
}

func (s *Store) AcceptAdminInvite(ctx context.Context, tokenHash, username, email, passwordHash string, now time.Time) (Admin, error) {
	username = nameutil.Normalize(username)
	email = strings.ToLower(strings.TrimSpace(email))
	if !nameutil.ValidSlugSyntax(username) || adminroute.IsReservedUsername(username) || email == "" || len(email) > 254 || passwordHash == "" {
		return Admin{}, errors.New("administrator invite account details are invalid")
	}
	writeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.beginWrite(writeCtx, UsersOwner)
	if err != nil {
		return Admin{}, fmt.Errorf("begin administrator invitation acceptance: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var inviteID string
	if err := tx.QueryRowContext(writeCtx, s.Bind(`SELECT id FROM admin_invites WHERE token_hash = ? AND (expires_at IS NULL OR expires_at > ?) AND revoked_at IS NULL AND (max_uses = 0 OR use_count < max_uses)`), tokenHash, now).Scan(&inviteID); err != nil {
		return Admin{}, err
	}
	admin := Admin{Username: username, Email: email, PasswordHash: passwordHash}
	admin.ID, err = insertAdminID(writeCtx, tx, s, `INSERT INTO admins (username, email, password_hash, totp_secret, is_primary, temporary_password) VALUES (?, ?, ?, ?, 0, 1)`, admin.Username, admin.Email, admin.PasswordHash, nil)
	if err != nil {
		return Admin{}, fmt.Errorf("create invited administrator account: %w", err)
	}
	if _, err := tx.ExecContext(writeCtx, s.Bind(`INSERT INTO name_registry (name, owner_type, owner_id) VALUES (?, 'admin', ?)`), admin.Username, admin.ID); err != nil {
		return Admin{}, errors.New("administrator username is unavailable")
	}
	result, err := tx.ExecContext(writeCtx, s.Bind(`UPDATE admin_invites SET use_count = use_count + 1 WHERE id = ? AND (expires_at IS NULL OR expires_at > ?) AND revoked_at IS NULL AND (max_uses = 0 OR use_count < max_uses)`), inviteID, now)
	if err != nil {
		return Admin{}, fmt.Errorf("consume administrator invite use: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return Admin{}, err
	}
	if err := tx.Commit(); err != nil {
		return Admin{}, fmt.Errorf("commit administrator invitation acceptance: %w", err)
	}
	return admin, nil
}
