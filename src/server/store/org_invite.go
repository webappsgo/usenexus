package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"
)

type OrganizationInvite struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
	Status    string    `json:"status"`
}

type OrganizationSession struct {
	SessionID  string    `json:"session_id"`
	UserID     string    `json:"user_id"`
	Username   string    `json:"username"`
	CreatedAt  time.Time `json:"created_at"`
	LastActive time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	IPAddress  string    `json:"ip"`
	UserAgent  string    `json:"user_agent"`
}

func (s *Store) OrganizationSessions(ctx context.Context, orgID string, now time.Time) ([]OrganizationSession, error) {
	return s.OrganizationSessionsPage(ctx, orgID, now, 100, 0)
}

func (s *Store) OrganizationSessionsPage(ctx context.Context, orgID string, now time.Time, limit, offset int) ([]OrganizationSession, error) {
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT s.token_hash, u.id, u.username, s.created_at, s.last_active_at, s.expires_at, s.ip_address, s.user_agent FROM org_members m JOIN users u ON u.id = m.user_id JOIN user_sessions s ON s.user_id = u.id WHERE m.org_id = ? AND s.expires_at > ? AND u.suspended = 0 ORDER BY s.last_active_at DESC, u.username LIMIT ? OFFSET ?`), orgID, now, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list organization sessions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	sessions := make([]OrganizationSession, 0)
	for rows.Next() {
		var session OrganizationSession
		var tokenHash string
		if err := rows.Scan(&tokenHash, &session.UserID, &session.Username, &session.CreatedAt, &session.LastActive, &session.ExpiresAt, &session.IPAddress, &session.UserAgent); err != nil {
			return nil, fmt.Errorf("read organization session: %w", err)
		}
		if len(tokenHash) > 16 {
			session.SessionID = tokenHash[:16]
		}
		sessions = append(sessions, session)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate organization sessions: %w", err)
	}
	return sessions, nil
}

func (s *Store) EndOrganizationSession(ctx context.Context, orgID, sessionID, actorRole string, now time.Time) error {
	if len(sessionID) != 16 {
		return sql.ErrNoRows
	}
	for _, ch := range sessionID {
		valid := ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch == '-' || ch == '_'
		if !valid {
			return sql.ErrNoRows
		}
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, s.Bind(`SELECT s.token_hash, m.role FROM org_members m JOIN user_sessions s ON s.user_id = m.user_id WHERE m.org_id = ? AND substr(s.token_hash, 1, 16) = ? AND s.expires_at > ?`), orgID, sessionID, now)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var tokenHash, targetRole string
	if !rows.Next() {
		return sql.ErrNoRows
	}
	if err := rows.Scan(&tokenHash, &targetRole); err != nil {
		return err
	}
	if rows.Next() {
		return errors.New("organization session identifier is ambiguous")
	}
	if actorRole != "owner" && actorRole != "admin" || actorRole == "admin" && targetRole == "owner" {
		return errors.New("organization role cannot end this session")
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_sessions WHERE token_hash = ?`), tokenHash); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) OrganizationInviteByTokenHash(ctx context.Context, tokenHash string, now time.Time) (OrganizationInvite, string, error) {
	var invite OrganizationInvite
	var slug string
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT i.id, i.email, i.role, i.expires_at, o.name FROM org_invites i JOIN organizations o ON o.id = i.org_id WHERE i.token_hash = ? AND i.accepted_at IS NULL AND i.expires_at > ?`), tokenHash, now).Scan(&invite.ID, &invite.Email, &invite.Role, &invite.ExpiresAt, &slug)
	if err != nil {
		return OrganizationInvite{}, "", err
	}
	invite.Status = "pending"
	return invite, slug, nil
}

func (s *Store) CreateOrganizationInvite(ctx context.Context, orgID, creatorID, email, role, tokenHash string, expiresAt time.Time) (OrganizationInvite, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Address != email || role != "member" && role != "admin" || tokenHash == "" || !expiresAt.After(time.Now()) {
		return OrganizationInvite{}, errors.New("organization invite is invalid")
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return OrganizationInvite{}, fmt.Errorf("begin organization invite: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var actorRole string
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT role FROM org_members WHERE org_id = ? AND user_id = ?`), orgID, creatorID).Scan(&actorRole); err != nil {
		return OrganizationInvite{}, errors.New("organization invite permission denied")
	}
	if actorRole != "owner" && (actorRole != "admin" || role != "member") {
		return OrganizationInvite{}, errors.New("organization invite permission denied")
	}
	var duplicate int
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM org_invites WHERE org_id = ? AND LOWER(email) = ? AND accepted_at IS NULL AND expires_at > ?`), orgID, email, time.Now()).Scan(&duplicate); err != nil {
		return OrganizationInvite{}, fmt.Errorf("check pending organization invite: %w", err)
	}
	if duplicate > 0 {
		return OrganizationInvite{}, errors.New("duplicate pending organization invite")
	}
	id, err := newID()
	if err != nil {
		return OrganizationInvite{}, err
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO org_invites (id, token_hash, org_id, email, role, created_by, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)`), id, tokenHash, orgID, email, role, creatorID, expiresAt); err != nil {
		return OrganizationInvite{}, fmt.Errorf("save organization invite: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return OrganizationInvite{}, fmt.Errorf("commit organization invite: %w", err)
	}
	return OrganizationInvite{ID: id, Email: email, Role: role, ExpiresAt: expiresAt, Status: "pending"}, nil
}

func (s *Store) OrganizationInvites(ctx context.Context, orgID string, now time.Time) ([]OrganizationInvite, error) {
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT id, email, role, expires_at FROM org_invites WHERE org_id = ? AND accepted_at IS NULL AND expires_at > ? ORDER BY expires_at, id`), orgID, now)
	if err != nil {
		return nil, fmt.Errorf("list organization invites: %w", err)
	}
	defer func() { _ = rows.Close() }()
	invites := make([]OrganizationInvite, 0)
	for rows.Next() {
		var invite OrganizationInvite
		if err := rows.Scan(&invite.ID, &invite.Email, &invite.Role, &invite.ExpiresAt); err != nil {
			return nil, fmt.Errorf("read organization invite: %w", err)
		}
		invite.Status = "pending"
		invites = append(invites, invite)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate organization invites: %w", err)
	}
	return invites, nil
}

func (s *Store) RevokeOrganizationInvite(ctx context.Context, orgID, inviteID string) error {
	result, err := s.execWriteUsers(ctx, s.Bind(`DELETE FROM org_invites WHERE org_id = ? AND id = ? AND accepted_at IS NULL`), orgID, inviteID)
	if err != nil {
		return fmt.Errorf("revoke organization invite: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) DeleteOrganizationInviteByTokenHash(ctx context.Context, tokenHash string) error {
	_, err := s.execWriteUsers(ctx, s.Bind(`DELETE FROM org_invites WHERE token_hash = ? AND accepted_at IS NULL`), tokenHash)
	if err != nil {
		return fmt.Errorf("remove undelivered organization invite: %w", err)
	}
	return nil
}

func (s *Store) AcceptOrganizationInvite(ctx context.Context, tokenHash, userID, verifiedEmail string, now time.Time) error {
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin organization invite acceptance: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var orgID, email, role string
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT org_id, email, role FROM org_invites WHERE token_hash = ? AND accepted_at IS NULL AND expires_at > ?`), tokenHash, now).Scan(&orgID, &email, &role); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("organization invite is invalid")
		}
		return fmt.Errorf("read organization invite: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(email), strings.TrimSpace(verifiedEmail)) {
		return errors.New("organization invite email does not match")
	}
	var verified, suspended int
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT verified, suspended FROM users WHERE id = ?`), userID).Scan(&verified, &suspended); err != nil || verified == 0 || suspended != 0 {
		return errors.New("organization invite is invalid")
	}
	result, err := tx.ExecContext(ctx, s.Bind(`UPDATE org_invites SET accepted_at = ? WHERE token_hash = ? AND accepted_at IS NULL AND expires_at > ?`), now, tokenHash, now)
	if err != nil || requireOneRow(result) != nil {
		return errors.New("organization invite is invalid")
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO org_members (org_id, user_id, role) VALUES (?, ?, ?)`), orgID, userID, role); err != nil {
		return errors.New("organization invite is invalid")
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit organization invite acceptance: %w", err)
	}
	return nil
}
