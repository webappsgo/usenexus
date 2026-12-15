package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type OrganizationAPIToken struct {
	ID          int64      `json:"id"`
	OrgID       string     `json:"org_id"`
	OrgSlug     string     `json:"-"`
	Name        string     `json:"name"`
	TokenHash   string     `json:"-"`
	TokenPrefix string     `json:"token_prefix"`
	TokenLast4  string     `json:"token_last4"`
	Scope       string     `json:"scope"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

func (s *Store) CreateOrganizationAPIToken(ctx context.Context, token OrganizationAPIToken) (int64, error) {
	token.Name = strings.TrimSpace(token.Name)
	if token.OrgID == "" || token.Name == "" || len(token.Name) > 100 || token.TokenHash == "" || !strings.HasPrefix(token.TokenPrefix, "org_") {
		return 0, errors.New("organization API token is incomplete")
	}
	if token.Scope == "" {
		token.Scope = "global"
	}
	if token.Scope != "global" && token.Scope != "read-write" && token.Scope != "read" {
		return 0, errors.New("organization API token scope is invalid")
	}
	query := s.Bind(`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at) SELECT 'org', id, ?, ?, ?, ?, ?, ? FROM organizations WHERE id = ?`)
	result, err := s.execWriteUsers(ctx, query, token.Name, token.TokenHash, token.TokenPrefix, token.TokenLast4, token.Scope, token.ExpiresAt, token.OrgID)
	if err != nil {
		return 0, fmt.Errorf("create organization API token: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return 0, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read created organization API token ID: %w", err)
	}
	return id, nil
}

func (s *Store) OrganizationAPITokenByHash(ctx context.Context, tokenHash string, now time.Time) (OrganizationAPIToken, error) {
	var token OrganizationAPIToken
	var expiresAt, lastUsed sql.NullTime
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT t.id, t.owner_id, o.name, t.name, t.token_hash, t.token_prefix, t.token_last4, t.scope, t.expires_at, t.last_used_at, t.created_at FROM tokens t JOIN organizations o ON o.id = t.owner_id WHERE t.owner_type = 'org' AND t.token_hash = ? AND (t.expires_at IS NULL OR t.expires_at > ?)`), tokenHash, now).Scan(&token.ID, &token.OrgID, &token.OrgSlug, &token.Name, &token.TokenHash, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &expiresAt, &lastUsed, &token.CreatedAt)
	if err != nil {
		return OrganizationAPIToken{}, err
	}
	setTokenTimes(&token.ExpiresAt, &token.LastUsedAt, expiresAt, lastUsed)
	return token, nil
}

func (s *Store) OrganizationOwnerID(ctx context.Context, orgID string) (string, error) {
	var ownerID string
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT owner_id FROM organizations WHERE id = ?`), orgID).Scan(&ownerID)
	return ownerID, err
}

func (s *Store) TouchOrganizationAPIToken(ctx context.Context, tokenHash string, now time.Time) error {
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE tokens SET last_used_at = ? WHERE owner_type = 'org' AND token_hash = ? AND (expires_at IS NULL OR expires_at > ?)`), now, tokenHash, now)
	if err != nil {
		return fmt.Errorf("update organization API token activity: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) ListOrganizationAPITokens(ctx context.Context, orgID string) ([]OrganizationAPIToken, error) {
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT id, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at, last_used_at, created_at FROM tokens WHERE owner_type = 'org' AND owner_id = ? ORDER BY created_at DESC, id DESC`), orgID)
	if err != nil {
		return nil, fmt.Errorf("list organization API tokens: %w", err)
	}
	defer func() { _ = rows.Close() }()
	tokens := make([]OrganizationAPIToken, 0)
	for rows.Next() {
		var token OrganizationAPIToken
		var expiresAt, lastUsed sql.NullTime
		if err := rows.Scan(&token.ID, &token.OrgID, &token.Name, &token.TokenHash, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &expiresAt, &lastUsed, &token.CreatedAt); err != nil {
			return nil, fmt.Errorf("read organization API token: %w", err)
		}
		setTokenTimes(&token.ExpiresAt, &token.LastUsedAt, expiresAt, lastUsed)
		tokens = append(tokens, token)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate organization API tokens: %w", err)
	}
	return tokens, nil
}

func (s *Store) OrganizationAPITokenByID(ctx context.Context, orgID string, id int64) (OrganizationAPIToken, error) {
	var token OrganizationAPIToken
	var expiresAt, lastUsed sql.NullTime
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT id, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at, last_used_at, created_at FROM tokens WHERE id = ? AND owner_type = 'org' AND owner_id = ?`), id, orgID).Scan(&token.ID, &token.OrgID, &token.Name, &token.TokenHash, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &expiresAt, &lastUsed, &token.CreatedAt)
	if err != nil {
		return OrganizationAPIToken{}, err
	}
	setTokenTimes(&token.ExpiresAt, &token.LastUsedAt, expiresAt, lastUsed)
	return token, nil
}

func (s *Store) RevokeOrganizationAPIToken(ctx context.Context, orgID string, id int64) error {
	result, err := s.execWriteUsers(ctx, s.Bind(`DELETE FROM tokens WHERE id = ? AND owner_type = 'org' AND owner_id = ?`), id, orgID)
	if err != nil {
		return fmt.Errorf("revoke organization API token: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) RotateOrganizationAPIToken(ctx context.Context, orgID string, id int64, tokenHash, tokenPrefix, tokenLast4 string) error {
	if id < 1 || orgID == "" || tokenHash == "" || !strings.HasPrefix(tokenPrefix, "org_") {
		return errors.New("organization API token rotation is incomplete")
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE tokens SET token_hash = ?, token_prefix = ?, token_last4 = ?, created_at = CURRENT_TIMESTAMP, last_used_at = NULL WHERE id = ? AND owner_type = 'org' AND owner_id = ?`), tokenHash, tokenPrefix, tokenLast4, id, orgID)
	if err != nil {
		return fmt.Errorf("rotate organization API token: %w", err)
	}
	return requireOneRow(result)
}

func setTokenTimes(expires, lastUsed **time.Time, expiresValue, lastUsedValue sql.NullTime) {
	if expiresValue.Valid {
		*expires = &expiresValue.Time
	}
	if lastUsedValue.Valid {
		*lastUsed = &lastUsedValue.Time
	}
}
