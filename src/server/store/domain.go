package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type CustomDomain struct {
	ID                 string     `json:"id"`
	OwnerType          string     `json:"owner_type"`
	OwnerID            string     `json:"owner_id"`
	Domain             string     `json:"domain"`
	IsApex             bool       `json:"is_apex"`
	IsWildcard         bool       `json:"is_wildcard"`
	VerificationStatus string     `json:"verification_status"`
	VerificationToken  string     `json:"verification_token,omitempty"`
	VerifiedAt         *time.Time `json:"verified_at,omitempty"`
	LastCheckAt        *time.Time `json:"last_check_at,omitempty"`
	CheckCount         int        `json:"check_count"`
	SSLEnabled         bool       `json:"ssl_enabled"`
	SSLStatus          string     `json:"ssl_status"`
	SSLChallenge       string     `json:"ssl_challenge,omitempty"`
	SSLProvider        string     `json:"ssl_provider,omitempty"`
	SSLIssuedAt        *time.Time `json:"ssl_issued_at,omitempty"`
	SSLExpiresAt       *time.Time `json:"ssl_expires_at,omitempty"`
	SSLError           string     `json:"ssl_last_error,omitempty"`
	Status             string     `json:"status"`
	SuspendedReason    string     `json:"suspended_reason,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
	SSLCredentials     string     `json:"-"`
	SSLCertPEM         string     `json:"-"`
	SSLKeyPEM          string     `json:"-"`
}

const customDomainColumns = `id, owner_type, owner_id, domain, is_apex, is_wildcard, verification_status, verification_token, verified_at, last_check_at, check_count, ssl_enabled, ssl_status, ssl_challenge, ssl_provider, ssl_credentials, ssl_cert_pem, ssl_key_pem, ssl_issued_at, ssl_expires_at, ssl_last_error, status, suspended_reason, created_at, updated_at`

func scanCustomDomain(row interface{ Scan(...any) error }) (CustomDomain, error) {
	var domain CustomDomain
	var apex, wildcard, sslEnabled int
	var verifiedAt, lastCheckAt, sslIssuedAt, sslExpiresAt sql.NullTime
	var sslChallenge, sslProvider, sslCredentials, sslCert, sslKey, sslError, suspendedReason sql.NullString
	err := row.Scan(&domain.ID, &domain.OwnerType, &domain.OwnerID, &domain.Domain, &apex, &wildcard, &domain.VerificationStatus, &domain.VerificationToken, &verifiedAt, &lastCheckAt, &domain.CheckCount, &sslEnabled, &domain.SSLStatus, &sslChallenge, &sslProvider, &sslCredentials, &sslCert, &sslKey, &sslIssuedAt, &sslExpiresAt, &sslError, &domain.Status, &suspendedReason, &domain.CreatedAt, &domain.UpdatedAt)
	if err != nil {
		return CustomDomain{}, err
	}
	domain.IsApex = apex != 0
	domain.IsWildcard = wildcard != 0
	domain.SSLEnabled = sslEnabled != 0
	domain.SSLChallenge = sslChallenge.String
	domain.SSLProvider = sslProvider.String
	domain.SSLCredentials = sslCredentials.String
	domain.SSLCertPEM = sslCert.String
	domain.SSLKeyPEM = sslKey.String
	domain.SSLError = sslError.String
	domain.SuspendedReason = suspendedReason.String
	if verifiedAt.Valid {
		domain.VerifiedAt = &verifiedAt.Time
	}
	if lastCheckAt.Valid {
		domain.LastCheckAt = &lastCheckAt.Time
	}
	if sslIssuedAt.Valid {
		domain.SSLIssuedAt = &sslIssuedAt.Time
	}
	if sslExpiresAt.Valid {
		domain.SSLExpiresAt = &sslExpiresAt.Time
	}
	return domain, nil
}

func (s *Store) CreateCustomDomain(ctx context.Context, domain CustomDomain, actorType, actorID string) (CustomDomain, error) {
	if domain.OwnerType != "user" && domain.OwnerType != "org" || domain.OwnerID == "" || domain.Domain == "" || domain.VerificationToken == "" {
		return CustomDomain{}, errors.New("custom domain settings are invalid")
	}
	var err error
	domain.ID, err = newID()
	if err != nil {
		return CustomDomain{}, fmt.Errorf("create custom domain ID: %w", err)
	}
	domain.VerificationStatus = "pending"
	domain.Status = "pending"
	domain.SSLStatus = "none"
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return CustomDomain{}, fmt.Errorf("begin custom domain creation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	query := s.Bind(`INSERT INTO custom_domains (id, owner_type, owner_id, domain, is_apex, is_wildcard, verification_status, verification_token, ssl_status, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if _, err := tx.ExecContext(ctx, query, domain.ID, domain.OwnerType, domain.OwnerID, domain.Domain, boolInt(domain.IsApex), boolInt(domain.IsWildcard), domain.VerificationStatus, domain.VerificationToken, domain.SSLStatus, domain.Status); err != nil {
		return CustomDomain{}, fmt.Errorf("create custom domain: %w", err)
	}
	if err := insertDomainAudit(ctx, tx, s, domain.ID, domain.Domain, "created", actorType, actorID, nil); err != nil {
		return CustomDomain{}, err
	}
	if err := tx.Commit(); err != nil {
		return CustomDomain{}, fmt.Errorf("commit custom domain creation: %w", err)
	}
	return s.CustomDomainByID(ctx, domain.ID)
}

func (s *Store) CustomDomainByID(ctx context.Context, id string) (CustomDomain, error) {
	return scanCustomDomain(s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT `+customDomainColumns+` FROM custom_domains WHERE id = ?`), id))
}

func (s *Store) CustomDomainByDomain(ctx context.Context, domain string) (CustomDomain, error) {
	return scanCustomDomain(s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT `+customDomainColumns+` FROM custom_domains WHERE domain = ?`), domain))
}

func (s *Store) SetCustomDomainCertificate(ctx context.Context, id, certificatePEM, privateKeyPEM string, issuedAt, expiresAt time.Time) error {
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin custom domain certificate update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var domain string
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT domain FROM custom_domains WHERE id = ?`), id).Scan(&domain); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, s.Bind(`UPDATE custom_domains SET ssl_enabled = 1, ssl_status = 'active', ssl_cert_pem = ?, ssl_key_pem = ?, ssl_issued_at = ?, ssl_expires_at = ?, ssl_last_error = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND verification_status = 'verified' AND status = 'active'`), certificatePEM, privateKeyPEM, issuedAt.UTC(), expiresAt.UTC(), id)
	if err != nil {
		return fmt.Errorf("store custom domain certificate: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return err
	}
	if err := insertDomainAudit(ctx, tx, s, id, domain, "ssl_issued", "system", "", map[string]string{"expires_at": expiresAt.UTC().Format(time.RFC3339)}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ConfigureCustomDomainSSL(ctx context.Context, id, challenge string) error {
	if challenge != "auto" && challenge != "http-01" && challenge != "tls-alpn-01" && challenge != "dns-01" {
		return errors.New("SSL_CHALLENGE_FAILED")
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE custom_domains SET ssl_enabled = 1, ssl_status = 'pending', ssl_challenge = ?, ssl_last_error = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND verification_status = 'verified' AND status = 'active'`), challenge, id)
	if err != nil {
		return fmt.Errorf("configure custom domain SSL: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) ConfigureCustomDomainDNS01(ctx context.Context, id, provider, encryptedCredentials string) error {
	if provider != "cloudflare" || strings.TrimSpace(encryptedCredentials) == "" {
		return errors.New("SSL_PROVIDER_INVALID")
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE custom_domains SET ssl_enabled = 1, ssl_status = 'pending', ssl_challenge = 'dns-01', ssl_provider = ?, ssl_credentials = ?, ssl_last_error = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND verification_status = 'verified' AND status = 'active'`), provider, encryptedCredentials, id)
	if err != nil {
		return fmt.Errorf("configure custom domain DNS-01: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) SetCustomDomainSSLError(ctx context.Context, id, message string) error {
	if len(message) > 1000 {
		message = message[:1000]
	}
	_, err := s.execWriteUsers(ctx, s.Bind(`UPDATE custom_domains SET ssl_status = 'error', ssl_last_error = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`), message, id)
	if err != nil {
		return fmt.Errorf("record custom domain SSL error: %w", err)
	}
	return nil
}

func (s *Store) CustomDomainByOwner(ctx context.Context, ownerType, ownerID, domain string) (CustomDomain, error) {
	return scanCustomDomain(s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT `+customDomainColumns+` FROM custom_domains WHERE owner_type = ? AND owner_id = ? AND domain = ?`), ownerType, ownerID, domain))
}

func (s *Store) CustomDomainByName(ctx context.Context, domain string) (CustomDomain, error) {
	result, err := scanCustomDomain(s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT `+customDomainColumns+` FROM custom_domains WHERE domain = ?`), domain))
	if err == nil || !errors.Is(err, sql.ErrNoRows) {
		return result, err
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 3 {
		return CustomDomain{}, sql.ErrNoRows
	}
	wildcard := "*." + strings.Join(labels[1:], ".")
	return scanCustomDomain(s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT `+customDomainColumns+` FROM custom_domains WHERE domain = ? AND is_wildcard = 1`), wildcard))
}

func (s *Store) ListCustomDomains(ctx context.Context, ownerType, ownerID string) (domains []CustomDomain, resultErr error) {
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT `+customDomainColumns+` FROM custom_domains WHERE owner_type = ? AND owner_id = ? ORDER BY created_at DESC`), ownerType, ownerID)
	if err != nil {
		return nil, fmt.Errorf("list custom domains: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close custom domain rows: %w", err))
		}
	}()
	return scanCustomDomains(rows)
}

func (s *Store) ListAllCustomDomains(ctx context.Context, limit, offset int) (domains []CustomDomain, resultErr error) {
	if limit < 1 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT `+customDomainColumns+` FROM custom_domains ORDER BY created_at DESC LIMIT ? OFFSET ?`), limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list custom domains for administrator: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close all custom domain rows: %w", err))
		}
	}()
	return scanCustomDomains(rows)
}

func (s *Store) PendingCustomDomains(ctx context.Context) (domains []CustomDomain, resultErr error) {
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT `+customDomainColumns+` FROM custom_domains WHERE verification_status <> 'verified' AND status = 'pending' ORDER BY created_at`))
	if err != nil {
		return nil, fmt.Errorf("list pending custom domains: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close pending custom domain rows: %w", err))
		}
	}()
	return scanCustomDomains(rows)
}

func (s *Store) CustomDomainsNeedingSSLRenewal(ctx context.Context, before time.Time) (domains []CustomDomain, resultErr error) {
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT `+customDomainColumns+` FROM custom_domains WHERE ssl_enabled = 1 AND ssl_expires_at IS NOT NULL AND ssl_expires_at <= ? AND status = 'active' AND verification_status = 'verified' ORDER BY ssl_expires_at`), before.UTC())
	if err != nil {
		return nil, fmt.Errorf("list custom domains needing SSL renewal: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close custom domains needing SSL renewal rows: %w", err))
		}
	}()
	return scanCustomDomains(rows)
}

func scanCustomDomains(rows *sql.Rows) ([]CustomDomain, error) {
	domains := make([]CustomDomain, 0)
	for rows.Next() {
		domain, err := scanCustomDomain(rows)
		if err != nil {
			return nil, fmt.Errorf("read custom domain: %w", err)
		}
		domains = append(domains, domain)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate custom domains: %w", err)
	}
	return domains, nil
}

func (s *Store) CountCustomDomains(ctx context.Context, ownerType, ownerID string) (int, error) {
	var count int
	if err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM custom_domains WHERE owner_type = ? AND owner_id = ?`), ownerType, ownerID).Scan(&count); err != nil {
		return 0, fmt.Errorf("count custom domains: %w", err)
	}
	return count, nil
}

func (s *Store) RecordCustomDomainCheck(ctx context.Context, id string, verified bool, actors ...string) error {
	status, active := "pending", "pending"
	var verifiedAt any
	if verified {
		status, active = "verified", "active"
		verifiedAt = time.Now().UTC()
	}
	actorType, actorID := "system", ""
	if len(actors) >= 2 {
		actorType, actorID = actors[0], actors[1]
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin custom domain verification update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	query := s.Bind(`UPDATE custom_domains SET verification_status = ?, status = CASE WHEN ? = 'verified' THEN ? ELSE status END, verified_at = CASE WHEN ? = 'verified' THEN ? ELSE verified_at END, last_check_at = CURRENT_TIMESTAMP, check_count = check_count + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status <> 'suspended'`)
	result, err := tx.ExecContext(ctx, query, status, status, active, status, verifiedAt, id)
	if err != nil {
		return fmt.Errorf("record custom domain verification: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return err
	}
	if verified {
		var domain string
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT domain FROM custom_domains WHERE id = ?`), id).Scan(&domain); err != nil {
			return fmt.Errorf("read verified custom domain: %w", err)
		}
		if err := insertDomainAudit(ctx, tx, s, id, domain, "verified", actorType, actorID, nil); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) DeleteCustomDomain(ctx context.Context, id, ownerType, ownerID, actorType, actorID string, force bool) error {
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin custom domain deletion: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	query := `SELECT domain, owner_type, owner_id FROM custom_domains WHERE id = ?`
	var domain, storedType, storedID string
	if err := tx.QueryRowContext(ctx, s.Bind(query), id).Scan(&domain, &storedType, &storedID); err != nil {
		return err
	}
	if !force && (storedType != ownerType || storedID != ownerID) {
		return sql.ErrNoRows
	}
	if err := insertDomainAudit(ctx, tx, s, id, domain, "deleted", actorType, actorID, nil); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM custom_domains WHERE id = ?`), id); err != nil {
		return fmt.Errorf("delete custom domain: %w", err)
	}
	return tx.Commit()
}

func (s *Store) SetCustomDomainStatus(ctx context.Context, id, status, reason, actorType, actorID string) error {
	if status != "active" && status != "suspended" {
		return errors.New("custom domain status is invalid")
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin custom domain status update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var domain, verificationStatus string
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT domain, verification_status FROM custom_domains WHERE id = ?`), id).Scan(&domain, &verificationStatus); err != nil {
		return err
	}
	if status == "active" && verificationStatus != "verified" {
		return errors.New("DOMAIN_NOT_VERIFIED")
	}
	if status == "active" {
		reason = ""
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE custom_domains SET status = ?, suspended_reason = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`), status, reason, id); err != nil {
		return fmt.Errorf("update custom domain status: %w", err)
	}
	action := status
	if status == "active" {
		action = "unsuspended"
	}
	if err := insertDomainAudit(ctx, tx, s, id, domain, action, actorType, actorID, map[string]string{"reason": reason}); err != nil {
		return err
	}
	return tx.Commit()
}

type CustomDomainAudit struct {
	ID         string    `json:"id"`
	DomainID   string    `json:"domain_id,omitempty"`
	DomainName string    `json:"domain_name"`
	Action     string    `json:"action"`
	ActorType  string    `json:"actor_type"`
	ActorID    string    `json:"actor_id,omitempty"`
	Details    string    `json:"details,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

func (s *Store) ListCustomDomainAudit(ctx context.Context, domainID string, limit int) (resultEvents []CustomDomainAudit, resultErr error) {
	if limit < 1 || limit > 500 {
		limit = 100
	}
	query := `SELECT id, COALESCE(domain_id, ''), domain_name, action, actor_type, COALESCE(actor_id, ''), COALESCE(details, ''), created_at FROM custom_domain_audit`
	args := []any{}
	if domainID != "" {
		query += ` WHERE domain_id = ? OR domain_name = (SELECT domain FROM custom_domains WHERE id = ?)`
		args = append(args, domainID, domainID)
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(query), args...)
	if err != nil {
		return nil, fmt.Errorf("list custom domain audit: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close custom domain audit rows: %w", err))
		}
	}()
	events := make([]CustomDomainAudit, 0)
	for rows.Next() {
		var event CustomDomainAudit
		if err := rows.Scan(&event.ID, &event.DomainID, &event.DomainName, &event.Action, &event.ActorType, &event.ActorID, &event.Details, &event.CreatedAt); err != nil {
			return nil, fmt.Errorf("read custom domain audit: %w", err)
		}
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate custom domain audit: %w", err)
	}
	return events, nil
}

func (s *Store) ExpireUnverifiedCustomDomains(ctx context.Context, cutoff time.Time) (resultCount int64, resultErr error) {
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return 0, fmt.Errorf("begin custom domain cleanup: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, s.Bind(`SELECT id, domain FROM custom_domains WHERE verification_status <> 'verified' AND created_at <= ?`), cutoff)
	if err != nil {
		return 0, fmt.Errorf("find expired custom domains: %w", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close expired custom domains: %w", err))
		}
	}()
	type expiredDomain struct{ id, domain string }
	expired := make([]expiredDomain, 0)
	for rows.Next() {
		var item expiredDomain
		if err := rows.Scan(&item.id, &item.domain); err != nil {
			return 0, fmt.Errorf("read expired custom domain: %w", err)
		}
		expired = append(expired, item)
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("iterate expired custom domains: %w", err)
	}
	if err := rows.Close(); err != nil {
		return 0, fmt.Errorf("close expired custom domains: %w", err)
	}
	for _, item := range expired {
		if err := insertDomainAudit(ctx, tx, s, item.id, item.domain, "deleted", "system", "", map[string]string{"reason": "verification_expired"}); err != nil {
			return 0, err
		}
	}
	if len(expired) == 0 {
		return 0, tx.Commit()
	}
	result, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM custom_domains WHERE verification_status <> 'verified' AND created_at <= ?`), cutoff)
	if err != nil {
		return 0, fmt.Errorf("delete expired custom domains: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count expired custom domains: %w", err)
	}
	return deleted, tx.Commit()
}

func insertDomainAudit(ctx context.Context, tx managedWriteTx, s *Store, domainID, domainName, action, actorType, actorID string, details any) error {
	id, err := newID()
	if err != nil {
		return fmt.Errorf("create custom domain audit ID: %w", err)
	}
	var encoded any
	if details != nil {
		data, err := json.Marshal(details)
		if err != nil {
			return fmt.Errorf("encode custom domain audit details: %w", err)
		}
		encoded = string(data)
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO custom_domain_audit (id, domain_id, domain_name, action, actor_type, actor_id, details) VALUES (?, ?, ?, ?, ?, ?, ?)`), id, domainID, domainName, action, actorType, actorID, encoded); err != nil {
		return fmt.Errorf("write custom domain audit event: %w", err)
	}
	return nil
}
