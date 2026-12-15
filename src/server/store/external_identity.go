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

// ExternalIdentity binds a stable identity-provider subject to one local account.
type ExternalIdentity struct {
	Provider    string
	ExternalID  string
	AccountType string
	AccountID   string
	Groups      []string
	LastSync    time.Time
}

func encodeIdentityGroups(groups []string) (string, error) {
	if groups == nil {
		groups = []string{}
	}
	encoded, err := json.Marshal(groups)
	return string(encoded), err
}

func decodeIdentityGroups(encoded string) []string {
	var groups []string
	if json.Unmarshal([]byte(encoded), &groups) != nil || groups == nil {
		return []string{}
	}
	return groups
}

func ensureExternalIdentitySchema(ctx context.Context, db *sql.DB, driver string) error {
	statement := `CREATE TABLE IF NOT EXISTS external_identities (provider TEXT NOT NULL, external_id TEXT NOT NULL, account_type TEXT NOT NULL, account_id TEXT NOT NULL, groups_json TEXT NOT NULL DEFAULT '[]', last_sync TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(provider, external_id), UNIQUE(account_type, account_id))`
	if driver != "sqlite" {
		statement = rewriteSQLIdentifiers(statement, func(identifier string) string {
			if userOwnedTable(identifier) {
				return "usr_" + identifier
			}
			return identifier
		})
		statement = dialectSchema(statement, driver)
	}
	if _, err := db.ExecContext(ctx, statement); err != nil {
		return fmt.Errorf("create external identity table: %w", err)
	}
	return nil
}

// ExternalIdentityByKey returns the locally linked account for a stable provider subject.
func (s *Store) ExternalIdentityByKey(ctx context.Context, provider, externalID string) (ExternalIdentity, error) {
	var identity ExternalIdentity
	var groups string
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT provider, external_id, account_type, account_id, groups_json, last_sync FROM external_identities WHERE provider = ? AND external_id = ?`), provider, externalID).Scan(&identity.Provider, &identity.ExternalID, &identity.AccountType, &identity.AccountID, &groups, &identity.LastSync)
	if err != nil {
		return ExternalIdentity{}, err
	}
	identity.Groups = decodeIdentityGroups(groups)
	return identity, nil
}

// LinkExternalIdentity creates a permanent, unique link from a provider subject to an account.
func (s *Store) LinkExternalIdentity(ctx context.Context, identity ExternalIdentity) error {
	identity.Provider = strings.TrimSpace(identity.Provider)
	identity.ExternalID = strings.TrimSpace(identity.ExternalID)
	identity.AccountID = strings.TrimSpace(identity.AccountID)
	if identity.Provider == "" || identity.ExternalID == "" || identity.AccountID == "" || (identity.AccountType != "user" && identity.AccountType != "admin") {
		return errors.New("external identity key and local account are required")
	}
	groups, err := encodeIdentityGroups(identity.Groups)
	if err != nil {
		return err
	}
	if identity.LastSync.IsZero() {
		identity.LastSync = time.Now().UTC()
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin external identity link: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, s.Bind(`INSERT INTO external_identities (provider, external_id, account_type, account_id, groups_json, last_sync) VALUES (?, ?, ?, ?, ?, ?)`), identity.Provider, identity.ExternalID, identity.AccountType, identity.AccountID, groups, identity.LastSync)
	if err != nil {
		return fmt.Errorf("link external identity: %w", err)
	}
	return tx.Commit()
}

// SyncExternalIdentity updates group claims only after successful authentication.
func (s *Store) SyncExternalIdentity(ctx context.Context, provider, externalID string, groups []string, at time.Time) error {
	encoded, err := encodeIdentityGroups(groups)
	if err != nil {
		return err
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE external_identities SET groups_json = ?, last_sync = ? WHERE provider = ? AND external_id = ?`), encoded, at, provider, externalID)
	if err != nil {
		return fmt.Errorf("sync external identity: %w", err)
	}
	return requireOneRow(result)
}

// ExternalUsernameAvailable checks the shared local name registry and is used before account creation.
func (s *Store) ExternalUsernameAvailable(ctx context.Context, username string) (bool, error) {
	var exists bool
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT EXISTS (SELECT 1 FROM name_registry WHERE LOWER(name) = LOWER(?))`), strings.TrimSpace(username)).Scan(&exists)
	return !exists, err
}

func (s *Store) ExternalIdentityForAccount(ctx context.Context, provider, accountType, accountID string) (ExternalIdentity, error) {
	var identity ExternalIdentity
	var groups string
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT provider, external_id, account_type, account_id, groups_json, last_sync FROM external_identities WHERE provider = ? AND account_type = ? AND account_id = ?`), provider, accountType, accountID).Scan(&identity.Provider, &identity.ExternalID, &identity.AccountType, &identity.AccountID, &groups, &identity.LastSync)
	if err != nil {
		return ExternalIdentity{}, err
	}
	identity.Groups = decodeIdentityGroups(groups)
	return identity, nil
}
