package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// PasskeyRecord stores the public credential data required for WebAuthn ceremonies.
type PasskeyRecord struct {
	ID             string
	UserID         string
	Name           string
	PublicKey      string
	CredentialData []byte
	RPID           string
	SignCount      uint32
	Transports     []string
	AAGUID         string
	CreatedAt      int64
	LastUsed       sql.NullInt64
}

// PartialSession is the account identity attached to an in-progress login.
type PartialSession struct {
	AccountType string
	AccountID   string
	AuthMethod  string
	ExpiresAt   time.Time
}

// CreatePartialSession stores only the hash of a short-lived login continuation token.
func (s *Store) CreatePartialSession(ctx context.Context, tokenHash string, session PartialSession) error {
	if tokenHash == "" || (session.AccountType != "admin" && session.AccountType != "user") || session.AccountID == "" || !session.ExpiresAt.After(time.Now()) {
		return errors.New("invalid partial session")
	}
	if session.AuthMethod == "" {
		session.AuthMethod = "password"
	}
	if session.AuthMethod != "password" && session.AuthMethod != "server_token" {
		return errors.New("invalid partial session authentication method")
	}
	_, err := s.execWriteServer(ctx, s.Bind(`INSERT INTO partial_sessions (token_hash, account_type, account_id, expires_at, auth_method) VALUES (?, ?, ?, ?, ?)`), tokenHash, session.AccountType, session.AccountID, session.ExpiresAt.UTC(), session.AuthMethod)
	if err != nil {
		return fmt.Errorf("create partial session: %w", err)
	}
	_, err = s.execWriteServer(ctx, s.Bind(`DELETE FROM partial_sessions WHERE expires_at <= ?`), time.Now().UTC())
	return err
}

// PartialSessionByHash reads a live partial session without consuming it.
func (s *Store) PartialSessionByHash(ctx context.Context, tokenHash string) (PartialSession, error) {
	var session PartialSession
	err := s.Read(ctx, ServerOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, s.Bind(`SELECT account_type, account_id, expires_at, auth_method FROM partial_sessions WHERE token_hash = ? AND expires_at > ?`), tokenHash, time.Now().UTC()).Scan(&session.AccountType, &session.AccountID, &session.ExpiresAt, &session.AuthMethod)
	})
	return session, err
}

// ConsumePartialSession atomically retrieves and deletes a live continuation token.
func (s *Store) ConsumePartialSession(ctx context.Context, tokenHash string) (PartialSession, error) {
	var session PartialSession
	err := s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT account_type, account_id, expires_at, auth_method FROM partial_sessions WHERE token_hash = ? AND expires_at > ?`), tokenHash, time.Now().UTC()).Scan(&session.AccountType, &session.AccountID, &session.ExpiresAt, &session.AuthMethod); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM partial_sessions WHERE token_hash = ? AND expires_at > ?`), tokenHash, time.Now().UTC())
		if err != nil {
			return err
		}
		deleted, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if deleted != 1 {
			return sql.ErrNoRows
		}
		return nil
	})
	return session, err
}

// AdminRecoveryKeyCount returns the number of unused recovery keys for an administrator.
func (s *Store) AdminRecoveryKeyCount(ctx context.Context, adminID string) (int, error) {
	var count int
	err := s.Read(ctx, UsersOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM admin_recovery_keys WHERE admin_id = ? AND used_at IS NULL`), adminID).Scan(&count)
	})
	return count, err
}

func adminPasskeyUserID(adminID string) (int64, error) {
	id, err := strconv.ParseInt(adminID, 10, 64)
	if err != nil || id < 1 {
		return 0, errors.New("invalid administrator ID for passkey")
	}
	return id, nil
}

// AdminPasskeys returns the registered public passkeys for one administrator.
func (s *Store) AdminPasskeys(ctx context.Context, adminID string) ([]PasskeyRecord, error) {
	userID, err := adminPasskeyUserID(adminID)
	if err != nil {
		return nil, err
	}
	var records []PasskeyRecord
	err = s.Read(ctx, UsersOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		rows, err := db.QueryContext(ctx, s.Bind(`SELECT id, name, public_key, credential_data, rp_id, sign_count, transports, aaguid, created_at, last_used FROM passkeys WHERE user_type = 'admin' AND user_id = ? ORDER BY created_at, id`), userID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var record PasskeyRecord
			var transports sql.NullString
			if err := rows.Scan(&record.ID, &record.Name, &record.PublicKey, &record.CredentialData, &record.RPID, &record.SignCount, &transports, &record.AAGUID, &record.CreatedAt, &record.LastUsed); err != nil {
				return err
			}
			if transports.Valid && transports.String != "" {
				if err := json.Unmarshal([]byte(transports.String), &record.Transports); err != nil {
					return fmt.Errorf("decode passkey transports: %w", err)
				}
			}
			record.UserID = adminID
			records = append(records, record)
		}
		return rows.Err()
	})
	return records, err
}

// AdminPasskeyOwner returns the administrator and credential record for a registered credential ID.
func (s *Store) AdminPasskeyOwner(ctx context.Context, credentialID string) (string, PasskeyRecord, error) {
	var adminID string
	var record PasskeyRecord
	err := s.Read(ctx, UsersOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		var transports sql.NullString
		var userID int64
		err := db.QueryRowContext(ctx, s.Bind(`SELECT CAST(user_id AS TEXT), id, name, public_key, credential_data, rp_id, sign_count, transports, aaguid, created_at, last_used FROM passkeys WHERE user_type = 'admin' AND id = ?`), credentialID).Scan(&adminID, &record.ID, &record.Name, &record.PublicKey, &record.CredentialData, &record.RPID, &record.SignCount, &transports, &record.AAGUID, &record.CreatedAt, &record.LastUsed)
		if err != nil {
			return err
		}
		if transports.Valid && transports.String != "" {
			if err := json.Unmarshal([]byte(transports.String), &record.Transports); err != nil {
				return fmt.Errorf("decode passkey transports: %w", err)
			}
		}
		userIDParsed, err := strconv.ParseInt(adminID, 10, 64)
		if err != nil || userIDParsed < 1 {
			return errors.New("invalid administrator ID on passkey record")
		}
		userID = userIDParsed
		record.UserID = strconv.FormatInt(userID, 10)
		return nil
	})
	return adminID, record, err
}

// CreateAdminPasskey stores a verified WebAuthn credential.
func (s *Store) CreateAdminPasskey(ctx context.Context, adminID string, record PasskeyRecord) error {
	userID, err := adminPasskeyUserID(adminID)
	if err != nil {
		return err
	}
	transports, err := json.Marshal(record.Transports)
	if err != nil {
		return fmt.Errorf("encode passkey transports: %w", err)
	}
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		return s.insertAdminPasskey(ctx, tx, userID, record, transports)
	})
}

// EnableAdminPasskey atomically stores a passkey and its initial recovery keys.
func (s *Store) EnableAdminPasskey(ctx context.Context, adminID string, record PasskeyRecord, hashes []string) error {
	userID, err := adminPasskeyUserID(adminID)
	if err != nil {
		return err
	}
	transports, err := json.Marshal(record.Transports)
	if err != nil {
		return fmt.Errorf("encode passkey transports: %w", err)
	}
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		if err := s.insertAdminPasskey(ctx, tx, userID, record, transports); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM admin_recovery_keys WHERE admin_id = ?`), adminID); err != nil {
			return fmt.Errorf("remove previous administrator recovery keys: %w", err)
		}
		insert := s.Bind(`INSERT INTO admin_recovery_keys (id, admin_id, key_hash) VALUES (?, ?, ?)`)
		for _, hash := range hashes {
			id, err := newID()
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, insert, id, adminID, hash); err != nil {
				return fmt.Errorf("store administrator recovery key: %w", err)
			}
		}
		return nil
	})
}

func (s *Store) insertAdminPasskey(ctx context.Context, tx WriteTx, userID int64, record PasskeyRecord, transports []byte) error {
	_, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO passkeys (id, user_type, user_id, owner_id, name, public_key, credential_data, rp_id, sign_count, transports, aaguid) VALUES (?, 'admin', ?, ?, ?, ?, ?, ?, ?, ?, ?)`), record.ID, userID, strconv.FormatInt(userID, 10), record.Name, record.PublicKey, string(record.CredentialData), record.RPID, record.SignCount, string(transports), record.AAGUID)
	if err != nil {
		return fmt.Errorf("store administrator passkey: %w", err)
	}
	return nil
}

// RenameAdminPasskey changes the display name of one owned credential.
func (s *Store) RenameAdminPasskey(ctx context.Context, adminID, passkeyID, name string) error {
	userID, err := adminPasskeyUserID(adminID)
	if err != nil {
		return err
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE passkeys SET name = ? WHERE id = ? AND user_type = 'admin' AND user_id = ?`), name, passkeyID, userID)
	if err != nil {
		return fmt.Errorf("rename administrator passkey: %w", err)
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

// DeleteAdminPasskey revokes one passkey owned by the administrator.
func (s *Store) DeleteAdminPasskey(ctx context.Context, adminID, passkeyID string) error {
	userID, err := adminPasskeyUserID(adminID)
	if err != nil {
		return err
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`DELETE FROM passkeys WHERE id = ? AND user_type = 'admin' AND user_id = ?`), passkeyID, userID)
	if err != nil {
		return fmt.Errorf("revoke administrator passkey: %w", err)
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

// UpdateAdminPasskeyCounter stores the latest assertion counter and last-use time.
func (s *Store) UpdateAdminPasskeyCredential(ctx context.Context, adminID, passkeyID string, previous, count uint32, usedAt int64, credentialData []byte) error {
	userID, err := adminPasskeyUserID(adminID)
	if err != nil {
		return err
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE passkeys SET sign_count = ?, last_used = ?, credential_data = ? WHERE id = ? AND user_type = 'admin' AND user_id = ? AND sign_count = ?`), count, usedAt, string(credentialData), passkeyID, userID, previous)
	if err != nil {
		return fmt.Errorf("update administrator passkey counter: %w", err)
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

// UserPasskeys returns passkey metadata owned by one regular user.
func (s *Store) UserPasskeys(ctx context.Context, userID string) ([]PasskeyRecord, error) {
	records := make([]PasskeyRecord, 0)
	err := s.Read(ctx, UsersOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		rows, err := db.QueryContext(ctx, s.Bind(`SELECT id, owner_id, name, public_key, credential_data, rp_id, sign_count, transports, aaguid, created_at, last_used FROM passkeys WHERE user_type = 'user' AND owner_id = ? ORDER BY created_at, id`), userID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var record PasskeyRecord
			var transports sql.NullString
			if err := rows.Scan(&record.ID, &record.UserID, &record.Name, &record.PublicKey, &record.CredentialData, &record.RPID, &record.SignCount, &transports, &record.AAGUID, &record.CreatedAt, &record.LastUsed); err != nil {
				return err
			}
			if transports.Valid && transports.String != "" {
				if err := json.Unmarshal([]byte(transports.String), &record.Transports); err != nil {
					return fmt.Errorf("decode passkey transports: %w", err)
				}
			}
			records = append(records, record)
		}
		return rows.Err()
	})
	return records, err
}

// UserPasskeyOwner returns the regular user ID and record for a credential.
func (s *Store) UserPasskeyOwner(ctx context.Context, credentialID string) (string, PasskeyRecord, error) {
	var userID string
	var record PasskeyRecord
	err := s.Read(ctx, UsersOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		var transports sql.NullString
		err := db.QueryRowContext(ctx, s.Bind(`SELECT owner_id, id, name, public_key, credential_data, rp_id, sign_count, transports, aaguid, created_at, last_used FROM passkeys WHERE user_type = 'user' AND id = ?`), credentialID).Scan(&userID, &record.ID, &record.Name, &record.PublicKey, &record.CredentialData, &record.RPID, &record.SignCount, &transports, &record.AAGUID, &record.CreatedAt, &record.LastUsed)
		if err != nil {
			return err
		}
		if transports.Valid && transports.String != "" {
			if err := json.Unmarshal([]byte(transports.String), &record.Transports); err != nil {
				return fmt.Errorf("decode passkey transports: %w", err)
			}
		}
		record.UserID = userID
		return nil
	})
	return userID, record, err
}

// CreateUserPasskey stores a verified passkey without changing the legacy integer owner column.
func (s *Store) CreateUserPasskey(ctx context.Context, userID string, record PasskeyRecord) error {
	transports, err := json.Marshal(record.Transports)
	if err != nil {
		return fmt.Errorf("encode passkey transports: %w", err)
	}
	_, err = s.execWriteUsers(ctx, s.Bind(`INSERT INTO passkeys (id, user_type, user_id, owner_id, name, public_key, credential_data, rp_id, sign_count, transports, aaguid) VALUES (?, 'user', 0, ?, ?, ?, ?, ?, ?, ?, ?)`), record.ID, userID, record.Name, record.PublicKey, string(record.CredentialData), record.RPID, record.SignCount, string(transports), record.AAGUID)
	if err != nil {
		return fmt.Errorf("store user passkey: %w", err)
	}
	return nil
}

// EnableUserPasskey atomically stores a user's first passkey and recovery keys.
func (s *Store) EnableUserPasskey(ctx context.Context, userID string, record PasskeyRecord, hashes []string) error {
	transports, err := json.Marshal(record.Transports)
	if err != nil {
		return fmt.Errorf("encode passkey transports: %w", err)
	}
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO passkeys (id, user_type, user_id, owner_id, name, public_key, credential_data, rp_id, sign_count, transports, aaguid) VALUES (?, 'user', 0, ?, ?, ?, ?, ?, ?, ?, ?)`), record.ID, userID, record.Name, record.PublicKey, string(record.CredentialData), record.RPID, record.SignCount, string(transports), record.AAGUID); err != nil {
			return fmt.Errorf("store user passkey: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_recovery_keys WHERE user_id = ?`), userID); err != nil {
			return fmt.Errorf("remove previous user recovery keys: %w", err)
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

// RenameUserPasskey changes the display name of one credential owned by the user.
func (s *Store) RenameUserPasskey(ctx context.Context, userID, passkeyID, name string) error {
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE passkeys SET name = ? WHERE id = ? AND user_type = 'user' AND owner_id = ?`), name, passkeyID, userID)
	if err != nil {
		return fmt.Errorf("rename user passkey: %w", err)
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

// DeleteUserPasskey revokes one credential owned by the user.
func (s *Store) DeleteUserPasskey(ctx context.Context, userID, passkeyID string) error {
	result, err := s.execWriteUsers(ctx, s.Bind(`DELETE FROM passkeys WHERE id = ? AND user_type = 'user' AND owner_id = ?`), passkeyID, userID)
	if err != nil {
		return fmt.Errorf("revoke user passkey: %w", err)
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

// UpdateUserPasskeyCredential stores the latest verified authenticator state.
func (s *Store) UpdateUserPasskeyCredential(ctx context.Context, userID, passkeyID string, previous, count uint32, usedAt int64, credentialData []byte) error {
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE passkeys SET sign_count = ?, last_used = ?, credential_data = ? WHERE id = ? AND user_type = 'user' AND owner_id = ? AND sign_count = ?`), count, usedAt, string(credentialData), passkeyID, userID, previous)
	if err != nil {
		return fmt.Errorf("update user passkey state: %w", err)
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
