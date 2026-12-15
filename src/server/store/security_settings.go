package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// SecurityKeyMetadata records the public identity and lifecycle state of the
// project security key. Private key material is never stored in this record.
type SecurityKeyMetadata struct {
	Fingerprint         string     `json:"fingerprint"`
	CreatedAt           time.Time  `json:"created_at"`
	ExpiresAt           time.Time  `json:"expires_at"`
	LastRotatedAt       *time.Time `json:"last_rotated_at,omitempty"`
	KeyserversPublished []string   `json:"keyservers_published"`
	Revoked             bool       `json:"revoked"`
}

// SecurityKeyMetadata loads the project-level security key metadata.
func (s *Store) SecurityKeyMetadata(ctx context.Context) (SecurityKeyMetadata, error) {
	var metadata SecurityKeyMetadata
	err := s.Read(ctx, ServerOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		var value string
		err := db.QueryRowContext(ctx, `SELECT value FROM security_settings WHERE name = ?`, "pgp_key_metadata").Scan(&value)
		if err == sql.ErrNoRows {
			return nil
		}
		if err != nil {
			return err
		}
		return json.Unmarshal([]byte(value), &metadata)
	})
	if metadata.KeyserversPublished == nil {
		metadata.KeyserversPublished = []string{}
	}
	return metadata, err
}

// SaveSecurityKeyMetadata writes the project-level security key metadata.
func (s *Store) SaveSecurityKeyMetadata(ctx context.Context, metadata SecurityKeyMetadata) error {
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		return s.SaveSecurityKeyMetadataTx(ctx, tx, metadata)
	})
}

// SaveSecurityKeyMetadataTx writes key metadata inside the caller's transaction.
func (s *Store) SaveSecurityKeyMetadataTx(ctx context.Context, tx WriteTx, metadata SecurityKeyMetadata) error {
	if s == nil || tx == nil {
		return sql.ErrTxDone
	}
	if metadata.KeyserversPublished == nil {
		metadata.KeyserversPublished = []string{}
	}
	value, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE security_settings SET value = ?, updated_at = ? WHERE name = ?`, string(value), time.Now().UTC(), "pgp_key_metadata")
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO security_settings (name, value, updated_at) VALUES (?, ?, ?)`, "pgp_key_metadata", string(value), time.Now().UTC())
	return err
}
