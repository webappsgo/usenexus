package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

type DKIMSigningKeyRecord struct {
	ID, Algorithm, PublicKey string
	PrivateKeyCiphertext     []byte
	CreatedAt                time.Time
}

type DKIMDomainRecord struct {
	Domain, KeyID, Selector string
	Enabled                 bool
	PreviousKeyID           string
	PreviousSelector        string
	OverlapUntil            *time.Time
	UpdatedAt               time.Time
}

func (s *Store) CreateDKIMSigningKey(ctx context.Context, key DKIMSigningKeyRecord) error {
	if s == nil || strings.TrimSpace(key.ID) == "" || len(key.PrivateKeyCiphertext) == 0 || key.PublicKey == "" || key.Algorithm == "" {
		return errors.New("invalid DKIM key")
	}
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO dkim_signing_keys (id, algorithm, public_key, private_key_ciphertext, created_at) VALUES (?, ?, ?, ?, ?)`, key.ID, key.Algorithm, key.PublicKey, key.PrivateKeyCiphertext, key.CreatedAt)
		return err
	})
}

func (s *Store) ListDKIMSigningKeys(ctx context.Context) ([]DKIMSigningKeyRecord, error) {
	keys := make([]DKIMSigningKeyRecord, 0)
	err := s.Read(ctx, ServerOwner, func(ctx context.Context, db ReadOnlyDatabase) (resultErr error) {
		rows, err := db.QueryContext(ctx, `SELECT id, algorithm, public_key, created_at FROM dkim_signing_keys ORDER BY created_at, id`)
		if err != nil {
			return err
		}
		defer func() {
			resultErr = errors.Join(resultErr, rows.Close())
		}()
		for rows.Next() {
			var key DKIMSigningKeyRecord
			if err := rows.Scan(&key.ID, &key.Algorithm, &key.PublicKey, &key.CreatedAt); err != nil {
				return err
			}
			keys = append(keys, key)
		}
		return rows.Err()
	})
	return keys, err
}

func (s *Store) DKIMSigningKey(ctx context.Context, id string) (DKIMSigningKeyRecord, error) {
	var key DKIMSigningKeyRecord
	err := s.Read(ctx, ServerOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, `SELECT id, algorithm, public_key, private_key_ciphertext, created_at FROM dkim_signing_keys WHERE id = ?`, id).Scan(&key.ID, &key.Algorithm, &key.PublicKey, &key.PrivateKeyCiphertext, &key.CreatedAt)
	})
	if err != nil {
		return DKIMSigningKeyRecord{}, err
	}
	key.PrivateKeyCiphertext = append([]byte(nil), key.PrivateKeyCiphertext...)
	return key, nil
}

func (s *Store) DeleteDKIMSigningKey(ctx context.Context, id string) error {
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM dkim_domains WHERE current_key_id = ? OR previous_key_id = ?`, id, id).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return errors.New("DKIM key is still assigned to a domain")
		}
		result, err := tx.ExecContext(ctx, `DELETE FROM dkim_signing_keys WHERE id = ?`, id)
		if err != nil {
			return err
		}
		deleted, err := result.RowsAffected()
		if err == nil && deleted == 0 {
			return sql.ErrNoRows
		}
		return err
	})
}

func (s *Store) ListDKIMDomains(ctx context.Context) ([]DKIMDomainRecord, error) {
	domains := make([]DKIMDomainRecord, 0)
	err := s.Read(ctx, ServerOwner, func(ctx context.Context, db ReadOnlyDatabase) (resultErr error) {
		rows, err := db.QueryContext(ctx, `SELECT domain, current_key_id, selector, enabled, COALESCE(previous_key_id, ''), COALESCE(previous_selector, ''), overlap_until, updated_at FROM dkim_domains ORDER BY domain`)
		if err != nil {
			return err
		}
		defer func() {
			resultErr = errors.Join(resultErr, rows.Close())
		}()
		for rows.Next() {
			var d DKIMDomainRecord
			var overlap sql.NullTime
			if err := rows.Scan(&d.Domain, &d.KeyID, &d.Selector, &d.Enabled, &d.PreviousKeyID, &d.PreviousSelector, &overlap, &d.UpdatedAt); err != nil {
				return err
			}
			if overlap.Valid {
				value := overlap.Time
				d.OverlapUntil = &value
			}
			domains = append(domains, d)
		}
		return rows.Err()
	})
	return domains, err
}

func (s *Store) SaveDKIMDomain(ctx context.Context, d DKIMDomainRecord) error {
	if s == nil || d.Domain == "" || d.KeyID == "" || d.Selector == "" {
		return errors.New("invalid DKIM domain assignment")
	}
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM dkim_signing_keys WHERE id = ?`, d.KeyID).Scan(&exists); err != nil {
			return err
		}
		if exists != 1 {
			return sql.ErrNoRows
		}
		if d.PreviousKeyID != "" {
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM dkim_signing_keys WHERE id = ?`, d.PreviousKeyID).Scan(&exists); err != nil {
				return err
			}
			if exists != 1 {
				return sql.ErrNoRows
			}
		}
		if d.UpdatedAt.IsZero() {
			d.UpdatedAt = time.Now().UTC()
		}
		var overlap any
		if d.OverlapUntil != nil {
			overlap = *d.OverlapUntil
		}
		var domainCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM dkim_domains WHERE domain = ?`, d.Domain).Scan(&domainCount); err != nil {
			return err
		}
		if domainCount == 0 {
			_, err := tx.ExecContext(ctx, `INSERT INTO dkim_domains (domain, current_key_id, selector, enabled, previous_key_id, previous_selector, overlap_until, updated_at) VALUES (?, ?, ?, ?, NULLIF(?, ''), NULLIF(?, ''), ?, ?)`, d.Domain, d.KeyID, d.Selector, d.Enabled, d.PreviousKeyID, d.PreviousSelector, overlap, d.UpdatedAt)
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE dkim_domains SET current_key_id = ?, selector = ?, enabled = ?, previous_key_id = NULLIF(?, ''), previous_selector = NULLIF(?, ''), overlap_until = ?, updated_at = ? WHERE domain = ?`, d.KeyID, d.Selector, d.Enabled, d.PreviousKeyID, d.PreviousSelector, overlap, d.UpdatedAt, d.Domain)
		return err
	})
}

func (s *Store) DeleteDKIMDomain(ctx context.Context, domain string) error {
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM dkim_domains WHERE domain = ?`, domain)
		return err
	})
}
