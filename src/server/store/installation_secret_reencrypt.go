package store

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/webappsgo/usenexus/src/secret"
)

type installationSecretColumn struct {
	owner         DatabaseOwner
	table         string
	idColumn      string
	valueColumn   string
	base64Encoded bool
}

type installationSecretValue struct {
	id        any
	stored    []byte
	cipher    []byte
	plaintext []byte
}

var installationSecretColumns = []installationSecretColumn{
	{owner: UsersOwner, table: "admins", idColumn: "id", valueColumn: "totp_secret"},
	{owner: UsersOwner, table: "user_totp_secrets", idColumn: "user_id", valueColumn: "secret"},
	{owner: ServerOwner, table: "peers", idColumn: "id", valueColumn: "auth_pass_ciphertext"},
	{owner: ServerOwner, table: "webhooks", idColumn: "id", valueColumn: "secret_ciphertext"},
	{owner: ServerOwner, table: "dkim_signing_keys", idColumn: "id", valueColumn: "private_key_ciphertext"},
	{owner: UsersOwner, table: "custom_domains", idColumn: "id", valueColumn: "ssl_credentials", base64Encoded: true},
	{owner: UsersOwner, table: "custom_domains", idColumn: "id", valueColumn: "ssl_cert_pem", base64Encoded: true},
	{owner: UsersOwner, table: "custom_domains", idColumn: "id", valueColumn: "ssl_key_pem", base64Encoded: true},
	{owner: UsersOwner, table: "custom_domain_acme_cache", idColumn: "cache_key", valueColumn: "ciphertext"},
}

// ReencryptInstallationSecretColumns migrates every database ciphertext that
// uses the installation secret. It is idempotent, so startup recovery can
// resume after any completed batch.
func (s *Store) ReencryptInstallationSecretColumns(ctx context.Context, previousKey, currentKey []byte) error {
	if len(previousKey) != 32 || len(currentKey) != 32 {
		return errors.New("installation secrets must each contain exactly 32 bytes")
	}
	for _, column := range installationSecretColumns {
		if err := s.reencryptInstallationSecretColumn(ctx, column, previousKey, currentKey); err != nil {
			return fmt.Errorf("reencrypt %s.%s: %w", column.table, column.valueColumn, err)
		}
	}
	return nil
}

func (s *Store) reencryptInstallationSecretColumn(ctx context.Context, column installationSecretColumn, previousKey, currentKey []byte) error {
	query := fmt.Sprintf("SELECT %s, %s FROM %s WHERE %s IS NOT NULL ORDER BY %s", column.idColumn, column.valueColumn, column.table, column.valueColumn, column.idColumn)
	values := make([]installationSecretValue, 0)
	if err := s.Read(ctx, column.owner, func(ctx context.Context, db ReadOnlyDatabase) error {
		rows, err := db.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var value installationSecretValue
			if err := rows.Scan(&value.id, &value.stored); err != nil {
				return err
			}
			value.stored = append([]byte(nil), value.stored...)
			if len(value.stored) == 0 {
				continue
			}
			value.cipher = append([]byte(nil), value.stored...)
			if column.base64Encoded {
				decoded, err := base64.StdEncoding.DecodeString(string(value.stored))
				if err != nil {
					return errors.New("stored ciphertext has invalid base64")
				}
				value.cipher = decoded
			}
			if plaintext, err := secret.Decrypt(currentKey, value.cipher); err == nil {
				clear(plaintext)
				continue
			}
			plaintext, err := secret.Decrypt(previousKey, value.cipher)
			if err != nil {
				clear(value.cipher)
				return errors.New("ciphertext is not readable with either rotation key")
			}
			value.plaintext = plaintext
			values = append(values, value)
		}
		return rows.Err()
	}); err != nil {
		return err
	}
	for offset := 0; offset < len(values); offset += 100 {
		end := offset + 100
		if end > len(values) {
			end = len(values)
		}
		batch := values[offset:end]
		if err := s.Write(ctx, column.owner, func(ctx context.Context, tx WriteTx) error {
			query := s.Bind(fmt.Sprintf("UPDATE %s SET %s = ? WHERE %s = ? AND %s = ?", column.table, column.valueColumn, column.idColumn, column.valueColumn))
			for i := range batch {
				replacement, err := secret.Encrypt(currentKey, batch[i].plaintext)
				if err != nil {
					return err
				}
				stored := any(replacement)
				if column.base64Encoded {
					stored = base64.StdEncoding.EncodeToString(replacement)
				}
				previous := any(batch[i].stored)
				if column.base64Encoded {
					previous = string(batch[i].stored)
				}
				result, err := tx.ExecContext(ctx, query, stored, batch[i].id, previous)
				clear(replacement)
				if err != nil {
					return err
				}
				changed, err := result.RowsAffected()
				if err != nil {
					return err
				}
				if changed > 1 {
					return errors.New("ciphertext update affected more than one row")
				}
			}
			return nil
		}); err != nil {
			for i := range values {
				clear(values[i].cipher)
				clear(values[i].plaintext)
				clear(values[i].stored)
			}
			return err
		}
		for i := range batch {
			clear(batch[i].cipher)
			clear(batch[i].plaintext)
			clear(batch[i].stored)
		}
	}
	return nil
}
