package store

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

type AppSecret struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	Version   int64  `json:"version"`
	UpdatedAt string `json:"updated_at"`
}

func (s *Store) EnsureGeneratedAppSecrets(ctx context.Context) error {
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
			value := make([]byte, 32)
			if _, err := rand.Read(value); err != nil {
				return fmt.Errorf("generate app secret %q: %w", name, err)
			}
			updatedAt := time.Now().UTC().Format(time.RFC3339Nano)
			if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, 1, ?) ON CONFLICT (name) DO NOTHING`), name, base64.RawStdEncoding.EncodeToString(value), updatedAt); err != nil {
				return fmt.Errorf("initialize app secret %q: %w", name, err)
			}
		}
		return nil
	})
}

func (s *Store) ImportAppSecretsIfMissing(ctx context.Context, values map[string]string) error {
	if len(values) == 0 {
		return nil
	}
	names := make([]string, 0, len(values))
	for name, value := range values {
		if strings.TrimSpace(name) == "" || value == "" {
			return errors.New("legacy application secret name and value are required")
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		query := s.Bind(`INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, 1, ?) ON CONFLICT (name) DO NOTHING`)
		for _, name := range names {
			if _, err := tx.ExecContext(ctx, query, name, values[name], time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
				return fmt.Errorf("import legacy application secret %q: %w", name, err)
			}
		}
		return nil
	})
}

func (s *Store) AppSecret(ctx context.Context, name string) (AppSecret, error) {
	var secret AppSecret
	err := s.Read(ctx, ServerOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, s.Bind(`SELECT name, value, version, updated_at FROM app_secrets WHERE name = ?`), name).Scan(&secret.Name, &secret.Value, &secret.Version, &secret.UpdatedAt)
	})
	if err != nil {
		return AppSecret{}, err
	}
	return secret, nil
}

func (s *Store) SetAppSecret(ctx context.Context, secret AppSecret) error {
	if secret.Name == "" || secret.Value == "" {
		return errors.New("app secret name and value are required")
	}
	if secret.Version < 1 {
		secret.Version = 1
	}
	if secret.UpdatedAt == "" {
		secret.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value, version = excluded.version, updated_at = excluded.updated_at`), secret.Name, secret.Value, secret.Version, secret.UpdatedAt)
		if err != nil {
			return fmt.Errorf("save app secret: %w", err)
		}
		return nil
	})
}

func (s *Store) DeleteAppSecret(ctx context.Context, name string) error {
	if name == "" {
		return errors.New("app secret name is required")
	}
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM app_secrets WHERE name = ?`), name)
		return err
	})
}

func (s *Store) ExportAppSecrets(ctx context.Context) ([]byte, error) {
	secrets := make([]AppSecret, 0)
	err := s.Read(ctx, ServerOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		rows, err := db.QueryContext(ctx, s.Bind(`SELECT name, value, version, updated_at FROM app_secrets ORDER BY name`))
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var secret AppSecret
			if err := rows.Scan(&secret.Name, &secret.Value, &secret.Version, &secret.UpdatedAt); err != nil {
				return err
			}
			secrets = append(secrets, secret)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("read app secrets for export: %w", err)
	}
	return json.Marshal(secrets)
}

func (s *Store) ImportAppSecrets(ctx context.Context, data []byte) error {
	var secrets []AppSecret
	if err := json.Unmarshal(data, &secrets); err != nil {
		return fmt.Errorf("decode app secrets import: %w", err)
	}
	seen := make(map[string]struct{}, len(secrets))
	for _, secret := range secrets {
		if secret.Name == "" || secret.Value == "" || secret.Version < 1 {
			return errors.New("app secrets import contains an invalid row")
		}
		if _, exists := seen[secret.Name]; exists {
			return fmt.Errorf("app secrets import repeats %q", secret.Name)
		}
		seen[secret.Name] = struct{}{}
	}
	sort.Slice(secrets, func(i, j int) bool { return secrets[i].Name < secrets[j].Name })
	query := s.Bind(`INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value, version = excluded.version, updated_at = excluded.updated_at`)
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		for _, secret := range secrets {
			if secret.UpdatedAt == "" {
				secret.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
			}
			if _, err := tx.ExecContext(ctx, query, secret.Name, secret.Value, secret.Version, secret.UpdatedAt); err != nil {
				return fmt.Errorf("import app secret %q: %w", secret.Name, err)
			}
		}
		return nil
	})
}

func (s *Store) AppSecretRows(ctx context.Context) ([]AppSecret, error) {
	var secrets []AppSecret
	err := s.Read(ctx, ServerOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		rows, err := db.QueryContext(ctx, s.Bind(`SELECT name, value, version, updated_at FROM app_secrets ORDER BY name`))
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var secret AppSecret
			if err := rows.Scan(&secret.Name, &secret.Value, &secret.Version, &secret.UpdatedAt); err != nil {
				return err
			}
			secrets = append(secrets, secret)
		}
		return rows.Err()
	})
	return secrets, err
}
