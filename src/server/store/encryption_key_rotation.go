package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type EncryptionKeyRotationState struct {
	PreviousWrapped string
	Version         int64
	PreviousUntil   time.Time
	Intent          AppSecretRotationIntent
	HasIntent       bool
}

// BeginEncryptionKeyRotation atomically stores the new-key-wrapped old key,
// its grace deadline, and the audit intent before the staged key is activated.
func (s *Store) BeginEncryptionKeyRotation(ctx context.Context, wrappedPrevious string, version int, actor, reason, source string, now time.Time) error {
	if s == nil || !strings.HasPrefix(wrappedPrevious, "enc:v1:") {
		return errors.New("wrapped previous encryption key is required")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(wrappedPrevious, "enc:v1:"))
	if err != nil || len(ciphertext) < 28 {
		return errors.New("wrapped previous encryption key is malformed")
	}
	if version < 2 || strings.TrimSpace(actor) == "" || strings.TrimSpace(source) == "" || len(strings.TrimSpace(reason)) < 10 || len(strings.TrimSpace(reason)) > 500 {
		return errors.New("rotation version, actor, source, and a 10–500 character reason are required")
	}
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	startedAt := now.Format(time.RFC3339Nano)
	intent, err := json.Marshal(AppSecretRotationIntent{Actor: actor, Reason: strings.TrimSpace(reason), Source: source, StartedAt: startedAt})
	if err != nil {
		return fmt.Errorf("encode encryption key rotation intent: %w", err)
	}
	until := now.Add(30 * 24 * time.Hour).Format(time.RFC3339Nano)
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		for _, name := range []string{"encryption_key_previous", "encryption_key_previous_until", "encryption_key_rotation_audit"} {
			var existing string
			err := tx.QueryRowContext(ctx, s.Bind(`SELECT name FROM app_secrets WHERE name = ?`), name).Scan(&existing)
			if err == nil {
				return errors.New("encryption key rotation is already active")
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("check encryption key rotation state: %w", err)
			}
		}
		insert := s.Bind(`INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, ?, ?)`)
		for _, row := range []AppSecret{
			{Name: "encryption_key_rotation_audit", Value: string(intent), Version: int64(version), UpdatedAt: startedAt},
			{Name: "encryption_key_previous", Value: wrappedPrevious, Version: int64(version - 1), UpdatedAt: startedAt},
			{Name: "encryption_key_previous_until", Value: until, Version: int64(version), UpdatedAt: startedAt},
		} {
			if _, err := tx.ExecContext(ctx, insert, row.Name, row.Value, row.Version, row.UpdatedAt); err != nil {
				return fmt.Errorf("persist encryption key rotation state: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value, version = excluded.version, updated_at = excluded.updated_at`), "encryption_key_rotated_at", startedAt, version, startedAt); err != nil {
			return fmt.Errorf("persist last encryption key rotation time: %w", err)
		}
		return nil
	})
}

// EncryptionKeyRotationState reads the durable recovery data for a staged key.
func (s *Store) EncryptionKeyRotationState(ctx context.Context) (EncryptionKeyRotationState, error) {
	previous, err := s.AppSecret(ctx, "encryption_key_previous")
	if err != nil {
		return EncryptionKeyRotationState{}, fmt.Errorf("read wrapped previous encryption key: %w", err)
	}
	until, err := s.AppSecret(ctx, "encryption_key_previous_until")
	if err != nil {
		return EncryptionKeyRotationState{}, fmt.Errorf("read encryption key grace deadline: %w", err)
	}
	previousUntil, err := time.Parse(time.RFC3339Nano, until.Value)
	if err != nil {
		return EncryptionKeyRotationState{}, fmt.Errorf("parse encryption key grace deadline: %w", err)
	}
	if !strings.HasPrefix(previous.Value, "enc:v1:") {
		return EncryptionKeyRotationState{}, errors.New("wrapped previous encryption key is malformed")
	}
	if previous.Version < 1 || until.Version != previous.Version+1 {
		return EncryptionKeyRotationState{}, errors.New("encryption key rotation versions are inconsistent")
	}
	var intent AppSecretRotationIntent
	hasIntent := true
	audit, err := s.AppSecret(ctx, "encryption_key_rotation_audit")
	if errors.Is(err, sql.ErrNoRows) {
		hasIntent = false
	} else if err != nil {
		return EncryptionKeyRotationState{}, fmt.Errorf("read encryption key rotation audit intent: %w", err)
	} else {
		if audit.Version != until.Version {
			return EncryptionKeyRotationState{}, errors.New("encryption key rotation audit version is inconsistent")
		}
		if err := json.Unmarshal([]byte(audit.Value), &intent); err != nil {
			return EncryptionKeyRotationState{}, fmt.Errorf("decode encryption key rotation audit intent: %w", err)
		}
		if strings.TrimSpace(intent.Actor) == "" || strings.TrimSpace(intent.Source) == "" || len(strings.TrimSpace(intent.Reason)) < 10 || len(strings.TrimSpace(intent.Reason)) > 500 {
			return EncryptionKeyRotationState{}, errors.New("encryption key rotation audit intent is incomplete")
		}
		if _, err := time.Parse(time.RFC3339Nano, intent.StartedAt); err != nil {
			return EncryptionKeyRotationState{}, fmt.Errorf("parse encryption key rotation start time: %w", err)
		}
	}
	return EncryptionKeyRotationState{PreviousWrapped: previous.Value, Version: until.Version, PreviousUntil: previousUntil, Intent: intent, HasIntent: hasIntent}, nil
}

// RetireEncryptionKeyRotation removes the wrapped old key after its grace period.
func (s *Store) RetireEncryptionKeyRotation(ctx context.Context, now time.Time) error {
	if now.IsZero() {
		now = time.Now()
	}
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		var until string
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT value FROM app_secrets WHERE name = ?`), "encryption_key_previous_until").Scan(&until); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return fmt.Errorf("read encryption key retirement deadline: %w", err)
		}
		deadline, err := time.Parse(time.RFC3339Nano, until)
		if err != nil {
			return fmt.Errorf("parse encryption key retirement deadline: %w", err)
		}
		if deadline.After(now) {
			return errors.New("encryption key grace period has not expired")
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM app_secrets WHERE name IN (?, ?, ?)`), "encryption_key_previous", "encryption_key_previous_until", "encryption_key_rotation_audit"); err != nil {
			return fmt.Errorf("retire previous encryption key: %w", err)
		}
		if s.ConfigSyncEnabled() {
			result, err := tx.ExecContext(ctx, s.Bind(fmt.Sprintf(`DELETE FROM secrets WHERE %s = ?`, configKeyIdentifier(s.driver))), "server.security.encryption_key_rotation")
			if err != nil {
				return fmt.Errorf("retire cluster encryption key handoff: %w", err)
			}
			if affected, _ := result.RowsAffected(); affected > 0 {
				if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE secrets_meta SET version = version + 1, updated_at = CURRENT_TIMESTAMP WHERE id = 1`)); err != nil {
					return fmt.Errorf("advance shared secret version after key handoff retirement: %w", err)
				}
			}
		}
		return nil
	})
}
