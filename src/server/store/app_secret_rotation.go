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

type AppSecretRotationIntent struct {
	Actor     string `json:"actor"`
	Reason    string `json:"reason"`
	Source    string `json:"source"`
	StartedAt string `json:"started_at"`
}

type AppSecretRotationState struct {
	Current       AppSecret
	Previous      AppSecret
	PreviousUntil time.Time
	Intent        AppSecretRotationIntent
	HasIntent     bool
}

// AppSecretRotationState reads and validates the durable state needed to
// resume a database-backed application secret rotation.
func (s *Store) AppSecretRotationState(ctx context.Context, name string) (AppSecretRotationState, error) {
	current, err := s.AppSecret(ctx, name)
	if err != nil {
		return AppSecretRotationState{}, fmt.Errorf("read current application secret: %w", err)
	}
	previous, err := s.AppSecret(ctx, name+"_previous")
	if err != nil {
		return AppSecretRotationState{}, fmt.Errorf("read previous application secret: %w", err)
	}
	until, err := s.AppSecret(ctx, name+"_previous_until")
	if err != nil {
		return AppSecretRotationState{}, fmt.Errorf("read previous application secret expiry: %w", err)
	}
	if !validAppSecretEncoding(current.Value) || !validAppSecretEncoding(previous.Value) || current.Version <= previous.Version {
		return AppSecretRotationState{}, errors.New("application secret rotation versions or values are invalid")
	}
	previousUntil, err := time.Parse(time.RFC3339Nano, until.Value)
	if err != nil {
		return AppSecretRotationState{}, fmt.Errorf("parse previous application secret expiry: %w", err)
	}
	var intent AppSecretRotationIntent
	hasIntent := true
	audit, err := s.AppSecret(ctx, name+"_rotation_audit")
	if errors.Is(err, sql.ErrNoRows) {
		hasIntent = false
	} else if err != nil {
		return AppSecretRotationState{}, fmt.Errorf("read application secret rotation intent: %w", err)
	} else {
		if err := json.Unmarshal([]byte(audit.Value), &intent); err != nil {
			return AppSecretRotationState{}, fmt.Errorf("decode application secret rotation intent: %w", err)
		}
		if strings.TrimSpace(intent.Actor) == "" || strings.TrimSpace(intent.Source) == "" || len(strings.TrimSpace(intent.Reason)) < 10 || len(strings.TrimSpace(intent.Reason)) > 500 {
			return AppSecretRotationState{}, errors.New("application secret rotation intent is incomplete")
		}
		if _, err := time.Parse(time.RFC3339Nano, intent.StartedAt); err != nil {
			return AppSecretRotationState{}, fmt.Errorf("parse application secret rotation start time: %w", err)
		}
	}
	return AppSecretRotationState{Current: current, Previous: previous, PreviousUntil: previousUntil, Intent: intent, HasIntent: hasIntent}, nil
}

// PreviousAppSecret returns the previous key only while its grace deadline is
// in the future. A missing or expired previous key is reported as sql.ErrNoRows.
func (s *Store) PreviousAppSecret(ctx context.Context, name string, now time.Time) (AppSecret, error) {
	previous, err := s.AppSecret(ctx, name+"_previous")
	if err != nil {
		return AppSecret{}, err
	}
	until, err := s.AppSecret(ctx, name+"_previous_until")
	if err != nil {
		return AppSecret{}, err
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, until.Value)
	if err != nil {
		return AppSecret{}, fmt.Errorf("parse previous application secret expiry: %w", err)
	}
	if now.IsZero() {
		now = time.Now()
	}
	if !expiresAt.After(now) || !validAppSecretEncoding(previous.Value) {
		return AppSecret{}, sql.ErrNoRows
	}
	return previous, nil
}

// CompleteAppSecretRotation removes the durable intent only after the caller
// has completed re-encryption and successfully appended its audit event.
func (s *Store) CompleteAppSecretRotation(ctx context.Context, name string, intent AppSecretRotationIntent) error {
	encoded, err := json.Marshal(intent)
	if err != nil {
		return fmt.Errorf("encode completed application secret rotation intent: %w", err)
	}
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		result, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM app_secrets WHERE name = ? AND value = ?`), name+"_rotation_audit", string(encoded))
		if err != nil {
			return fmt.Errorf("remove completed application secret rotation intent: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("confirm application secret rotation intent removal: %w", err)
		}
		if changed > 1 {
			return errors.New("application secret rotation intent removal affected multiple rows")
		}
		if changed == 0 {
			var current string
			err := tx.QueryRowContext(ctx, s.Bind(`SELECT value FROM app_secrets WHERE name = ?`), name+"_rotation_audit").Scan(&current)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			if err != nil {
				return fmt.Errorf("check application secret rotation intent after removal: %w", err)
			}
			return errors.New("application secret rotation intent changed before completion")
		}
		return nil
	})
}

// BeginAppSecretRotation atomically stores the previous value, grace deadline,
// audit intent, and replacement for a database-backed secret.
func (s *Store) BeginAppSecretRotation(ctx context.Context, name, replacement, actor, reason, source string, now time.Time) error {
	grace, allowed := map[string]time.Duration{
		"installation_secret": 7 * 24 * time.Hour,
		"cookie_signing_key":  7 * 24 * time.Hour,
		"csrf_token_secret":   time.Hour,
	}[name]
	if !allowed {
		return errors.New("application secret does not support database rotation")
	}
	if strings.TrimSpace(actor) == "" || strings.TrimSpace(source) == "" || len(strings.TrimSpace(reason)) < 10 || len(strings.TrimSpace(reason)) > 500 {
		return errors.New("rotation actor, source, and a 10–500 character reason are required")
	}
	if !validAppSecretEncoding(replacement) {
		return errors.New("replacement application secret must encode exactly 32 bytes")
	}
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	startedAt := now.Format(time.RFC3339Nano)
	intent, err := json.Marshal(AppSecretRotationIntent{Actor: actor, Reason: strings.TrimSpace(reason), Source: source, StartedAt: startedAt})
	if err != nil {
		return fmt.Errorf("encode application secret rotation intent: %w", err)
	}
	previousName := name + "_previous"
	untilName := name + "_previous_until"
	intentName := name + "_rotation_audit"
	until := now.Add(grace).Format(time.RFC3339Nano)
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		var previous AppSecret
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT name, value, version, updated_at FROM app_secrets WHERE name = ?`), name).Scan(&previous.Name, &previous.Value, &previous.Version, &previous.UpdatedAt); err != nil {
			return fmt.Errorf("read current application secret: %w", err)
		}
		if !validAppSecretEncoding(previous.Value) {
			return errors.New("current application secret is malformed")
		}
		for _, reservedName := range []string{previousName, untilName, intentName} {
			var exists string
			err := tx.QueryRowContext(ctx, s.Bind(`SELECT name FROM app_secrets WHERE name = ?`), reservedName).Scan(&exists)
			if err == nil {
				return errors.New("application secret rotation is already active")
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("check application secret rotation state: %w", err)
			}
		}
		insert := s.Bind(`INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, ?, ?)`)
		for _, row := range []AppSecret{
			{Name: intentName, Value: string(intent), Version: previous.Version, UpdatedAt: startedAt},
			{Name: previousName, Value: previous.Value, Version: previous.Version, UpdatedAt: startedAt},
			{Name: untilName, Value: until, Version: previous.Version, UpdatedAt: startedAt},
		} {
			if _, err := tx.ExecContext(ctx, insert, row.Name, row.Value, row.Version, row.UpdatedAt); err != nil {
				return fmt.Errorf("persist application secret rotation state: %w", err)
			}
		}
		result, err := tx.ExecContext(ctx, s.Bind(`UPDATE app_secrets SET value = ?, version = ?, updated_at = ? WHERE name = ? AND version = ?`), replacement, previous.Version+1, startedAt, name, previous.Version)
		if err != nil {
			return fmt.Errorf("replace application secret: %w", err)
		}
		if changed, err := result.RowsAffected(); err != nil || changed != 1 {
			if err != nil {
				return fmt.Errorf("confirm application secret replacement: %w", err)
			}
			return errors.New("application secret changed during rotation")
		}
		return nil
	})
}

func validAppSecretEncoding(value string) bool {
	decoded, err := base64.RawStdEncoding.DecodeString(value)
	return err == nil && len(decoded) == 32
}
