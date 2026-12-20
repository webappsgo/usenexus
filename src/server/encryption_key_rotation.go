package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/secret"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

// RotateEncryptionKey stages, persists, activates, and migrates the canonical
// at-rest encryption key as one auditable operation.
func (a *App) RotateEncryptionKey(ctx context.Context, actor, reason, source string) error {
	if a.Store == nil || a.ConfigPath == "" {
		return errors.New("encryption key rotation storage is unavailable")
	}
	if a.Store.IsDegraded() {
		return errors.New("encryption key rotation is unavailable while the database is degraded")
	}
	if a.Store.ConfigSyncEnabled() {
		degraded, err := a.Store.HasDegradedClusterNode(ctx)
		if err != nil {
			return fmt.Errorf("check cluster health before encryption key rotation: %w", err)
		}
		if degraded {
			cause := errors.New("encryption key rotation is unavailable while a cluster node is degraded")
			return errors.Join(cause, a.auditClusterRotationRefusal(ctx, actor, source, cause.Error()))
		}
	}
	if a.AuditLog == nil {
		return errors.New("encryption key rotation audit writer is unavailable")
	}
	config.EncryptionKeyMu.Lock()
	defer config.EncryptionKeyMu.Unlock()
	securityPGPKeyMu.Lock()
	defer securityPGPKeyMu.Unlock()
	cfg := a.configSnapshot()
	current, err := decodeEncryptionKey(cfg.Server.Security.EncryptionKey)
	if err != nil {
		return err
	}
	defer clear(current)
	if cfg.Server.Security.EncryptionKeyVersion < 1 || cfg.Server.Security.EncryptionKeyVersion == int(^uint(0)>>1) {
		return errors.New("encryption key version is invalid")
	}
	if _, err := a.Store.AppSecret(ctx, "encryption_key_previous"); err == nil {
		return errors.New("encryption key rotation is already active; wait for the 30-day grace period")
	} else if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("check existing encryption key rotation: %w", err)
	}
	replacement := make([]byte, 32)
	if _, err := rand.Read(replacement); err != nil {
		return fmt.Errorf("generate replacement encryption key: %w", err)
	}
	defer clear(replacement)
	nextVersion := cfg.Server.Security.EncryptionKeyVersion + 1
	if err := config.StageEncryptionKeyRotation(a.ConfigPath, current, replacement, nextVersion); err != nil {
		return fmt.Errorf("stage replacement encryption key: %w", err)
	}
	written := false
	defer func() {
		if !written {
			staged := filepath.Join(filepath.Dir(a.ConfigPath), "secrets.yml.new")
			if err := os.Remove(staged); err != nil && !errors.Is(err, os.ErrNotExist) && a.Logger != nil {
				a.Logger.Error("remove uncommitted staged encryption key", "error", err)
			}
		}
	}()
	wrapped, err := secret.Encrypt(replacement, current)
	if err != nil {
		return fmt.Errorf("wrap previous encryption key: %w", err)
	}
	wrappedValue := "enc:v1:" + base64.StdEncoding.EncodeToString(wrapped)
	now := time.Now().UTC()
	if a.Store.ConfigSyncEnabled() {
		snapshot, err := a.Store.LoadSharedSecretSnapshot(ctx)
		if err != nil {
			return fmt.Errorf("load cluster secrets before key rotation: %w", err)
		}
		stagedData, err := os.ReadFile(filepath.Join(filepath.Dir(a.ConfigPath), "secrets.yml.new"))
		if err != nil {
			return fmt.Errorf("read staged cluster secrets before key rotation: %w", err)
		}
		plainSecrets, err := config.SharedSecretValuesFromData(stagedData)
		if err != nil {
			return fmt.Errorf("parse staged cluster secrets before key rotation: %w", err)
		}
		rotatedSecrets, err := config.EncryptSharedSecretValuesWithKey(plainSecrets, replacement)
		if err != nil {
			return err
		}
		handoff, err := config.EncryptClusterEncryptionKeyHandoff(current, replacement, nextVersion)
		if err != nil {
			return err
		}
		if err := a.Store.RotateClusterSecrets(ctx, snapshot, rotatedSecrets, handoff, wrappedValue, int64(nextVersion), actor, reason, source, cfg.Server.Cluster.ID, now); err != nil {
			persistErr := fmt.Errorf("persist cluster encryption key rotation: %w", err)
			if errors.Is(err, store.ErrRotationNoQuorum) {
				return errors.Join(persistErr, a.auditClusterRotationRefusal(ctx, actor, source, err.Error()))
			}
			return persistErr
		}
	} else if err := a.Store.BeginEncryptionKeyRotation(ctx, wrappedValue, nextVersion, actor, reason, source, now); err != nil {
		return err
	}
	if err := config.ActivateEncryptionKeyRotation(a.ConfigPath); err != nil {
		written = true
		return fmt.Errorf("activate replacement encryption key; restart recovery is required: %w", err)
	}
	written = true
	encodedReplacement := base64.StdEncoding.EncodeToString(replacement)
	a.updateConfig(func(current *appConfig) {
		current.Server.Security.EncryptionKey = encodedReplacement
		current.Server.Security.EncryptionKeyVersion = nextVersion
	})
	if err := a.reencryptSecurityReportRows(ctx, replacement, current); err != nil {
		return fmt.Errorf("reencrypt security reports: %w", err)
	}
	state, err := a.Store.EncryptionKeyRotationState(ctx)
	if err != nil {
		return err
	}
	entry := encryptionKeyRotationAudit(state.Intent, false)
	if err := a.AuditLog.Append(ctx, entry); err != nil {
		return fmt.Errorf("append encryption key rotation audit event: %w", err)
	}
	if err := a.Store.CompleteAppSecretRotation(ctx, "encryption_key", state.Intent); err != nil {
		return fmt.Errorf("complete encryption key rotation audit intent: %w", err)
	}
	return nil
}

func (a *App) auditClusterRotationRefusal(ctx context.Context, actor, source, reason string) error {
	actorType, actorID := "system", ""
	if parts := strings.SplitN(actor, ":", 2); len(parts) == 2 && (parts[0] == "admin" || parts[0] == "user" || parts[0] == "cli") {
		actorType, actorID = parts[0], parts[1]
	}
	nodeID := a.configSnapshot().Server.Cluster.ID
	entry := audit.Entry{Event: "cluster.rotation_aborted_no_quorum", Category: "security", Severity: "warn", Actor: audit.Actor{Type: actorType, ID: actorID}, Source: source, Reason: reason, Target: map[string]any{"type": "secret", "id": "security.encryption_key"}, Details: map[string]any{"node": nodeID}, Result: "failure", NodeID: nodeID}
	if err := a.AuditLog.Append(ctx, entry); err != nil {
		return fmt.Errorf("record cluster encryption key rotation refusal: %w", err)
	}
	return nil
}

// RecoverEncryptionKeyRotation completes an interrupted report migration and
// records the original rotation intent before making the intent disposable.
func (a *App) RecoverEncryptionKeyRotation(ctx context.Context, appendAudit func(context.Context, audit.Entry) error) error {
	if a.Store == nil {
		return errors.New("encryption key rotation store is unavailable")
	}
	if appendAudit == nil {
		return errors.New("encryption key rotation audit writer is unavailable")
	}
	config.EncryptionKeyMu.Lock()
	defer config.EncryptionKeyMu.Unlock()
	securityPGPKeyMu.Lock()
	defer securityPGPKeyMu.Unlock()
	_, intentErr := a.Store.AppSecret(ctx, "encryption_key_rotation_audit")
	if errors.Is(intentErr, sql.ErrNoRows) {
		staged, stagedVersion, stagedErr := config.ReadStagedEncryptionKey(a.ConfigPath)
		if errors.Is(stagedErr, os.ErrNotExist) {
			return nil
		}
		if stagedErr != nil {
			return fmt.Errorf("read staged encryption key without durable rotation intent: %w", stagedErr)
		}
		defer clear(staged)
		cfg := a.configSnapshot()
		current, decodeErr := decodeEncryptionKey(cfg.Server.Security.EncryptionKey)
		if decodeErr != nil {
			return decodeErr
		}
		defer clear(current)
		if cfg.Server.Security.EncryptionKeyVersion < 1 || stagedVersion != cfg.Server.Security.EncryptionKeyVersion+1 {
			return errors.New("staged encryption key version does not follow the active key")
		}
		wrapped, wrapErr := secret.Encrypt(staged, current)
		if wrapErr != nil {
			return fmt.Errorf("wrap previous encryption key during staged recovery: %w", wrapErr)
		}
		now := time.Now().UTC()
		wrappedValue := "enc:v1:" + base64.StdEncoding.EncodeToString(wrapped)
		actor := "system:startup-recovery"
		reason := "Recovered staged encryption key rotation; original actor and reason were not durably recorded."
		if a.Store.ConfigSyncEnabled() {
			snapshot, err := a.Store.LoadSharedSecretSnapshot(ctx)
			if err != nil {
				return fmt.Errorf("load cluster secrets during staged key recovery: %w", err)
			}
			stagedData, err := os.ReadFile(filepath.Join(filepath.Dir(a.ConfigPath), "secrets.yml.new"))
			if err != nil {
				return fmt.Errorf("read staged cluster secrets during key recovery: %w", err)
			}
			plainSecrets, err := config.SharedSecretValuesFromData(stagedData)
			if err != nil {
				return fmt.Errorf("parse staged cluster secrets during key recovery: %w", err)
			}
			encryptedSecrets, err := config.EncryptSharedSecretValuesWithKey(plainSecrets, staged)
			if err != nil {
				return err
			}
			handoff, err := config.EncryptClusterEncryptionKeyHandoff(current, staged, stagedVersion)
			if err != nil {
				return err
			}
			if err := a.Store.RotateClusterSecrets(ctx, snapshot, encryptedSecrets, handoff, wrappedValue, int64(stagedVersion), actor, reason, "local", cfg.Server.Cluster.ID, now); err != nil {
				return fmt.Errorf("persist staged cluster encryption key recovery: %w", err)
			}
		} else if err := a.Store.BeginEncryptionKeyRotation(ctx, wrappedValue, stagedVersion, actor, reason, "local", now); err != nil {
			return fmt.Errorf("persist staged encryption key recovery: %w", err)
		}
	} else if intentErr != nil {
		return fmt.Errorf("check encryption key rotation recovery: %w", intentErr)
	}
	state, err := a.Store.EncryptionKeyRotationState(ctx)
	if err != nil {
		return fmt.Errorf("read encryption key rotation state: %w", err)
	}
	cfg := a.configSnapshot()
	staged, stagedVersion, stagedErr := config.ReadStagedEncryptionKey(a.ConfigPath)
	if stagedErr == nil {
		if err := config.ActivateEncryptionKeyRotation(a.ConfigPath); err != nil {
			clear(staged)
			return fmt.Errorf("activate staged encryption key during recovery: %w", err)
		}
		encodedStaged := base64.StdEncoding.EncodeToString(staged)
		a.updateConfig(func(current *appConfig) {
			current.Server.Security.EncryptionKey = encodedStaged
			current.Server.Security.EncryptionKeyVersion = stagedVersion
		})
		cfg.Server.Security.EncryptionKey = encodedStaged
		cfg.Server.Security.EncryptionKeyVersion = stagedVersion
		clear(staged)
	} else if !errors.Is(stagedErr, os.ErrNotExist) {
		return fmt.Errorf("read staged encryption key during recovery: %w", stagedErr)
	}
	current, err := decodeEncryptionKey(cfg.Server.Security.EncryptionKey)
	if err != nil {
		return err
	}
	defer clear(current)
	if int64(cfg.Server.Security.EncryptionKeyVersion) != state.Version {
		return errors.New("loaded encryption key version does not match the durable rotation state")
	}
	wrapper, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(state.PreviousWrapped, "enc:v1:"))
	if err != nil {
		return errors.New("wrapped previous encryption key has invalid encoding")
	}
	previous, err := secret.Decrypt(current, wrapper)
	if err != nil || len(previous) != 32 {
		return errors.New("wrapped previous encryption key cannot be decrypted")
	}
	defer clear(previous)
	if err := a.reencryptSecurityReportRows(ctx, current, previous); err != nil {
		return fmt.Errorf("resume encryption-key security report migration: %w", err)
	}
	entry := encryptionKeyRotationAudit(state.Intent, true)
	if err := appendAudit(ctx, entry); err != nil {
		return fmt.Errorf("append recovered encryption key rotation audit event: %w", err)
	}
	if err := a.Store.CompleteAppSecretRotation(ctx, "encryption_key", state.Intent); err != nil {
		return fmt.Errorf("complete encryption key rotation recovery: %w", err)
	}
	return nil
}

func decodeEncryptionKey(value string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(key) != 32 {
		key, err = base64.RawStdEncoding.DecodeString(value)
	}
	if err != nil || len(key) != 32 {
		return nil, errors.New("configured encryption key is malformed")
	}
	return key, nil
}

func (a *App) previousEncryptionKey(ctx context.Context, current []byte) ([]byte, error) {
	if a.Store == nil {
		return nil, sql.ErrNoRows
	}
	previous, err := a.Store.AppSecret(ctx, "encryption_key_previous")
	if err != nil {
		return nil, err
	}
	until, err := a.Store.AppSecret(ctx, "encryption_key_previous_until")
	if err != nil {
		return nil, err
	}
	deadline, err := time.Parse(time.RFC3339Nano, until.Value)
	if err != nil {
		return nil, err
	}
	if !deadline.After(time.Now()) {
		return nil, sql.ErrNoRows
	}
	encoded := strings.TrimPrefix(previous.Value, "enc:v1:")
	if encoded == previous.Value {
		return nil, errors.New("wrapped previous encryption key is malformed")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("wrapped previous encryption key has invalid encoding")
	}
	key, err := secret.Decrypt(current, ciphertext)
	if err != nil || len(key) != 32 {
		clear(key)
		return nil, errors.New("wrapped previous encryption key cannot be decrypted")
	}
	return key, nil
}

func (a *App) reencryptSecurityReportRows(ctx context.Context, current, previous []byte) error {
	cursor := ""
	for {
		type encryptedReport struct {
			id      string
			body    []byte
			contact []byte
		}
		batch := make([]encryptedReport, 0, 100)
		if err := a.Store.Read(ctx, store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
			rows, err := db.QueryContext(ctx, `SELECT tracking_id, body_enc, contact_enc FROM security_reports WHERE body_alg = ? AND tracking_id > ? ORDER BY tracking_id LIMIT 100`, "aes-256-gcm", cursor)
			if err != nil {
				return err
			}
			var scanErr error
			for rows.Next() {
				var item encryptedReport
				if err := rows.Scan(&item.id, &item.body, &item.contact); err != nil {
					scanErr = err
					break
				}
				batch = append(batch, item)
			}
			return errors.Join(scanErr, rows.Err(), rows.Close())
		}); err != nil {
			return fmt.Errorf("read encrypted security report batch: %w", err)
		}
		if len(batch) == 0 {
			return nil
		}
		if err := a.Store.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
			for _, item := range batch {
				body, err := reencryptValue(item.body, current, previous)
				if err != nil {
					return fmt.Errorf("reencrypt security report %q body: %w", item.id, err)
				}
				contact := item.contact
				if len(contact) != 0 {
					contact, err = reencryptValue(contact, current, previous)
					if err != nil {
						return fmt.Errorf("reencrypt security report %q contact: %w", item.id, err)
					}
				}
				if _, err := tx.ExecContext(ctx, a.Store.Bind(`UPDATE security_reports SET body_enc = ?, contact_enc = ?, updated_at = ? WHERE tracking_id = ? AND body_alg = ?`), body, contact, time.Now().UTC(), item.id, "aes-256-gcm"); err != nil {
					return fmt.Errorf("save reencrypted security report %q: %w", item.id, err)
				}
			}
			return nil
		}); err != nil {
			return err
		}
		cursor = batch[len(batch)-1].id
	}
}

func reencryptValue(ciphertext, current, previous []byte) ([]byte, error) {
	plain, err := service.DecryptSecret(current, ciphertext)
	if err == nil {
		clear(plain)
		return append([]byte(nil), ciphertext...), nil
	}
	plain, err = service.DecryptSecret(previous, ciphertext)
	if err != nil {
		return nil, errors.New("ciphertext is unreadable under both active and previous keys")
	}
	defer clear(plain)
	return service.EncryptSecret(current, plain)
}

func encryptionKeyRotationAudit(intent store.AppSecretRotationIntent, recovered bool) audit.Entry {
	actorType, actorID := "system", ""
	if parts := strings.SplitN(intent.Actor, ":", 2); len(parts) == 2 && (parts[0] == "admin" || parts[0] == "user") {
		actorType, actorID = parts[0], parts[1]
	}
	details := map[string]any{"key": "encryption_key", "initiated_by": intent.Actor}
	if recovered {
		details["recovered"] = true
	}
	return audit.Entry{Event: "security.encryption_key_rotated", Category: "security", Severity: "info", Actor: audit.Actor{Type: actorType, ID: actorID}, Source: intent.Source, Reason: intent.Reason, Result: "success", Details: details}
}
