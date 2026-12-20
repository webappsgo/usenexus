package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

var ErrSecretConflict = errors.New("shared secret changed concurrently")
var ErrRotationNoQuorum = errors.New("cluster encryption key rotation has no majority quorum")

type SharedSecret struct {
	Value     string
	Version   int64
	UpdatedBy string
}

type SharedSecretSnapshot struct {
	Version int64
	Values  map[string]SharedSecret
}

// SeedClusterSync seeds configuration and encrypted file secrets under one cluster lock and transaction.
func (s *Store) SeedClusterSync(ctx context.Context, configValues, secretValues map[string]string, nodeID string) (configSeeded, secretsSeeded bool, retErr error) {
	if !s.ConfigSyncEnabled() {
		return false, false, nil
	}
	if strings.TrimSpace(nodeID) == "" {
		return false, false, errors.New("cluster node ID is required to seed shared configuration")
	}
	connection, err := s.serverWriteDB.Conn(ctx)
	if err != nil {
		return false, false, err
	}
	defer func() {
		if err := connection.Close(); err != nil && retErr == nil {
			retErr = fmt.Errorf("close cluster configuration connection: %w", err)
		}
	}()
	release, err := acquireConfigInitializationLock(ctx, connection, s.driver)
	if err != nil {
		return false, false, err
	}
	defer func() {
		if err := release(); err != nil && retErr == nil {
			retErr = fmt.Errorf("release cluster configuration initialization lock: %w", err)
		}
	}()
	tx, err := connection.BeginTx(ctx, nil)
	if err != nil {
		return false, false, err
	}
	defer func() { _ = tx.Rollback() }()
	var configCount int64
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM config`)).Scan(&configCount); err != nil {
		return false, false, err
	}
	if configCount == 0 {
		keys := sortedKeys(configValues)
		keyColumn := configKeyIdentifier(s.driver)
		for _, key := range keys {
			query := fmt.Sprintf(`INSERT INTO config (%s, value, revision, updated_by, updated_at) VALUES (?, ?, 1, ?, CURRENT_TIMESTAMP)`, keyColumn)
			if _, err := tx.ExecContext(ctx, s.Bind(query), key, configValues[key], "node:"+nodeID); err != nil {
				return false, false, err
			}
		}
		var metaCount int
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM config_meta WHERE id = ?`), 1).Scan(&metaCount); err != nil {
			return false, false, err
		}
		if metaCount == 0 {
			if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO config_meta (id, version, updated_at) VALUES (?, 1, CURRENT_TIMESTAMP)`), 1); err != nil {
				return false, false, fmt.Errorf("initialize shared configuration version: %w", err)
			}
		} else if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE config_meta SET version = version + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?`), 1); err != nil {
			return false, false, err
		}
		configSeeded = true
	}
	var secretMetaCount int
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM secrets_meta WHERE id = ?`), 1).Scan(&secretMetaCount); err != nil {
		return false, false, err
	}
	if secretMetaCount == 0 {
		version := int64(0)
		if len(secretValues) > 0 {
			version = 1
		}
		for _, key := range sortedKeys(secretValues) {
			query := fmt.Sprintf(`INSERT INTO secrets (%s, value_enc, version, updated_at, updated_by) VALUES (?, ?, 1, CURRENT_TIMESTAMP, ?)`, configKeyIdentifier(s.driver))
			if _, err := tx.ExecContext(ctx, s.Bind(query), key, secretValues[key], nodeID); err != nil {
				return false, false, fmt.Errorf("seed shared secret %s: %w", key, err)
			}
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO secrets_meta (id, version, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)`), 1, version); err != nil {
			return false, false, fmt.Errorf("initialize shared secrets version: %w", err)
		}
		secretsSeeded = true
	}
	if err := tx.Commit(); err != nil {
		return false, false, err
	}
	return configSeeded, secretsSeeded, nil
}

func (s *Store) LoadSharedSecretSnapshot(ctx context.Context) (SharedSecretSnapshot, error) {
	if !s.ConfigSyncEnabled() {
		return SharedSecretSnapshot{Values: map[string]SharedSecret{}}, nil
	}
	var snapshot SharedSecretSnapshot
	err := s.Read(ctx, ServerOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		if err := db.QueryRowContext(ctx, s.Bind(`SELECT version FROM secrets_meta WHERE id = ?`), 1).Scan(&snapshot.Version); err != nil {
			return err
		}
		rows, err := db.QueryContext(ctx, s.Bind(fmt.Sprintf(`SELECT %s, value_enc, version, updated_by FROM secrets ORDER BY %s`, configKeyIdentifier(s.driver), configKeyIdentifier(s.driver))))
		if err != nil {
			return err
		}
		snapshot.Values = make(map[string]SharedSecret)
		for rows.Next() {
			var key string
			var secret SharedSecret
			if err := rows.Scan(&key, &secret.Value, &secret.Version, &secret.UpdatedBy); err != nil {
				return errors.Join(err, rows.Close())
			}
			snapshot.Values[key] = secret
		}
		if err := rows.Err(); err != nil {
			return errors.Join(err, rows.Close())
		}
		return rows.Close()
	})
	return snapshot, err
}

// WriteSharedSecretChanges persists ciphertext only and rejects a stale per-key revision.
func (s *Store) WriteSharedSecretChanges(ctx context.Context, expected SharedSecretSnapshot, updates map[string]string, deletes []string, updatedBy string) error {
	if !s.ConfigSyncEnabled() {
		return nil
	}
	if s.IsDegraded() {
		return errors.New("shared secrets cannot be changed while the remote database is degraded")
	}
	if strings.TrimSpace(updatedBy) == "" {
		return errors.New("shared secret writer identity is required")
	}
	keys := make(map[string]struct{}, len(updates)+len(deletes))
	for key := range updates {
		keys[key] = struct{}{}
	}
	for _, key := range deletes {
		keys[key] = struct{}{}
	}
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		if s.IsDegraded() {
			return errors.New("shared secrets cannot be changed while the remote database is degraded")
		}
		changed := false
		for _, key := range sortedKeys(keys) {
			value, update := updates[key]
			old, expectedPresent := expected.Values[key]
			var currentValue string
			var currentVersion int64
			err := tx.QueryRowContext(ctx, s.Bind(fmt.Sprintf(`SELECT value_enc, version FROM secrets WHERE %s = ?`, configKeyIdentifier(s.driver))), key).Scan(&currentValue, &currentVersion)
			currentPresent := err == nil
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("read current shared secret %s: %w", key, err)
			}
			if currentPresent != expectedPresent || currentPresent && currentVersion != old.Version {
				if update && currentPresent && currentValue == value {
					continue
				}
				return fmt.Errorf("%w: %s", ErrSecretConflict, key)
			}
			if update {
				if currentPresent && currentValue == value {
					continue
				}
				if currentPresent {
					result, err := tx.ExecContext(ctx, s.Bind(fmt.Sprintf(`UPDATE secrets SET value_enc = ?, version = version + 1, updated_at = CURRENT_TIMESTAMP, updated_by = ? WHERE %s = ? AND version = ?`, configKeyIdentifier(s.driver))), value, updatedBy, key, currentVersion)
					if err != nil {
						return fmt.Errorf("write shared secret %s: %w", key, err)
					}
					affected, err := result.RowsAffected()
					if err != nil {
						return fmt.Errorf("confirm shared secret %s update: %w", key, err)
					}
					if affected != 1 {
						return fmt.Errorf("%w: %s", ErrSecretConflict, key)
					}
				} else if _, err := tx.ExecContext(ctx, s.Bind(fmt.Sprintf(`INSERT INTO secrets (%s, value_enc, version, updated_at, updated_by) VALUES (?, ?, 1, CURRENT_TIMESTAMP, ?)`, configKeyIdentifier(s.driver))), key, value, updatedBy); err != nil {
					return fmt.Errorf("write shared secret %s: %w", key, err)
				}
				changed = true
			} else if currentPresent {
				result, err := tx.ExecContext(ctx, s.Bind(fmt.Sprintf(`DELETE FROM secrets WHERE %s = ? AND version = ?`, configKeyIdentifier(s.driver))), key, currentVersion)
				if err != nil {
					return fmt.Errorf("remove shared secret %s: %w", key, err)
				}
				affected, err := result.RowsAffected()
				if err != nil {
					return fmt.Errorf("confirm shared secret %s removal: %w", key, err)
				}
				if affected != 1 {
					return fmt.Errorf("%w: %s", ErrSecretConflict, key)
				}
				changed = true
			}
		}
		if changed {
			if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE secrets_meta SET version = version + 1, updated_at = CURRENT_TIMESTAMP WHERE id = 1`)); err != nil {
				return fmt.Errorf("advance shared secrets version: %w", err)
			}
		}
		return nil
	})
}

// RotateClusterSecrets atomically replaces shared secret ciphertext and publishes
// the replacement key wrapped under the key currently held by every node.
func (s *Store) RotateClusterSecrets(ctx context.Context, expected SharedSecretSnapshot, replacement map[string]string, handoff, wrappedPrevious string, version int64, actor, reason, source, updatedBy string, now time.Time) error {
	if !s.ConfigSyncEnabled() {
		return errors.New("cluster secret synchronization is disabled")
	}
	for _, value := range []string{handoff, wrappedPrevious} {
		if !strings.HasPrefix(value, "enc:v1:") {
			return errors.New("encrypted key handoff and wrapped previous key are required")
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, "enc:v1:"))
		if err != nil || len(decoded) < 28 {
			return errors.New("encrypted key handoff or wrapped previous key is malformed")
		}
	}
	if version < 2 || strings.TrimSpace(actor) == "" || strings.TrimSpace(source) == "" || strings.TrimSpace(updatedBy) == "" || len(strings.TrimSpace(reason)) < 10 || len(strings.TrimSpace(reason)) > 500 {
		return errors.New("rotation version, actor, source, node identity, and 10–500 character reason are required")
	}
	if _, ok := replacement["server.security.encryption_key_rotation"]; ok {
		return errors.New("replacement secrets must not include the reserved key handoff")
	}
	for key, value := range replacement {
		if !strings.HasPrefix(key, "server.") || !strings.HasPrefix(value, "enc:v1:") {
			return fmt.Errorf("replacement shared secret %s is invalid or unencrypted", key)
		}
	}
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	startedAt := now.Format(time.RFC3339Nano)
	intent, err := json.Marshal(AppSecretRotationIntent{Actor: actor, Reason: strings.TrimSpace(reason), Source: source, StartedAt: startedAt})
	if err != nil {
		return fmt.Errorf("encode cluster encryption key rotation intent: %w", err)
	}
	until := now.Add(30 * 24 * time.Hour).Format(time.RFC3339Nano)
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		lockKey := "rotate:security.encryption_key"
		if s.postgresAdvisoryLocks {
			var acquired bool
			if err := tx.QueryRowContext(ctx, s.Bind(`SELECT pg_try_advisory_xact_lock(hashtext(?))`), lockKey).Scan(&acquired); err != nil {
				return fmt.Errorf("acquire PostgreSQL encryption key rotation lock: %w", err)
			}
			if !acquired {
				return errors.New("another cluster encryption key rotation is in progress")
			}
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO cluster_locks (lock_key, owner, acquired_at) VALUES (?, ?, ?)`), lockKey, updatedBy, now); err != nil {
			return fmt.Errorf("acquire cluster encryption key rotation lock: %w", err)
		}
		if err := s.verifyEncryptionKeyRotationQuorum(ctx, tx, updatedBy, version-1, now); err != nil {
			return err
		}
		for _, name := range []string{"encryption_key_previous", "encryption_key_previous_until", "encryption_key_rotation_audit"} {
			var existing string
			err := tx.QueryRowContext(ctx, s.Bind(`SELECT name FROM app_secrets WHERE name = ?`), name).Scan(&existing)
			if err == nil {
				return errors.New("encryption key rotation is already active")
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("check cluster encryption key rotation state: %w", err)
			}
		}
		appSecretInsert := s.Bind(`INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value, version = excluded.version, updated_at = excluded.updated_at`)
		for _, row := range []AppSecret{
			{Name: "encryption_key_rotation_audit", Value: string(intent), Version: version, UpdatedAt: startedAt},
			{Name: "encryption_key_previous", Value: wrappedPrevious, Version: version - 1, UpdatedAt: startedAt},
			{Name: "encryption_key_previous_until", Value: until, Version: version, UpdatedAt: startedAt},
			{Name: "encryption_key_rotated_at", Value: startedAt, Version: version, UpdatedAt: startedAt},
		} {
			if _, err := tx.ExecContext(ctx, appSecretInsert, row.Name, row.Value, row.Version, row.UpdatedAt); err != nil {
				return fmt.Errorf("persist cluster encryption key rotation state: %w", err)
			}
		}
		for key, current := range expected.Values {
			if key == "server.security.encryption_key_rotation" {
				continue
			}
			value, ok := replacement[key]
			if !ok {
				return fmt.Errorf("replacement ciphertext is missing secret %s", key)
			}
			result, err := tx.ExecContext(ctx, s.Bind(fmt.Sprintf(`UPDATE secrets SET value_enc = ?, version = version + 1, updated_at = CURRENT_TIMESTAMP, updated_by = ? WHERE %s = ? AND version = ?`, configKeyIdentifier(s.driver))), value, updatedBy, key, current.Version)
			if err != nil {
				return fmt.Errorf("rotate shared secret %s: %w", key, err)
			}
			affected, err := result.RowsAffected()
			if err != nil {
				return fmt.Errorf("confirm shared secret %s rotation: %w", key, err)
			}
			if affected != 1 {
				return fmt.Errorf("%w: %s", ErrSecretConflict, key)
			}
			delete(replacement, key)
		}
		for _, key := range sortedKeys(replacement) {
			if _, err := tx.ExecContext(ctx, s.Bind(fmt.Sprintf(`INSERT INTO secrets (%s, value_enc, version, updated_at, updated_by) VALUES (?, ?, 1, CURRENT_TIMESTAMP, ?)`, configKeyIdentifier(s.driver))), key, replacement[key], updatedBy); err != nil {
				return fmt.Errorf("insert rotated shared secret %s: %w", key, err)
			}
		}
		handoffValue := handoff
		var previousVersion int64
		err := tx.QueryRowContext(ctx, s.Bind(fmt.Sprintf(`SELECT version FROM secrets WHERE %s = ?`, configKeyIdentifier(s.driver))), "server.security.encryption_key_rotation").Scan(&previousVersion)
		if err == nil {
			if _, err := tx.ExecContext(ctx, s.Bind(fmt.Sprintf(`UPDATE secrets SET value_enc = ?, version = ?, updated_at = CURRENT_TIMESTAMP, updated_by = ? WHERE %s = ? AND version = ?`, configKeyIdentifier(s.driver))), handoffValue, version, updatedBy, "server.security.encryption_key_rotation", previousVersion); err != nil {
				return fmt.Errorf("update cluster encryption key handoff: %w", err)
			}
		} else if errors.Is(err, sql.ErrNoRows) {
			if _, err := tx.ExecContext(ctx, s.Bind(fmt.Sprintf(`INSERT INTO secrets (%s, value_enc, version, updated_at, updated_by) VALUES (?, ?, ?, CURRENT_TIMESTAMP, ?)`, configKeyIdentifier(s.driver))), "server.security.encryption_key_rotation", handoffValue, version, updatedBy); err != nil {
				return fmt.Errorf("publish cluster encryption key handoff: %w", err)
			}
		} else {
			return fmt.Errorf("read cluster encryption key handoff: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE secrets_meta SET version = version + 1, updated_at = CURRENT_TIMESTAMP WHERE id = 1`)); err != nil {
			return fmt.Errorf("advance shared secrets version after key rotation: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE cluster_nodes SET server_security_encryption_key_version = ?, last_heartbeat = ?, status = ? WHERE id = ?`), version, now, "healthy", updatedBy); err != nil {
			return fmt.Errorf("publish rotating node encryption key version: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM cluster_locks WHERE lock_key = ? AND owner = ?`), lockKey, updatedBy); err != nil {
			return fmt.Errorf("release cluster encryption key rotation lock: %w", err)
		}
		return nil
	})
}

func (s *Store) verifyEncryptionKeyRotationQuorum(ctx context.Context, tx WriteTx, nodeID string, currentVersion int64, now time.Time) error {
	rows, err := tx.QueryContext(ctx, s.Bind(`SELECT id, status, last_heartbeat, server_security_encryption_key_version FROM cluster_nodes`))
	if err != nil {
		return fmt.Errorf("read cluster heartbeats for encryption key rotation quorum: %w", err)
	}
	type heartbeat struct {
		id      string
		status  string
		seenAt  time.Time
		version int64
	}
	nodes := make([]heartbeat, 0)
	for rows.Next() {
		var item heartbeat
		if err := rows.Scan(&item.id, &item.status, &item.seenAt, &item.version); err != nil {
			_ = rows.Close()
			return err
		}
		nodes = append(nodes, item)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	total, healthy := 1, 1
	for _, node := range nodes {
		if node.id == nodeID {
			continue
		}
		age := now.Sub(node.seenAt)
		if node.status == "offline" || age > 5*time.Minute {
			continue
		}
		total++
		if node.status == "healthy" && age <= 90*time.Second && node.version == currentVersion {
			healthy++
		}
	}
	if healthy < total/2+1 {
		return fmt.Errorf("%w: %d healthy nodes for a %d-node quorum", ErrRotationNoQuorum, healthy, total)
	}
	return nil
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
