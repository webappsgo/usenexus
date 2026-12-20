package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

var ErrConfigConflict = errors.New("shared configuration changed concurrently")

type ConfigValue struct {
	Key      string
	Value    string
	Revision int64
}

type ConfigSnapshot struct {
	Version int64
	Values  map[string]ConfigValue
}

func (s *Store) ConfigSyncEnabled() bool {
	return s != nil && (s.driver == "pgx" || s.driver == "mysql" || s.driver == "sqlserver")
}

func (s *Store) LoadConfigSnapshot(ctx context.Context) (ConfigSnapshot, error) {
	if !s.ConfigSyncEnabled() {
		return ConfigSnapshot{Values: map[string]ConfigValue{}}, nil
	}
	tx, err := s.serverRead().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ConfigSnapshot{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var snapshot ConfigSnapshot
	keyColumn := configKeyIdentifier(s.driver)
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT version FROM config_meta WHERE id = ?`), 1).Scan(&snapshot.Version); err != nil {
		return ConfigSnapshot{}, err
	}
	rows, err := tx.QueryContext(ctx, s.Bind(fmt.Sprintf(`SELECT %s, value, revision FROM config ORDER BY %s`, keyColumn, keyColumn)))
	if err != nil {
		return ConfigSnapshot{}, err
	}
	snapshot.Values = make(map[string]ConfigValue)
	for rows.Next() {
		var item ConfigValue
		if err := rows.Scan(&item.Key, &item.Value, &item.Revision); err != nil {
			return ConfigSnapshot{}, errors.Join(err, rows.Close())
		}
		snapshot.Values[item.Key] = item
	}
	if err := rows.Err(); err != nil {
		return ConfigSnapshot{}, errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return ConfigSnapshot{}, err
	}
	return snapshot, tx.Commit()
}

func (s *Store) SeedConfigSync(ctx context.Context, values map[string]string, nodeID string) (seeded bool, retErr error) {
	if !s.ConfigSyncEnabled() {
		return false, nil
	}
	connection, err := s.serverWriteDB.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer func() {
		if err := connection.Close(); err != nil && retErr == nil {
			retErr = fmt.Errorf("close shared configuration connection: %w", err)
		}
	}()
	release, err := acquireConfigInitializationLock(ctx, connection, s.driver)
	if err != nil {
		return false, err
	}
	defer func() {
		if releaseErr := release(); releaseErr != nil && retErr == nil {
			retErr = fmt.Errorf("release shared configuration initialization lock: %w", releaseErr)
		}
	}()
	tx, err := connection.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	var count int64
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM config`)).Scan(&count); err != nil {
		return false, err
	}
	if count != 0 {
		return false, nil
	}
	if strings.TrimSpace(nodeID) == "" {
		return false, errors.New("cluster node ID is required to seed shared configuration")
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	keyColumn := configKeyIdentifier(s.driver)
	for _, key := range keys {
		query := fmt.Sprintf(`INSERT INTO config (%s, value, revision, updated_by, updated_at) VALUES (?, ?, 1, ?, CURRENT_TIMESTAMP)`, keyColumn)
		if _, err := tx.ExecContext(ctx, s.Bind(query), key, values[key], "node:"+nodeID); err != nil {
			return false, err
		}
	}
	var metaCount int
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM config_meta WHERE id = ?`), 1).Scan(&metaCount); err != nil {
		return false, err
	}
	if metaCount == 0 {
		if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO config_meta (id, version, updated_at) VALUES (?, 1, CURRENT_TIMESTAMP)`), 1); err != nil {
			return false, fmt.Errorf("initialize shared configuration version: %w", err)
		}
	} else {
		if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE config_meta SET version = version + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?`), 1); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func acquireConfigInitializationLock(ctx context.Context, connection *sql.Conn, driver string) (func() error, error) {
	const resource = "usenexus:shared-config-initialization"
	switch driver {
	case "pgx":
		if _, err := connection.ExecContext(ctx, `SELECT pg_advisory_lock(741927153801)`); err != nil {
			return nil, err
		}
		return func() error {
			releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := connection.ExecContext(releaseCtx, `SELECT pg_advisory_unlock(741927153801)`)
			return err
		}, nil
	case "mysql":
		var acquired sql.NullInt64
		if err := connection.QueryRowContext(ctx, `SELECT GET_LOCK(?, 60)`, resource).Scan(&acquired); err != nil {
			return nil, err
		}
		if !acquired.Valid || acquired.Int64 != 1 {
			return nil, errors.New("could not acquire shared configuration initialization lock")
		}
		return func() error {
			releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var released sql.NullInt64
			if err := connection.QueryRowContext(releaseCtx, `SELECT RELEASE_LOCK(?)`, resource).Scan(&released); err != nil {
				return err
			}
			if !released.Valid || released.Int64 != 1 {
				return errors.New("database did not release shared configuration initialization lock")
			}
			return nil
		}, nil
	case "sqlserver":
		var result int
		if err := connection.QueryRowContext(ctx, `DECLARE @lock_result int; EXEC @lock_result = sys.sp_getapplock @Resource = @resource, @LockMode = 'Exclusive', @LockOwner = 'Session', @LockTimeout = 60000; SELECT @lock_result`, sql.Named("resource", resource)).Scan(&result); err != nil {
			return nil, err
		}
		if result < 0 {
			return nil, fmt.Errorf("could not acquire shared configuration initialization lock: status %d", result)
		}
		return func() error {
			releaseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := connection.ExecContext(releaseCtx, `EXEC sys.sp_releaseapplock @Resource = @resource, @LockOwner = 'Session'`, sql.Named("resource", resource))
			return err
		}, nil
	default:
		return nil, errors.New("shared configuration initialization lock is unsupported for this database")
	}
}

func (s *Store) WriteConfigArea(ctx context.Context, oldValues, newValues map[string]string, updatedBy string) error {
	if !s.ConfigSyncEnabled() {
		return nil
	}
	if s.IsDegraded() {
		return errors.New("shared configuration cannot be changed while the remote database is degraded")
	}
	if strings.TrimSpace(updatedBy) == "" {
		return errors.New("shared configuration writer identity is required")
	}
	snapshot, err := s.LoadConfigSnapshot(ctx)
	if err != nil {
		return err
	}
	values := make(map[string]string, len(snapshot.Values))
	for key, value := range snapshot.Values {
		values[key] = value.Value
	}
	keys := make(map[string]struct{}, len(oldValues)+len(newValues))
	for key := range oldValues {
		keys[key] = struct{}{}
	}
	for key := range newValues {
		keys[key] = struct{}{}
	}
	for key := range keys {
		oldValue, oldExists := oldValues[key]
		newValue, newExists := newValues[key]
		if oldExists == newExists && oldValue == newValue {
			continue
		}
		if oldExists && !newExists {
			return fmt.Errorf("shared configuration key %s cannot be deleted; reset it to its default value", key)
		}
		current, currentExists := snapshot.Values[key]
		if currentExists != oldExists || currentExists && current.Value != oldValue {
			if currentExists && newExists && current.Value == newValue {
				continue
			}
			return fmt.Errorf("%w: %s differs from the last database copy", ErrConfigConflict, key)
		}
		if newExists {
			values[key] = newValue
		}
	}
	return s.WriteConfigChanges(ctx, snapshot, values, updatedBy)
}

func (s *Store) WriteConfigChanges(ctx context.Context, expected ConfigSnapshot, values map[string]string, updatedBy string) error {
	if !s.ConfigSyncEnabled() {
		return nil
	}
	if s.IsDegraded() {
		return errors.New("shared configuration cannot be changed while the remote database is degraded")
	}
	if strings.TrimSpace(updatedBy) == "" {
		return errors.New("shared configuration writer identity is required")
	}
	for key := range expected.Values {
		if _, present := values[key]; !present {
			return fmt.Errorf("shared configuration key %s cannot be deleted; reset it to its default value", key)
		}
	}
	keys := make(map[string]struct{}, len(expected.Values)+len(values))
	for key := range expected.Values {
		keys[key] = struct{}{}
	}
	for key := range values {
		keys[key] = struct{}{}
	}
	ordered := make([]string, 0, len(keys))
	for key := range keys {
		ordered = append(ordered, key)
	}
	sort.Strings(ordered)
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		if s.IsDegraded() {
			return errors.New("shared configuration cannot be changed while the remote database is degraded")
		}
		keyColumn := configKeyIdentifier(s.driver)
		for _, key := range ordered {
			old, expectedPresent := expected.Values[key]
			newValue, present := values[key]
			if expectedPresent == present && (!present || old.Value == newValue) {
				continue
			}
			var revision int64
			selectQuery := fmt.Sprintf(`SELECT revision FROM config WHERE %s = ?`, keyColumn)
			err := tx.QueryRowContext(ctx, s.Bind(selectQuery), key).Scan(&revision)
			if errors.Is(err, sql.ErrNoRows) {
				if expectedPresent {
					return fmt.Errorf("%w: %s was removed", ErrConfigConflict, key)
				}
				if !present {
					continue
				}
				insertQuery := fmt.Sprintf(`INSERT INTO config (%s, value, revision, updated_by, updated_at) VALUES (?, ?, 1, ?, CURRENT_TIMESTAMP)`, keyColumn)
				if _, err := tx.ExecContext(ctx, s.Bind(insertQuery), key, newValue, updatedBy); err != nil {
					if isConfigDuplicateRowError(err) {
						return fmt.Errorf("%w: %s was inserted first", ErrConfigConflict, key)
					}
					return fmt.Errorf("insert shared configuration %s: %w", key, err)
				}
			} else if err != nil {
				return err
			} else {
				if !expectedPresent || revision != old.Revision {
					return fmt.Errorf("%w: %s changed first", ErrConfigConflict, key)
				}
				updateQuery := fmt.Sprintf(`UPDATE config SET value = ?, revision = revision + 1, updated_by = ?, updated_at = CURRENT_TIMESTAMP WHERE %s = ? AND revision = ?`, keyColumn)
				result, err := tx.ExecContext(ctx, s.Bind(updateQuery), newValue, updatedBy, key, old.Revision)
				if err != nil {
					return err
				}
				affected, err := result.RowsAffected()
				if err != nil {
					return err
				}
				if affected != 1 {
					return fmt.Errorf("%w: %s changed first", ErrConfigConflict, key)
				}
			}
			metaResult, err := tx.ExecContext(ctx, s.Bind(`UPDATE config_meta SET version = version + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?`), 1)
			if err != nil {
				return err
			}
			metaRows, err := metaResult.RowsAffected()
			if err != nil || metaRows != 1 {
				return errors.New("shared configuration version row is missing")
			}
		}
		return nil
	})
}

func isConfigDuplicateRowError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	for _, marker := range []string{"duplicate key", "duplicate entry", "unique constraint", "unique violation", "error 2627", "error 2601", "error 1062", "23505"} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func configKeyIdentifier(driver string) string {
	switch driver {
	case "mysql":
		return "`key`"
	case "sqlserver":
		return "[key]"
	default:
		return "key"
	}
}
