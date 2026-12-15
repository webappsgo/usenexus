package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// RestoreRemoteState seeds empty remote application tables and independently imports missing secrets.
func (s *Store) RestoreRemoteState(ctx context.Context, serverPath, usersPath string, secretsJSON []byte) (bool, bool, error) {
	if s == nil || s.driver == "sqlite" || s.serverWriteDB == nil {
		return false, false, errors.New("remote database store is required")
	}
	if (serverPath == "") != (usersPath == "") {
		return false, false, errors.New("both SQLite database paths are required for seeding")
	}
	if serverPath != "" {
		for _, path := range []string{serverPath, usersPath} {
			if _, err := os.Stat(path); err != nil {
				return false, false, fmt.Errorf("inspect SQLite seed database: %w", err)
			}
		}
	}
	tx, err := s.serverWriteDB.BeginTx(ctx, nil)
	if err != nil {
		return false, false, fmt.Errorf("begin remote database restore: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	seeded := false
	if serverPath != "" {
		empty := true
		for table := range serverOwnedTables {
			if table == "app_secrets" {
				continue
			}
			hasRows, err := s.remoteTableHasRows(ctx, tx, table)
			if err != nil {
				return false, false, err
			}
			if hasRows {
				empty = false
				break
			}
		}
		if empty {
			for table := range userOwnedTables {
				hasRows, err := s.remoteTableHasRows(ctx, tx, table)
				if err != nil {
					return false, false, err
				}
				if hasRows {
					empty = false
					break
				}
			}
		}
		if empty {
			serverSource, err := openDatabase(ctx, "sqlite", sqliteDataSource(serverPath, false), &dbMetricObserver{})
			if err != nil {
				return false, false, fmt.Errorf("open SQLite server seed: %w", err)
			}
			defer func() { _ = serverSource.Close() }()
			usersSource, err := openDatabase(ctx, "sqlite", sqliteDataSource(usersPath, false), &dbMetricObserver{})
			if err != nil {
				return false, false, fmt.Errorf("open SQLite users seed: %w", err)
			}
			defer func() { _ = usersSource.Close() }()
			if err := copySQLiteSeedTables(ctx, tx, serverSource, s.driver, serverOwnedTables, false); err != nil {
				return false, false, fmt.Errorf("seed remote server tables: %w", err)
			}
			if err := copySQLiteSeedTables(ctx, tx, usersSource, s.driver, userOwnedTables, true); err != nil {
				return false, false, fmt.Errorf("seed remote users tables: %w", err)
			}
			seeded = true
		}
	}
	secretCount, err := s.remoteAppSecretCount(ctx, tx)
	if err != nil {
		return false, false, err
	}
	secretsImported := false
	if secretCount == 0 {
		var secrets []AppSecret
		if err := json.Unmarshal(secretsJSON, &secrets); err != nil {
			return false, false, fmt.Errorf("decode restored application secrets: %w", err)
		}
		if len(secrets) == 0 {
			return false, false, errors.New("backup has no application secrets to restore")
		}
		seen := make(map[string]struct{}, len(secrets))
		insert := bindFor(s.driver, `INSERT INTO app_secrets (name, value, version, updated_at) VALUES (?, ?, ?, ?)`)
		for _, secret := range secrets {
			if secret.Name == "" || secret.Value == "" || secret.Version < 1 {
				return false, false, errors.New("application secrets import contains an invalid row")
			}
			if _, exists := seen[secret.Name]; exists {
				return false, false, fmt.Errorf("application secrets import repeats %q", secret.Name)
			}
			seen[secret.Name] = struct{}{}
			if secret.UpdatedAt == "" {
				secret.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
			}
			if _, err := tx.ExecContext(ctx, insert, secret.Name, secret.Value, secret.Version, secret.UpdatedAt); err != nil {
				return false, false, fmt.Errorf("restore application secret %q: %w", secret.Name, err)
			}
		}
		secretsImported = true
	}
	if err := tx.Commit(); err != nil {
		return false, false, fmt.Errorf("commit remote database restore: %w", err)
	}
	return seeded, secretsImported, nil
}

func (s *Store) remoteAppSecretCount(ctx context.Context, tx *sql.Tx) (int64, error) {
	var count int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM srv_app_secrets`).Scan(&count); err != nil {
		return 0, fmt.Errorf("inspect remote application secrets: %w", err)
	}
	return count, nil
}

func (s *Store) remoteTableHasRows(ctx context.Context, tx *sql.Tx, table string) (bool, error) {
	remoteTable := rewriteSQLIdentifiers(table, func(identifier string) string {
		if serverOwnedTable(identifier) {
			return "srv_" + identifier
		}
		if userOwnedTable(identifier) {
			return "usr_" + identifier
		}
		return identifier
	})
	var count int64
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM \""+remoteTable+"\"").Scan(&count); err != nil {
		return false, fmt.Errorf("inspect remote table %s: %w", remoteTable, err)
	}
	return count > 0, nil
}

func copySQLiteSeedTables(ctx context.Context, tx *sql.Tx, source *sql.DB, driver string, ownership map[string]struct{}, users bool) error {
	ordered := make([]string, 0, len(ownership))
	seen := make(map[string]struct{}, len(ownership))
	for _, statement := range schema {
		table := schemaTableName(statement)
		if _, owned := ownership[table]; owned {
			if _, duplicate := seen[table]; !duplicate {
				ordered = append(ordered, table)
				seen[table] = struct{}{}
			}
		}
	}
	for table := range ownership {
		if _, exists := seen[table]; !exists {
			ordered = append(ordered, table)
		}
	}
	if users {
		for index, table := range ordered {
			if table == "admins" {
				ordered = append([]string{"admins"}, append(ordered[:index], ordered[index+1:]...)...)
				break
			}
		}
	}
	sourceTables, err := source.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		return err
	}
	present := make(map[string]struct{})
	for sourceTables.Next() {
		var name string
		if err := sourceTables.Scan(&name); err != nil {
			_ = sourceTables.Close()
			return err
		}
		present[name] = struct{}{}
	}
	if err := sourceTables.Err(); err != nil {
		_ = sourceTables.Close()
		return err
	}
	if err := sourceTables.Close(); err != nil {
		return err
	}
	for _, table := range ordered {
		if table == "app_secrets" {
			continue
		}
		if _, exists := present[table]; !exists {
			continue
		}
		columns, err := sqliteTableColumns(ctx, source, table)
		if err != nil {
			return err
		}
		remoteTable := table
		if serverOwnedTable(table) {
			remoteTable = "srv_" + table
		} else if userOwnedTable(table) {
			remoteTable = "usr_" + table
		}
		quotedColumns := make([]string, len(columns))
		for index, column := range columns {
			quotedColumns[index] = `"` + strings.ReplaceAll(column, `"`, `""`) + `"`
		}
		placeholders := make([]string, len(columns))
		for index := range placeholders {
			placeholders[index] = "?"
		}
		queryRows, err := source.QueryContext(ctx, `SELECT `+strings.Join(quotedColumns, ",")+` FROM "`+table+`"`)
		if err != nil {
			return fmt.Errorf("read SQLite table %s: %w", table, err)
		}
		insert := "INSERT INTO \"" + remoteTable + "\" (" + strings.Join(quotedColumns, ",") + ") VALUES (" + strings.Join(placeholders, ",") + ")"
		insert = bindFor(driver, insert)
		for queryRows.Next() {
			values := make([]any, len(columns))
			pointers := make([]any, len(columns))
			for index := range values {
				pointers[index] = &values[index]
			}
			if err := queryRows.Scan(pointers...); err != nil {
				_ = queryRows.Close()
				return err
			}
			if _, err := tx.ExecContext(ctx, insert, values...); err != nil {
				_ = queryRows.Close()
				return fmt.Errorf("import SQLite table %s: %w", table, err)
			}
		}
		if err := queryRows.Err(); err != nil {
			_ = queryRows.Close()
			return err
		}
		if err := queryRows.Close(); err != nil {
			return err
		}
	}
	return nil
}

func sqliteTableColumns(ctx context.Context, database *sql.DB, table string) (columns []string, resultErr error) {
	rows, err := database.QueryContext(ctx, `PRAGMA table_info("`+strings.ReplaceAll(table, `"`, `""`)+`")`)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := rows.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close SQLite table columns: %w", err))
		}
	}()
	type column struct {
		index int
		name  string
	}
	var found []column
	for rows.Next() {
		var current column
		var unused any
		if err := rows.Scan(&current.index, &current.name, &unused, &unused, &unused, &unused); err != nil {
			return nil, err
		}
		found = append(found, current)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(found, func(i, j int) bool { return found[i].index < found[j].index })
	resultColumns := make([]string, len(found))
	for index, current := range found {
		resultColumns[index] = current.name
	}
	return resultColumns, nil
}
