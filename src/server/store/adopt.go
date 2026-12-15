package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const AdoptionConfirmation = "ADOPT EXISTING DATA"

// AdoptLegacySQLite separates a pre-template combined database without changing its contents.
func AdoptLegacySQLite(ctx context.Context, dataDir, confirmation string) (string, error) {
	if confirmation != AdoptionConfirmation {
		return "", fmt.Errorf("type %q to confirm the one-time data adoption", AdoptionConfirmation)
	}
	if err := ensureDir(dataDir); err != nil {
		return "", err
	}
	serverPath := filepath.Join(dataDir, "server.db")
	usersPath := filepath.Join(dataDir, "users.db")
	if _, err := os.Stat(serverPath); errors.Is(err, os.ErrNotExist) {
		return "", errors.New("server.db does not exist; no adoption is needed")
	} else if err != nil {
		return "", err
	}
	if _, err := os.Stat(usersPath); err == nil {
		return "", errors.New("users.db already exists; adoption refuses to overwrite it")
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	serverDB, err := openDatabase(ctx, "sqlite", sqliteDataSource(serverPath, false), &dbMetricObserver{})
	if err != nil {
		return "", err
	}
	legacy, err := hasLegacyCombinedUserData(ctx, serverDB)
	_ = serverDB.Close()
	if err != nil {
		return "", err
	}
	if !legacy {
		return "", errors.New("server.db has no populated user-owned tables; no adoption is needed")
	}
	stamp := time.Now().UTC().Format("20060102T150405.000000000Z")
	backupPath := serverPath + ".pre-adoption-" + stamp + ".bak"
	if err := copyDatabaseFiles(serverPath, backupPath); err != nil {
		return "", fmt.Errorf("create pre-adoption backup: %w", err)
	}
	legacyPath := serverPath + ".adoption-source-" + stamp
	newServerPath := filepath.Join(dataDir, ".server-adoption-"+stamp+".db")
	newUsersPath := filepath.Join(dataDir, ".users-adoption-"+stamp+".db")
	cleanup := func() {
		_ = os.Remove(newServerPath)
		_ = os.Remove(newUsersPath)
		_ = os.Remove(newServerPath + "-wal")
		_ = os.Remove(newServerPath + "-shm")
		_ = os.Remove(newUsersPath + "-wal")
		_ = os.Remove(newUsersPath + "-shm")
	}
	serverTarget, err := openDatabase(ctx, "sqlite", sqliteDataSource(newServerPath, true), &dbMetricObserver{})
	if err != nil {
		cleanup()
		return backupPath, err
	}
	usersTarget, err := openDatabase(ctx, "sqlite", sqliteDataSource(newUsersPath, true), &dbMetricObserver{})
	if err != nil {
		_ = serverTarget.Close()
		cleanup()
		return backupPath, err
	}
	if err := ensureSchema(ctx, serverTarget, "sqlite", "server"); err != nil {
		_ = serverTarget.Close()
		_ = usersTarget.Close()
		cleanup()
		return backupPath, err
	}
	if err := ensureSchema(ctx, usersTarget, "sqlite", "users"); err != nil {
		_ = serverTarget.Close()
		_ = usersTarget.Close()
		cleanup()
		return backupPath, err
	}
	adminIDs := make(map[string]string)
	if err := copyOwnedTables(ctx, usersTarget, serverPath, userOwnedTables, adminIDs, true); err != nil {
		_ = serverTarget.Close()
		_ = usersTarget.Close()
		cleanup()
		return backupPath, fmt.Errorf("adopt user database rows: %w", err)
	}
	if err := copyOwnedTables(ctx, serverTarget, serverPath, serverOwnedTables, adminIDs, false); err != nil {
		_ = serverTarget.Close()
		_ = usersTarget.Close()
		cleanup()
		return backupPath, fmt.Errorf("adopt server database rows: %w", err)
	}
	if err := serverTarget.Close(); err != nil {
		_ = usersTarget.Close()
		cleanup()
		return backupPath, err
	}
	if err := usersTarget.Close(); err != nil {
		cleanup()
		return backupPath, err
	}
	if err := os.Chmod(newServerPath, 0600); err != nil {
		cleanup()
		return backupPath, err
	}
	if err := os.Chmod(newUsersPath, 0600); err != nil {
		cleanup()
		return backupPath, err
	}
	if err := verifyForeignKeys(ctx, newUsersPath); err != nil {
		cleanup()
		return backupPath, err
	}
	if err := verifyForeignKeys(ctx, newServerPath); err != nil {
		cleanup()
		return backupPath, err
	}
	if err := moveSQLiteDatabaseFiles(serverPath, legacyPath); err != nil {
		cleanup()
		return backupPath, fmt.Errorf("preserve source database and sidecars: %w", err)
	}
	if err := moveSQLiteDatabaseFiles(newServerPath, serverPath); err != nil {
		restoreErr := moveSQLiteDatabaseFiles(legacyPath, serverPath)
		if restoreErr != nil {
			return backupPath, fmt.Errorf("install adopted server database: %w; restore original database: %v (preserved source: %s, backup: %s)", err, restoreErr, legacyPath, backupPath)
		}
		cleanup()
		return backupPath, fmt.Errorf("install adopted server database: %w", err)
	}
	if err := moveSQLiteDatabaseFiles(newUsersPath, usersPath); err != nil {
		removeNewServerErr := moveSQLiteDatabaseFiles(serverPath, newServerPath)
		restoreSourceErr := moveSQLiteDatabaseFiles(legacyPath, serverPath)
		if removeNewServerErr != nil || restoreSourceErr != nil {
			return backupPath, fmt.Errorf("install adopted users database: %w; rollback new server database: %v; restore original source: %v (source: %s, backup: %s)", err, removeNewServerErr, restoreSourceErr, legacyPath, backupPath)
		}
		cleanup()
		return backupPath, fmt.Errorf("install adopted users database: %w", err)
	}
	return backupPath, nil
}

// moveSQLiteDatabaseFiles moves a SQLite database as a unit and rolls back partial renames.
func moveSQLiteDatabaseFiles(source, target string) error {
	suffixes := []string{"", "-wal", "-shm"}
	for _, suffix := range suffixes {
		targetPath := target + suffix
		if _, err := os.Lstat(targetPath); err == nil {
			return fmt.Errorf("destination already exists: %s", targetPath)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if _, err := os.Lstat(source); err != nil {
		return fmt.Errorf("source database is unavailable: %w", err)
	}
	moved := make([]string, 0, len(suffixes))
	for _, suffix := range suffixes {
		sourcePath, targetPath := source+suffix, target+suffix
		if suffix != "" {
			if _, err := os.Lstat(sourcePath); errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				return rollbackSQLiteFileMoves(moved, source, target, err)
			}
		}
		if err := os.Rename(sourcePath, targetPath); err != nil {
			return rollbackSQLiteFileMoves(moved, source, target, err)
		}
		moved = append(moved, suffix)
	}
	return nil
}

func rollbackSQLiteFileMoves(moved []string, source, target string, cause error) error {
	var rollbackErrors []error
	for index := len(moved) - 1; index >= 0; index-- {
		suffix := moved[index]
		if err := os.Rename(target+suffix, source+suffix); err != nil {
			rollbackErrors = append(rollbackErrors, fmt.Errorf("restore %s: %w", source+suffix, err))
		}
	}
	if len(rollbackErrors) != 0 {
		return fmt.Errorf("move SQLite database files: %w; rollback failed: %v", cause, errors.Join(rollbackErrors...))
	}
	return cause
}

func copyDatabaseFiles(source, target string) error {
	for _, suffix := range []string{"", "-wal", "-shm"} {
		inputPath, outputPath := source+suffix, target+suffix
		input, err := os.Open(inputPath)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		output, err := os.OpenFile(outputPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			if closeErr := input.Close(); closeErr != nil {
				return errors.Join(err, fmt.Errorf("close SQLite adoption source: %w", closeErr))
			}
			return err
		}
		_, copyErr := io.Copy(output, input)
		if copyErr == nil {
			copyErr = output.Sync()
		}
		closeOutErr, closeInErr := output.Close(), input.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeOutErr != nil {
			return closeOutErr
		}
		if closeInErr != nil {
			return closeInErr
		}
	}
	return nil
}

func copyOwnedTables(ctx context.Context, target *sql.DB, sourcePath string, ownership map[string]struct{}, adminIDs map[string]string, users bool) (returnErr error) {
	connection, err := target.Conn(ctx)
	if err != nil {
		return err
	}
	attached := false
	var tx *sql.Tx
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
		if attached {
			detachCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, detachErr := connection.ExecContext(detachCtx, `DETACH DATABASE legacy`)
			cancel()
			if returnErr == nil && detachErr != nil {
				returnErr = fmt.Errorf("detach adoption source: %w", detachErr)
			}
		}
		if closeErr := connection.Close(); returnErr == nil && closeErr != nil {
			returnErr = fmt.Errorf("release adoption connection: %w", closeErr)
		}
	}()
	if _, err := connection.ExecContext(ctx, `ATTACH DATABASE ? AS legacy`, sourcePath); err != nil {
		return err
	}
	attached = true
	tx, err = connection.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	tables := make([]string, 0, len(ownership))
	for table := range ownership {
		tables = append(tables, table)
	}
	sort.Strings(tables)
	if users {
		for index, table := range tables {
			if table == "admins" {
				tables = append(append([]string{}, tables[:index]...), tables[index+1:]...)
				tables = append([]string{"admins"}, tables...)
				break
			}
		}
	}
	for _, table := range tables {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM legacy.sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			continue
		}
		if err := ensureAdoptionTable(ctx, tx, table); err != nil {
			return err
		}
		sourceColumns, err := tableColumns(ctx, tx, "legacy", table)
		if err != nil {
			return err
		}
		targetColumns, err := tableColumns(ctx, tx, "main", table)
		if err != nil {
			return err
		}
		available := make(map[string]struct{}, len(targetColumns))
		for _, column := range targetColumns {
			available[column] = struct{}{}
		}
		columns := make([]string, 0, len(sourceColumns))
		for _, column := range sourceColumns {
			isAdminID := users && table == "admins" && column == "id"
			if _, ok := available[column]; ok && !isAdminID {
				columns = append(columns, column)
			}
		}
		if len(columns) != len(sourceColumns) {
			if err := addMissingAdoptionColumns(ctx, tx, table, sourceColumns, available); err != nil {
				return err
			}
			columns = sourceColumns
			if users && table == "admins" {
				columns = make([]string, 0, len(sourceColumns)-1)
				for _, column := range sourceColumns {
					if column != "id" {
						columns = append(columns, column)
					}
				}
			}
		}
		if len(columns) == 0 {
			continue
		}
		if err := copyTableRows(ctx, tx, table, sourceColumns, columns, adminIDs, users && table == "admins"); err != nil {
			return fmt.Errorf("copy %s: %w", table, err)
		}
	}
	return tx.Commit()
}

func ensureAdoptionTable(ctx context.Context, tx *sql.Tx, table string) error {
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&exists); err != nil {
		return err
	}
	if exists != 0 {
		return nil
	}
	var createSQL string
	if err := tx.QueryRowContext(ctx, `SELECT sql FROM legacy.sqlite_master WHERE type='table' AND name=?`, table).Scan(&createSQL); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, createSQL); err != nil {
		return fmt.Errorf("create adoption table %s: %w", table, err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT sql FROM legacy.sqlite_master WHERE type='index' AND tbl_name=? AND sql IS NOT NULL`, table)
	if err != nil {
		return err
	}
	var indexes []string
	for rows.Next() {
		var statement string
		if err := rows.Scan(&statement); err != nil {
			return errors.Join(err, rows.Close())
		}
		indexes = append(indexes, statement)
	}
	if err := rows.Err(); err != nil {
		return errors.Join(err, rows.Close())
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, statement := range indexes {
		statement = strings.Replace(statement, `CREATE INDEX `, `CREATE INDEX IF NOT EXISTS `, 1)
		statement = strings.Replace(statement, `CREATE UNIQUE INDEX `, `CREATE UNIQUE INDEX IF NOT EXISTS `, 1)
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("create adoption index for %s: %w", table, err)
		}
	}
	return nil
}

func addMissingAdoptionColumns(ctx context.Context, tx *sql.Tx, table string, sourceColumns []string, existing map[string]struct{}) error {
	source, err := tableColumnsDetailed(ctx, tx, "legacy", table)
	if err != nil {
		return err
	}
	for _, column := range source {
		if _, ok := existing[column.name]; ok {
			continue
		}
		typeName := strings.TrimSpace(column.typeName)
		if typeName == "" {
			typeName = "TEXT"
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE "`+table+`" ADD COLUMN "`+column.name+`" `+typeName); err != nil {
			return fmt.Errorf("preserve adopted column %s.%s: %w", table, column.name, err)
		}
	}
	return nil
}

type adoptionColumn struct{ name, typeName string }

func tableColumnsDetailed(ctx context.Context, tx *sql.Tx, schemaName, table string) ([]adoptionColumn, error) {
	rows, err := tx.QueryContext(ctx, `PRAGMA `+schemaName+`.table_info("`+strings.ReplaceAll(table, `"`, `""`)+`")`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var columns []adoptionColumn
	for rows.Next() {
		var cid, notNull, primaryKey int
		var column adoptionColumn
		var defaultValue any
		if err := rows.Scan(&cid, &column.name, &column.typeName, &notNull, &defaultValue, &primaryKey); err != nil {
			return nil, err
		}
		columns = append(columns, column)
	}
	return columns, rows.Err()
}

func tableColumns(ctx context.Context, tx *sql.Tx, schemaName, table string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `PRAGMA `+schemaName+`.table_info("`+strings.ReplaceAll(table, `"`, `""`)+`")`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var columns []string
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return nil, err
		}
		columns = append(columns, name)
	}
	return columns, rows.Err()
}

func copyTableRows(ctx context.Context, tx *sql.Tx, table string, sourceColumns, insertColumns []string, adminIDs map[string]string, remapAdminIDs bool) error {
	quotedSource := make([]string, len(sourceColumns))
	quotedInsert := make([]string, len(insertColumns))
	placeholders := make([]string, len(insertColumns))
	for i, column := range sourceColumns {
		quotedSource[i] = `"` + strings.ReplaceAll(column, `"`, `""`) + `"`
	}
	for i, column := range insertColumns {
		quotedInsert[i] = `"` + strings.ReplaceAll(column, `"`, `""`) + `"`
		placeholders[i] = "?"
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+strings.Join(quotedSource, ",")+` FROM legacy."`+table+`"`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		values := make([]any, len(sourceColumns))
		pointers := make([]any, len(sourceColumns))
		for i := range values {
			pointers[i] = &values[i]
		}
		if err := rows.Scan(pointers...); err != nil {
			return err
		}
		oldAdminID := ""
		if remapAdminIDs {
			idIndex := indexOf(sourceColumns, "id")
			if idIndex < 0 {
				return errors.New("legacy admins table has no ID column")
			}
			oldAdminID = fmt.Sprint(values[idIndex])
		}
		ownerType := ""
		if index := indexOf(sourceColumns, "owner_type"); index >= 0 {
			ownerType = fmt.Sprint(values[index])
		}
		if index := indexOf(sourceColumns, "user_type"); index >= 0 {
			ownerType = fmt.Sprint(values[index])
		}
		for i, column := range sourceColumns {
			isAdminCreator := column == "created_by" && (table == "admin_invites" || table == "user_invites" || table == "org_creation_invites")
			isAdminTypedUser := column == "user_id" && ownerType == "admin" && (table == "totp_secrets" || table == "passkeys" || table == "trusted_devices")
			if column == "admin_id" || column == "actor_id" || isAdminCreator || isAdminTypedUser || column == "owner_id" && ownerType == "admin" {
				if replacement, ok := adminIDs[fmt.Sprint(values[i])]; ok {
					values[i] = replacement
				}
			}
		}
		insertValues := values
		if remapAdminIDs {
			insertValues = make([]any, 0, len(insertColumns))
			for i, column := range sourceColumns {
				if column != "id" {
					insertValues = append(insertValues, values[i])
				}
			}
			var newID int64
			if err := tx.QueryRowContext(ctx, `INSERT INTO admins (`+strings.Join(quotedInsert, ",")+`) VALUES (`+strings.Join(placeholders, ",")+`) RETURNING id`, insertValues...).Scan(&newID); err != nil {
				return err
			}
			adminIDs[oldAdminID] = fmt.Sprint(newID)
		} else {
			query := `INSERT INTO "` + table + `" (` + strings.Join(quotedInsert, ",") + `) VALUES (` + strings.Join(placeholders, ",") + ")"
			if _, err := tx.ExecContext(ctx, query, insertValues...); err != nil {
				return err
			}
		}
	}
	return rows.Err()
}

func indexOf(values []string, match string) int {
	for i, value := range values {
		if value == match {
			return i
		}
	}
	return -1
}

func verifyForeignKeys(ctx context.Context, path string) (resultErr error) {
	db, err := openDatabase(ctx, "sqlite", sqliteDataSource(path, false), &dbMetricObserver{})
	if err != nil {
		return err
	}
	defer func() {
		if err := db.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close adopted SQLite database: %w", err))
		}
	}()
	rows, err := db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	if rows.Next() {
		var table string
		var rowID, parent, constraint any
		if err := rows.Scan(&table, &rowID, &parent, &constraint); err != nil {
			return err
		}
		return fmt.Errorf("foreign key check failed in %s", table)
	}
	return rows.Err()
}
