package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

func ensureUserNotificationsTable(ctx context.Context, db *sql.DB, driver string) error {
	userIDType, err := userIDColumnType(ctx, db, driver)
	if err != nil {
		return fmt.Errorf("inspect users.id type for notifications: %w", err)
	}
	tableName := "user_notifications"
	if driver != "sqlite" {
		tableName = "usr_user_notifications"
	}
	statement := `CREATE TABLE IF NOT EXISTS ` + tableName + ` (
		id VARCHAR(64) PRIMARY KEY,
		user_id ` + userIDType + ` NOT NULL,
		type VARCHAR(16) NOT NULL,
		title VARCHAR(255) NOT NULL,
		message TEXT NOT NULL,
		link VARCHAR(2048) NOT NULL DEFAULT '',
		is_read INTEGER NOT NULL DEFAULT 0,
		created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`
	statement = dialectSchema(statement, driver)
	if _, err := db.ExecContext(ctx, statement); err != nil {
		return fmt.Errorf("create user notification table: %w", err)
	}
	if err := alignNotificationOwnerType(ctx, db, driver, tableName, userIDType); err != nil {
		return err
	}
	index := `CREATE INDEX IF NOT EXISTS idx_user_notifications_owner_created ON ` + tableName + `(user_id, created_at)`
	index = dialectSchema(index, driver)
	if _, err := db.ExecContext(ctx, index); err != nil {
		if driver == "mysql" && isDuplicateIndexError(err) {
			return nil
		}
		return fmt.Errorf("create user notification owner index: %w", err)
	}
	return nil
}

func alignNotificationOwnerType(ctx context.Context, db *sql.DB, driver, tableName, desired string) error {
	if driver == "sqlite" || driver == "libsql" {
		return nil
	}
	var actual string
	switch driver {
	case "pgx":
		err := db.QueryRowContext(ctx, `SELECT data_type FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = 'user_id'`, tableName).Scan(&actual)
		if err != nil {
			return fmt.Errorf("inspect user notification owner type: %w", err)
		}
	case "mysql":
		err := db.QueryRowContext(ctx, `SELECT data_type FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = 'user_id'`, tableName).Scan(&actual)
		if err != nil {
			return fmt.Errorf("inspect user notification owner type: %w", err)
		}
	case "sqlserver":
		err := db.QueryRowContext(ctx, `SELECT data_type FROM information_schema.columns WHERE table_schema = SCHEMA_NAME() AND table_name = @p1 AND column_name = 'user_id'`, tableName).Scan(&actual)
		if err != nil {
			return fmt.Errorf("inspect user notification owner type: %w", err)
		}
	default:
		return fmt.Errorf("unsupported database driver %q", driver)
	}
	if notificationColumnKind(actual) == notificationColumnKind(desired) {
		return nil
	}
	var statement string
	switch driver {
	case "pgx":
		statement = `ALTER TABLE ` + tableName + ` ALTER COLUMN user_id TYPE ` + desired + ` USING user_id::` + desired
	case "mysql":
		statement = `ALTER TABLE ` + tableName + ` MODIFY COLUMN user_id ` + desired + ` NOT NULL`
	case "sqlserver":
		dropIndex := `IF EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'idx_user_notifications_owner_created') DROP INDEX idx_user_notifications_owner_created ON ` + tableName
		if _, err := db.ExecContext(ctx, dropIndex); err != nil {
			return fmt.Errorf("drop user notification owner index before type migration: %w", err)
		}
		statement = `ALTER TABLE ` + tableName + ` ALTER COLUMN user_id ` + desired + ` NOT NULL`
	}
	if _, err := db.ExecContext(ctx, statement); err != nil {
		return fmt.Errorf("align user notification owner type with users.id: %w", err)
	}
	return nil
}

func notificationColumnKind(dataType string) string {
	switch strings.ToLower(strings.TrimSpace(dataType)) {
	case "smallint", "int2", "integer", "int", "int4", "bigint", "int8":
		return "integer"
	case "uuid":
		return "uuid"
	default:
		return "text"
	}
}
