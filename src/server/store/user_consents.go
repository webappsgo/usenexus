package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type UserConsent struct {
	ID            string    `json:"id"`
	Category      string    `json:"category"`
	Granted       bool      `json:"granted"`
	PolicyVersion string    `json:"policy_version"`
	Source        string    `json:"source"`
	OccurredAt    time.Time `json:"occurred_at"`
}

type UserConsentInput struct {
	Category string
	Granted  bool
}

func ensureUserConsentsTable(ctx context.Context, db *sql.DB, driver string) error {
	userIDType, err := userIDColumnType(ctx, db, driver)
	if err != nil {
		return fmt.Errorf("inspect users.id type for consent history: %w", err)
	}
	statement := `CREATE TABLE IF NOT EXISTS user_consents (
		id TEXT PRIMARY KEY,
		user_id ` + userIDType + ` NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		category TEXT NOT NULL CHECK (category IN ('essential', 'preferences', 'analytics')),
		granted INTEGER NOT NULL CHECK (granted IN (0, 1)),
		policy_version TEXT NOT NULL,
		source TEXT NOT NULL CHECK (source IN ('account_update', 'user_import', 'web_consent')),
		occurred_at TEXT NOT NULL
	)`
	if driver != "sqlite" {
		statement = rewriteSQLIdentifiers(statement, func(identifier string) string {
			if userOwnedTable(identifier) {
				return "usr_" + identifier
			}
			return identifier
		})
		statement = dialectSchema(statement, driver)
	}
	if _, err := db.ExecContext(ctx, statement); err != nil {
		return fmt.Errorf("create user consent history table: %w", err)
	}
	index := `CREATE INDEX IF NOT EXISTS idx_user_consents_user_time ON user_consents(user_id, occurred_at)`
	if driver != "sqlite" {
		index = rewriteSQLIdentifiers(index, func(identifier string) string {
			if userOwnedTable(identifier) {
				return "usr_" + identifier
			}
			return identifier
		})
		index = dialectSchema(index, driver)
	}
	if _, err := db.ExecContext(ctx, index); err != nil {
		return fmt.Errorf("create user consent history index: %w", err)
	}
	return nil
}

func userIDColumnType(ctx context.Context, db *sql.DB, driver string) (string, error) {
	table := databaseTable(driver, "users")
	if driver == "sqlite" || driver == "libsql" {
		rows, err := db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
		if err != nil {
			return "", err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var index, notNull, primary int
			var name, columnType string
			var defaultValue any
			if err := rows.Scan(&index, &name, &columnType, &notNull, &defaultValue, &primary); err != nil {
				return "", err
			}
			if name == "id" {
				if strings.Contains(strings.ToUpper(columnType), "INT") {
					return "INTEGER", nil
				}
				return "TEXT", nil
			}
		}
		if err := rows.Err(); err != nil {
			return "", err
		}
		return "", errors.New("users.id column is missing")
	}
	var dataType string
	switch driver {
	case "pgx":
		err := db.QueryRowContext(ctx, `SELECT data_type FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = 'id'`, table).Scan(&dataType)
		if err != nil {
			return "", err
		}
	case "mysql":
		err := db.QueryRowContext(ctx, `SELECT data_type FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = 'id'`, table).Scan(&dataType)
		if err != nil {
			return "", err
		}
	case "sqlserver":
		err := db.QueryRowContext(ctx, `SELECT data_type FROM information_schema.columns WHERE table_schema = SCHEMA_NAME() AND table_name = @p1 AND column_name = 'id'`, table).Scan(&dataType)
		if err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("unsupported database driver %q", driver)
	}
	switch strings.ToLower(dataType) {
	case "smallint", "int2":
		return "SMALLINT", nil
	case "integer", "int", "int4":
		return "INTEGER", nil
	case "bigint", "int8":
		return "BIGINT", nil
	case "uuid":
		return "UUID", nil
	case "text", "character varying", "varchar", "nvarchar", "char", "nchar":
		if driver == "mysql" {
			return "VARCHAR(512)", nil
		}
		if driver == "sqlserver" {
			return "NVARCHAR(450)", nil
		}
		return "TEXT", nil
	default:
		return "", fmt.Errorf("unsupported users.id database type %q", dataType)
	}
}

func (s *Store) AppendUserConsents(ctx context.Context, userID, policyVersion, source string, consents []UserConsentInput) error {
	if userID == "" || strings.TrimSpace(policyVersion) == "" || len(consents) == 0 {
		return errors.New("user consent history requires an owner, policy version, and values")
	}
	if source != "account_update" && source != "user_import" && source != "web_consent" {
		return errors.New("user consent source is invalid")
	}
	seen := make(map[string]struct{}, len(consents))
	for _, consent := range consents {
		if consent.Category != "essential" && consent.Category != "preferences" && consent.Category != "analytics" {
			return errors.New("user consent category is invalid")
		}
		if _, ok := seen[consent.Category]; ok {
			return errors.New("user consent category is duplicated")
		}
		seen[consent.Category] = struct{}{}
	}
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		for _, consent := range consents {
			id, err := newID()
			if err != nil {
				return fmt.Errorf("create consent history ID: %w", err)
			}
			_, err = tx.ExecContext(ctx, s.Bind(`INSERT INTO user_consents (id, user_id, category, granted, policy_version, source, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?)`), id, userID, consent.Category, boolInt(consent.Granted), policyVersion, source, time.Now().UTC().Format(time.RFC3339Nano))
			if err != nil {
				return fmt.Errorf("append user consent history: %w", err)
			}
		}
		return nil
	})
}

func (s *Store) UserConsentHistory(ctx context.Context, userID string) ([]UserConsent, error) {
	if userID == "" {
		return nil, errors.New("user consent history owner is required")
	}
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT id, category, granted, policy_version, source, occurred_at FROM user_consents WHERE user_id = ? ORDER BY occurred_at DESC, id DESC`), userID)
	if err != nil {
		return nil, fmt.Errorf("query user consent history: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var history []UserConsent
	for rows.Next() {
		var consent UserConsent
		var granted int
		var occurredAt string
		if err := rows.Scan(&consent.ID, &consent.Category, &granted, &consent.PolicyVersion, &consent.Source, &occurredAt); err != nil {
			return nil, fmt.Errorf("read user consent history: %w", err)
		}
		consent.OccurredAt, err = time.Parse(time.RFC3339Nano, occurredAt)
		if err != nil {
			return nil, fmt.Errorf("parse user consent timestamp: %w", err)
		}
		consent.Granted = granted != 0
		history = append(history, consent)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read user consent history rows: %w", err)
	}
	return history, nil
}
