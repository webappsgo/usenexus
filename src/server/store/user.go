package store

import (
	"context"
	"crypto/md5"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	nameutil "github.com/webappsgo/usenexus/src/name"
)

type User struct {
	ID                        string     `json:"id"`
	Username                  string     `json:"username"`
	Email                     string     `json:"email"`
	DisplayName               string     `json:"display_name"`
	NotificationEmail         string     `json:"notification_email,omitempty"`
	NotificationEmailVerified bool       `json:"notification_email_verified"`
	Timezone                  string     `json:"timezone"`
	Role                      string     `json:"role"`
	PasswordHash              string     `json:"-"`
	Verified                  bool       `json:"verified"`
	Suspended                 bool       `json:"suspended"`
	CreatedAt                 time.Time  `json:"created_at"`
	UpdatedAt                 time.Time  `json:"updated_at"`
	LastActiveAt              *time.Time `json:"last_active_at,omitempty"`
}

func nullableTimezone(value string) any {
	if value == "" {
		return nil
	}
	return value
}

type UserSession struct {
	TokenHash          string    `json:"-"`
	UserID             string    `json:"user_id"`
	CSRFHash           string    `json:"-"`
	IPAddress          string    `json:"ip_address"`
	UserAgent          string    `json:"user_agent,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	ExpiresAt          time.Time `json:"expires_at"`
	LastActive         time.Time `json:"last_active_at"`
	MustChangePassword bool      `json:"must_change_password"`
}

type UserInvite struct {
	ID        string     `json:"id"`
	TokenHash string     `json:"-"`
	UserID    string     `json:"user_id,omitempty"`
	Username  string     `json:"username"`
	Email     string     `json:"email,omitempty"`
	CreatedBy string     `json:"created_by"`
	MaxUses   int        `json:"max_uses"`
	UseCount  int        `json:"use_count"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

var ErrUserInviteEmailUnavailable = errors.New("regular user invite email is unavailable")

type UserAPIToken struct {
	ID          int64      `json:"id"`
	UserID      string     `json:"user_id"`
	Name        string     `json:"name"`
	TokenHash   string     `json:"-"`
	TokenPrefix string     `json:"token_prefix"`
	TokenLast4  string     `json:"token_last4"`
	Scope       string     `json:"scope"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type AdminAPIToken struct {
	ID          int64
	AdminID     string
	Name        string
	TokenHash   string
	TokenPrefix string
	TokenLast4  string
	Scope       string
	ExpiresAt   *time.Time
	LastUsedAt  *time.Time
	CreatedAt   time.Time
}

type UserEmailVerification struct {
	TokenHash string
	UserID    string
	UserType  string
	Email     string
	EmailType string
	ExpiresAt time.Time
}

type UserPasswordReset struct {
	TokenHash string
	UserID    string
	ExpiresAt time.Time
}

type UserPrivacySettings struct {
	Visibility    string `json:"visibility"`
	ShowEmail     bool   `json:"show_email"`
	ShowActivity  bool   `json:"show_activity"`
	ShowOrgs      bool   `json:"show_orgs"`
	Searchable    bool   `json:"searchable"`
	OrgVisibility bool   `json:"org_visibility"`
}

type UserAccountSettings struct {
	DisplayName string `json:"display_name"`
	Bio         string `json:"bio"`
	Location    string `json:"location"`
	Website     string `json:"website"`
	Timezone    string `json:"timezone,omitempty"`
}

type UserNotificationSettings struct {
	EmailSecurity bool   `json:"email_security"`
	EmailMentions bool   `json:"email_mentions"`
	EmailUpdates  bool   `json:"email_updates"`
	EmailDigest   string `json:"email_digest"`
	PushEnabled   bool   `json:"push_enabled"`
	PushMentions  bool   `json:"push_mentions"`
}

type UserAppearanceSettings struct {
	Theme        string `json:"theme"`
	FontSize     string `json:"font_size"`
	ReduceMotion bool   `json:"reduce_motion"`
	DateFormat   string `json:"date_format"`
	TimeFormat   string `json:"time_format"`
}

type PublicUserProfile struct {
	Username    string         `json:"username"`
	DisplayName string         `json:"display_name,omitempty"`
	Avatar      map[string]any `json:"avatar"`
	Bio         string         `json:"bio,omitempty"`
	Location    string         `json:"location,omitempty"`
	Website     string         `json:"website,omitempty"`
	Email       string         `json:"email,omitempty"`
	Visibility  string         `json:"visibility"`
	Verified    bool           `json:"verified"`
	CreatedAt   time.Time      `json:"created_at"`
}

func ensureTokenLast4Column(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "tokens", "token_last4")
	if err != nil {
		return fmt.Errorf("inspect tokens.token_last4: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "tokens", "token_last4", `TEXT NOT NULL DEFAULT ''`)); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add tokens.token_last4: %w", err)
	}
	return nil
}

// ensureUserColumns applies additive migrations for installations created by earlier builds.
func ensureUserColumns(ctx context.Context, db *sql.DB, driver string) error {
	columns := []struct {
		name       string
		definition string
	}{
		{name: "notification_email", definition: `TEXT NOT NULL DEFAULT ''`},
		{name: "notification_email_verified", definition: `INTEGER NOT NULL DEFAULT 0`},
		{name: "timezone", definition: `TEXT NULL`},
		{name: "bio", definition: `TEXT NOT NULL DEFAULT ''`},
		{name: "location", definition: `TEXT NOT NULL DEFAULT ''`},
		{name: "website", definition: `TEXT NOT NULL DEFAULT ''`},
		{name: "role", definition: `TEXT NOT NULL DEFAULT 'user'`},
		{name: "visibility", definition: `TEXT NOT NULL DEFAULT 'public'`},
		{name: "org_visibility", definition: `INTEGER NOT NULL DEFAULT 1`},
		{name: "password_changed_at", definition: `TIMESTAMP NULL`},
		{name: "temporary_password", definition: `INTEGER NOT NULL DEFAULT 0`},
		{name: "updated_at", definition: `TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP`},
	}
	for _, column := range columns {
		exists, err := tableColumnExists(ctx, db, driver, "users", column.name)
		if err != nil {
			return fmt.Errorf("inspect users.%s: %w", column.name, err)
		}
		if exists {
			continue
		}
		statement := addColumnSQL(driver, "users", column.name, column.definition)
		if _, err := db.ExecContext(ctx, statement); err != nil {
			if !isDuplicateColumnError(err) {
				return fmt.Errorf("add users.%s: %w", column.name, err)
			}
		}
	}
	if exists, err := tableColumnExists(ctx, db, driver, "users", "language"); err != nil {
		return fmt.Errorf("inspect obsolete users.language: %w", err)
	} else if exists {
		if _, err := db.ExecContext(ctx, "ALTER TABLE "+databaseTable(driver, "users")+" DROP COLUMN language"); err != nil {
			return fmt.Errorf("remove obsolete users.language: %w", err)
		}
	}
	if err := ensureUserTimezoneNullable(ctx, db, driver); err != nil {
		return err
	}
	return nil
}

func ensureUserTimezoneNullable(ctx context.Context, db *sql.DB, driver string) error {
	table := databaseTable(driver, "users")
	var notNull bool
	switch driver {
	case "sqlite", "libsql":
		rows, err := db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
		if err != nil {
			return fmt.Errorf("inspect users.timezone nullability: %w", err)
		}
		found := false
		for rows.Next() {
			var cid, required, primary int
			var name, columnType string
			var defaultValue any
			if err := rows.Scan(&cid, &name, &columnType, &required, &defaultValue, &primary); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read users.timezone nullability: %w", err)
			}
			if strings.EqualFold(name, "timezone") {
				found, notNull = true, required != 0
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate users.timezone nullability: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close users.timezone nullability inspection: %w", err)
		}
		if !found {
			return errors.New("users.timezone is missing after schema initialization")
		}
		if notNull {
			if err := rebuildSQLiteUsersTimezone(ctx, db); err != nil {
				return err
			}
		}
	case "pgx", "mysql", "sqlserver":
		var query string
		switch driver {
		case "pgx":
			query = `SELECT is_nullable FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = 'timezone'`
		case "mysql":
			query = `SELECT is_nullable FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = 'timezone'`
		case "sqlserver":
			query = `SELECT is_nullable FROM information_schema.columns WHERE table_schema = SCHEMA_NAME() AND table_name = @p1 AND column_name = 'timezone'`
		}
		var nullable string
		if err := db.QueryRowContext(ctx, query, table).Scan(&nullable); err != nil {
			return fmt.Errorf("inspect users.timezone nullability: %w", err)
		}
		notNull = !strings.EqualFold(nullable, "YES")
		if notNull {
			switch driver {
			case "pgx":
				if _, err := db.ExecContext(ctx, `ALTER TABLE `+table+` ALTER COLUMN timezone DROP NOT NULL`); err != nil {
					return fmt.Errorf("allow NULL in users.timezone: %w", err)
				}
			case "mysql":
				if _, err := db.ExecContext(ctx, `ALTER TABLE `+table+` MODIFY COLUMN timezone TEXT NULL`); err != nil {
					return fmt.Errorf("allow NULL in users.timezone: %w", err)
				}
			case "sqlserver":
				if _, err := db.ExecContext(ctx, `ALTER TABLE `+table+` ALTER COLUMN timezone NVARCHAR(MAX) NULL`); err != nil {
					return fmt.Errorf("allow NULL in users.timezone: %w", err)
				}
			}
		}
	default:
		return fmt.Errorf("inspect users.timezone nullability: unsupported database driver %q", driver)
	}
	if _, err := db.ExecContext(ctx, `UPDATE `+table+` SET timezone = NULL WHERE timezone = ''`); err != nil {
		return fmt.Errorf("normalize empty users.timezone values: %w", err)
	}
	return nil
}

func rebuildSQLiteUsersTimezone(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire SQLite connection for users.timezone migration: %w", err)
	}
	defer func() { _ = conn.Close() }()
	var foreignKeys int
	if err := conn.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys); err != nil {
		return fmt.Errorf("read SQLite foreign-key mode for users.timezone migration: %w", err)
	}
	if foreignKeys != 0 {
		if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys = OFF`); err != nil {
			return fmt.Errorf("disable SQLite foreign keys for users.timezone migration: %w", err)
		}
		defer func() { _, _ = conn.ExecContext(context.Background(), `PRAGMA foreign_keys = ON`) }()
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin SQLite users.timezone migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var createSQL string
	if err := tx.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'users'`).Scan(&createSQL); err != nil {
		return fmt.Errorf("read SQLite users table definition: %w", err)
	}
	createTableName := regexp.MustCompile(`(?i)^CREATE TABLE( IF NOT EXISTS)?\s+(["\x60\[]?users["\x60\]]?)`)
	if !createTableName.MatchString(createSQL) {
		return errors.New("SQLite users table definition has an unsupported shape")
	}
	createSQL = createTableName.ReplaceAllString(createSQL, "CREATE TABLE users__timezone_migration")
	timezoneDefinition := regexp.MustCompile(`(?i)(\btimezone\s+[^,]+)`)
	createSQL = timezoneDefinition.ReplaceAllStringFunc(createSQL, func(definition string) string {
		definition = regexp.MustCompile(`(?i)\s+NOT\s+NULL`).ReplaceAllString(definition, "")
		definition = regexp.MustCompile(`(?i)\s+DEFAULT\s+(?:'[^']*'|"[^"]*"|[^\s,)]+)`).ReplaceAllString(definition, "")
		return definition
	})
	if _, err := tx.ExecContext(ctx, createSQL); err != nil {
		return fmt.Errorf("create nullable SQLite users table: %w", err)
	}
	rows, err := tx.QueryContext(ctx, `PRAGMA table_info(users)`)
	if err != nil {
		return fmt.Errorf("inspect SQLite users columns: %w", err)
	}
	var columns []string
	for rows.Next() {
		var cid, notNull, primary int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primary); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read SQLite users column: %w", err)
		}
		columns = append(columns, `"`+strings.ReplaceAll(name, `"`, `""`)+`"`)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate SQLite users columns: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close SQLite users column inspection: %w", err)
	}
	columnList := strings.Join(columns, ", ")
	selectList := strings.ReplaceAll(columnList, `"timezone"`, `NULLIF("timezone", '')`)
	if _, err := tx.ExecContext(ctx, `INSERT INTO users__timezone_migration (`+columnList+`) SELECT `+selectList+` FROM users`); err != nil {
		return fmt.Errorf("copy SQLite users into nullable table: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DROP TABLE users`); err != nil {
		return fmt.Errorf("drop old SQLite users table: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `ALTER TABLE users__timezone_migration RENAME TO users`); err != nil {
		return fmt.Errorf("rename nullable SQLite users table: %w", err)
	}
	for _, statement := range []string{
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON users(LOWER(username))`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON users(LOWER(email))`,
	} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("recreate SQLite users index: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit SQLite users.timezone migration: %w", err)
	}
	return nil
}

func ensureAdminInviteColumns(ctx context.Context, db *sql.DB, driver string) error {
	for _, column := range []struct{ name, definition string }{
		{name: "id", definition: `TEXT NOT NULL DEFAULT ''`},
		{name: "username", definition: `TEXT NOT NULL DEFAULT ''`},
		{name: "email", definition: `TEXT NOT NULL DEFAULT ''`},
		{name: "max_uses", definition: `INTEGER NOT NULL DEFAULT 1`},
		{name: "use_count", definition: `INTEGER NOT NULL DEFAULT 0`},
		{name: "created_at", definition: `TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP`},
		{name: "expires_at", definition: `TIMESTAMP`},
		{name: "revoked_at", definition: `TIMESTAMP`},
	} {
		exists, err := tableColumnExists(ctx, db, driver, "admin_invites", column.name)
		if err != nil {
			return fmt.Errorf("inspect admin_invites.%s: %w", column.name, err)
		}
		if exists {
			continue
		}
		if _, err := db.ExecContext(ctx, addColumnSQL(driver, "admin_invites", column.name, column.definition)); err != nil && !isDuplicateColumnError(err) {
			return fmt.Errorf("add admin_invites.%s: %w", column.name, err)
		}
	}
	return nil
}

func ensureUserInviteColumns(ctx context.Context, db *sql.DB, driver string) error {
	for _, column := range []struct{ name, definition string }{
		{name: "id", definition: `TEXT NOT NULL DEFAULT ''`},
		{name: "revoked_at", definition: `TIMESTAMP`},
	} {
		exists, err := tableColumnExists(ctx, db, driver, "user_invites", column.name)
		if err != nil {
			return fmt.Errorf("inspect user_invites.%s: %w", column.name, err)
		}
		if exists {
			continue
		}
		if _, err := db.ExecContext(ctx, addColumnSQL(driver, "user_invites", column.name, column.definition)); err != nil && !isDuplicateColumnError(err) {
			return fmt.Errorf("add user_invites.%s: %w", column.name, err)
		}
	}
	table := databaseTable(driver, "user_invites")
	rows, err := db.QueryContext(ctx, "SELECT token_hash FROM "+table+" WHERE id = ''")
	if err != nil {
		return fmt.Errorf("find regular user invites without IDs: %w", err)
	}
	var tokenHashes []string
	for rows.Next() {
		var tokenHash string
		if err := rows.Scan(&tokenHash); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read legacy regular user invite: %w", err)
		}
		tokenHashes = append(tokenHashes, tokenHash)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate legacy regular user invites: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close legacy regular user invites: %w", err)
	}
	for _, tokenHash := range tokenHashes {
		id, err := newID()
		if err != nil {
			return fmt.Errorf("generate legacy regular user invite ID: %w", err)
		}
		query := bindUserInviteMigrationParameters("UPDATE "+table+" SET id = ? WHERE token_hash = ? AND id = ''", driver)
		if _, err := db.ExecContext(ctx, query, id, tokenHash); err != nil {
			return fmt.Errorf("assign legacy regular user invite ID: %w", err)
		}
	}
	return nil
}

func ensureOrganizationInviteIDColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "org_invites", "id")
	if err != nil {
		return fmt.Errorf("inspect org_invites.id: %w", err)
	}
	if !exists {
		if _, err := db.ExecContext(ctx, addColumnSQL(driver, "org_invites", "id", `TEXT NOT NULL DEFAULT ''`)); err != nil && !isDuplicateColumnError(err) {
			return fmt.Errorf("add org_invites.id: %w", err)
		}
	}
	table := databaseTable(driver, "org_invites")
	rows, err := db.QueryContext(ctx, "SELECT token_hash FROM "+table+" WHERE id = ''")
	if err != nil {
		return fmt.Errorf("find organization invites without IDs: %w", err)
	}
	var hashes []string
	for rows.Next() {
		var hash string
		if err := rows.Scan(&hash); err != nil {
			if closeErr := rows.Close(); closeErr != nil {
				return fmt.Errorf("close organization invite ID rows: %w", closeErr)
			}
			return err
		}
		hashes = append(hashes, hash)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, hash := range hashes {
		id, err := newID()
		if err != nil {
			return fmt.Errorf("generate organization invite ID: %w", err)
		}
		if _, err := db.ExecContext(ctx, (&Store{driver: driver}).Bind("UPDATE "+table+" SET id = ? WHERE token_hash = ? AND id = ''"), id, hash); err != nil {
			return fmt.Errorf("assign organization invite ID: %w", err)
		}
	}
	return nil
}

func bindUserInviteMigrationParameters(query, driver string) string {
	if driver != "pgx" && driver != "sqlserver" {
		return query
	}
	var bound strings.Builder
	parameter := 1
	for _, char := range query {
		if char != '?' {
			bound.WriteRune(char)
			continue
		}
		if driver == "pgx" {
			fmt.Fprintf(&bound, "$%d", parameter)
		} else {
			fmt.Fprintf(&bound, "@p%d", parameter)
		}
		parameter++
	}
	return bound.String()
}

func tableColumnExists(ctx context.Context, db *sql.DB, driver, table, name string) (bool, error) {
	table = databaseTable(driver, table)
	if driver == "pgx" {
		var exists bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2)`, table, name).Scan(&exists)
		return exists, err
	}
	if driver == "mysql" || driver == "sqlserver" {
		query := `SELECT COUNT(*) FROM information_schema.columns WHERE table_name = ? AND column_name = ?`
		if driver == "mysql" {
			query = `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?`
		}
		if driver == "sqlserver" {
			query = `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = SCHEMA_NAME() AND table_name = @p1 AND column_name = @p2`
		}
		var count int
		err := db.QueryRowContext(ctx, query, table, name).Scan(&count)
		return count > 0, err
	}
	rows, err := db.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return false, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var index, notNull, primary int
		var columnName, fieldType string
		var defaultValue any
		if err := rows.Scan(&index, &columnName, &fieldType, &notNull, &defaultValue, &primary); err != nil {
			return false, err
		}
		if columnName == name {
			return true, nil
		}
	}
	return false, rows.Err()
}

func ensureOrganizationColumns(ctx context.Context, db *sql.DB, driver string) error {
	columns := []struct{ name, definition string }{
		{"website", `TEXT NOT NULL DEFAULT ''`},
		{"location", `TEXT NOT NULL DEFAULT ''`},
		{"visibility", `TEXT NOT NULL DEFAULT 'public'`},
		{"owner_id", `TEXT NOT NULL DEFAULT ''`},
		{"default_member_role", `TEXT NOT NULL DEFAULT 'member'`},
		{"require_2fa", `INTEGER NOT NULL DEFAULT 0`},
	}
	for _, column := range columns {
		exists, err := tableColumnExists(ctx, db, driver, "organizations", column.name)
		if err != nil {
			return fmt.Errorf("inspect organizations.%s: %w", column.name, err)
		}
		if exists {
			continue
		}
		if _, err := db.ExecContext(ctx, addColumnSQL(driver, "organizations", column.name, column.definition)); err != nil {
			if !isDuplicateColumnError(err) {
				return fmt.Errorf("add organizations.%s: %w", column.name, err)
			}
		}
	}
	for _, statement := range []string{
		`UPDATE organizations SET default_member_role = 'member' WHERE default_member_role = 'moderator'`,
		`UPDATE org_members SET role = 'member' WHERE role = 'moderator'`,
	} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("normalize legacy organization roles: %w", err)
		}
	}
	indexQuery := `CREATE INDEX IF NOT EXISTS idx_org_members_user ON ` + databaseTable(driver, "org_members") + `(user_id, org_id)`
	if driver == "mysql" {
		indexQuery = `CREATE INDEX idx_org_members_user ON ` + databaseTable(driver, "org_members") + `(user_id, org_id)`
	}
	if driver == "sqlserver" {
		indexQuery = `IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'idx_org_members_user') CREATE INDEX idx_org_members_user ON ` + databaseTable(driver, "org_members") + `(user_id, org_id)`
	}
	if _, err := db.ExecContext(ctx, indexQuery); err != nil && (driver != "mysql" || !isDuplicateIndexError(err)) {
		return fmt.Errorf("index organization members: %w", err)
	}
	return nil
}

func ensureUserPreferenceColumns(ctx context.Context, db *sql.DB, driver string) error {
	columns := []struct{ name, definition string }{
		{"email_security", `INTEGER NOT NULL DEFAULT 1`},
		{"email_mentions", `INTEGER NOT NULL DEFAULT 1`},
		{"email_updates", `INTEGER NOT NULL DEFAULT 1`},
		{"email_digest", `TEXT NOT NULL DEFAULT 'weekly'`},
		{"push_enabled", `INTEGER NOT NULL DEFAULT 0`},
		{"push_mentions", `INTEGER NOT NULL DEFAULT 1`},
		{"theme", `TEXT NOT NULL DEFAULT 'dark'`},
		{"font_size", `TEXT NOT NULL DEFAULT 'medium'`},
		{"reduce_motion", `INTEGER NOT NULL DEFAULT 0`},
		{"date_format", `TEXT NOT NULL DEFAULT 'auto'`},
		{"time_format", `TEXT NOT NULL DEFAULT 'auto'`},
		{"notifications", `VARCHAR(16384) NOT NULL DEFAULT '{}'`},
	}
	for _, column := range columns {
		exists := false
		if driver == "pgx" || driver == "mysql" || driver == "sqlserver" {
			var err error
			exists, err = tableColumnExists(ctx, db, driver, "user_preferences", column.name)
			if err != nil {
				return fmt.Errorf("inspect user_preferences.%s: %w", column.name, err)
			}
		} else {
			rows, err := db.QueryContext(ctx, `PRAGMA table_info(`+databaseTable(driver, "user_preferences")+`)`)
			if err != nil {
				return fmt.Errorf("inspect user_preferences.%s: %w", column.name, err)
			}
			for rows.Next() {
				var index, notNull, primary int
				var name, fieldType string
				var defaultValue any
				if err := rows.Scan(&index, &name, &fieldType, &notNull, &defaultValue, &primary); err != nil {
					_ = rows.Close()
					return fmt.Errorf("read user preference columns: %w", err)
				}
				exists = exists || name == column.name
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return fmt.Errorf("iterate user preference columns: %w", err)
			}
			_ = rows.Close()
		}
		if !exists {
			if _, err := db.ExecContext(ctx, addColumnSQL(driver, "user_preferences", column.name, column.definition)); err != nil {
				if !isDuplicateColumnError(err) {
					return fmt.Errorf("add user_preferences.%s: %w", column.name, err)
				}
			}
		}
	}
	return nil
}

func (s *Store) CreateUser(ctx context.Context, user User) error {
	if strings.TrimSpace(user.Role) == "" {
		defaultRole, err := s.defaultUserRoleName(ctx)
		if err != nil {
			return fmt.Errorf("load configured default regular-user role: %w", err)
		}
		user.Role = defaultRole
	}
	user, err := normalizeUser(user)
	if err != nil {
		return err
	}
	if user.ID == "" {
		user.ID, err = newID()
		if err != nil {
			return err
		}
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin regular user creation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	claimed, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO name_registry (name, owner_type, owner_id) VALUES (?, 'user', ? ) ON CONFLICT (name) DO NOTHING`), user.Username, user.ID)
	if err != nil {
		return fmt.Errorf("claim user name: %w", err)
	}
	if err := requireOneRow(claimed); err != nil {
		return errors.New("regular user username is unavailable")
	}
	var roleID int64
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT id FROM server_roles WHERE name = ?`), user.Role).Scan(&roleID); err != nil {
		return fmt.Errorf("resolve regular-user role: %w", err)
	}
	var passwordChangedAt any
	if user.PasswordHash != "" {
		passwordChangedAt = time.Now()
	}
	query := s.Bind(`INSERT INTO users (id, username, email, display_name, notification_email, notification_email_verified, timezone, role, role_id, password_hash, password_changed_at, verified, suspended) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	_, err = tx.ExecContext(ctx, query, user.ID, user.Username, user.Email, user.DisplayName, user.NotificationEmail, boolInt(user.NotificationEmailVerified), nullableTimezone(user.Timezone), user.Role, roleID, user.PasswordHash, passwordChangedAt, boolInt(user.Verified), boolInt(user.Suspended))
	if err != nil {
		return fmt.Errorf("create regular user: %w", err)
	}
	return tx.Commit()
}

func normalizeUser(user User) (User, error) {
	user.Username = nameutil.Normalize(user.Username)
	user.Email = strings.ToLower(strings.TrimSpace(user.Email))
	user.DisplayName = strings.TrimSpace(user.DisplayName)
	user.NotificationEmail = strings.ToLower(strings.TrimSpace(user.NotificationEmail))
	user.Timezone = strings.TrimSpace(user.Timezone)
	user.Role = strings.TrimSpace(user.Role)
	if !nameutil.ValidSlug(user.Username) || user.Email == "" {
		return User{}, errors.New("regular user username is invalid or unavailable")
	}
	if user.Role == "" {
		user.Role = "user"
	}
	return user, nil
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func (s *Store) UserByID(ctx context.Context, id string) (User, error) {
	return scanUser(s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT id, username, email, display_name, notification_email, notification_email_verified, timezone, role, password_hash, verified, suspended, created_at, updated_at, last_active_at FROM users WHERE id = ?`), id))
}

func (s *Store) UserByUsername(ctx context.Context, username string) (User, error) {
	return scanUser(s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT id, username, email, display_name, notification_email, notification_email_verified, timezone, role, password_hash, verified, suspended, created_at, updated_at, last_active_at FROM users WHERE LOWER(username) = LOWER(?)`), strings.TrimSpace(username)))
}

func (s *Store) UserByEmail(ctx context.Context, email string) (User, error) {
	return scanUser(s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT id, username, email, display_name, notification_email, notification_email_verified, timezone, role, password_hash, verified, suspended, created_at, updated_at, last_active_at FROM users WHERE LOWER(email) = LOWER(?)`), strings.TrimSpace(email)))
}

func scanUser(row *sql.Row) (User, error) {
	var user User
	var notificationVerified, verified, suspended int
	var timezone sql.NullString
	var lastActive sql.NullTime
	if err := row.Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName, &user.NotificationEmail, &notificationVerified, &timezone, &user.Role, &user.PasswordHash, &verified, &suspended, &user.CreatedAt, &user.UpdatedAt, &lastActive); err != nil {
		return User{}, err
	}
	if timezone.Valid {
		user.Timezone = timezone.String
	}
	user.NotificationEmailVerified = notificationVerified != 0
	user.Verified = verified != 0
	user.Suspended = suspended != 0
	if lastActive.Valid {
		user.LastActiveAt = &lastActive.Time
	}
	return user, nil
}

func (s *Store) ListUsers(ctx context.Context, limit, offset int) ([]User, error) {
	if limit < 1 || limit > 500 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	query := s.Bind(`SELECT id, username, email, display_name, notification_email, notification_email_verified, timezone, role, password_hash, verified, suspended, created_at, updated_at, last_active_at FROM users ORDER BY created_at DESC, id LIMIT ? OFFSET ?`)
	rows, err := s.usersRead().QueryContext(ctx, query, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list regular users: %w", err)
	}
	defer func() { _ = rows.Close() }()
	users := make([]User, 0)
	for rows.Next() {
		var user User
		var notificationVerified, verified, suspended int
		var timezone sql.NullString
		var lastActive sql.NullTime
		if err := rows.Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName, &user.NotificationEmail, &notificationVerified, &timezone, &user.Role, &user.PasswordHash, &verified, &suspended, &user.CreatedAt, &user.UpdatedAt, &lastActive); err != nil {
			return nil, fmt.Errorf("read regular user: %w", err)
		}
		if timezone.Valid {
			user.Timezone = timezone.String
		}
		user.NotificationEmailVerified = notificationVerified != 0
		user.Verified = verified != 0
		user.Suspended = suspended != 0
		if lastActive.Valid {
			user.LastActiveAt = &lastActive.Time
		}
		users = append(users, user)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate regular users: %w", err)
	}
	return users, nil
}

// ListPublicUsernames returns only active users whose profile visibility is public.
func (s *Store) ListPublicUsernames(ctx context.Context, limit, offset int) ([]string, error) {
	if limit < 1 || limit > 500 {
		limit = 500
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT username FROM users WHERE visibility = 'public' AND suspended = 0 ORDER BY username LIMIT ? OFFSET ?`), limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list public usernames: %w", err)
	}
	defer func() { _ = rows.Close() }()
	usernames := make([]string, 0, limit)
	for rows.Next() {
		var username string
		if err := rows.Scan(&username); err != nil {
			return nil, fmt.Errorf("read public username: %w", err)
		}
		usernames = append(usernames, username)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate public usernames: %w", err)
	}
	return usernames, nil
}

func (s *Store) SearchUsersForModeration(ctx context.Context, search, status, role string, limit, offset int) ([]User, error) {
	if limit < 1 || limit > 101 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	search = strings.TrimSpace(search)
	status = strings.TrimSpace(status)
	role = strings.TrimSpace(role)
	query := `SELECT id, username, email, display_name, notification_email, notification_email_verified, timezone, role, password_hash, verified, suspended, created_at, updated_at, last_active_at FROM users WHERE 1=1`
	args := make([]any, 0, 5)
	if search != "" {
		query += ` AND (LOWER(username) LIKE LOWER(?) OR LOWER(email) LIKE LOWER(?))`
		pattern := "%" + search + "%"
		args = append(args, pattern, pattern)
	}
	if role != "" {
		query += ` AND LOWER(role) = LOWER(?)`
		args = append(args, role)
	}
	switch status {
	case "active":
		query += ` AND suspended = 0 AND verified <> 0`
	case "disabled":
		query += ` AND suspended <> 0`
	case "pending_verification":
		query += ` AND suspended = 0 AND verified = 0`
	case "":
	default:
		return []User{}, nil
	}
	query += ` ORDER BY created_at DESC, id LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(query), args...)
	if err != nil {
		return nil, fmt.Errorf("search regular users for moderation: %w", err)
	}
	defer func() { _ = rows.Close() }()
	users := make([]User, 0)
	for rows.Next() {
		var user User
		var notificationVerified, verified, suspended int
		var timezone sql.NullString
		var lastActive sql.NullTime
		if err := rows.Scan(&user.ID, &user.Username, &user.Email, &user.DisplayName, &user.NotificationEmail, &notificationVerified, &timezone, &user.Role, &user.PasswordHash, &verified, &suspended, &user.CreatedAt, &user.UpdatedAt, &lastActive); err != nil {
			return nil, fmt.Errorf("read moderated user: %w", err)
		}
		if timezone.Valid {
			user.Timezone = timezone.String
		}
		user.NotificationEmailVerified = notificationVerified != 0
		user.Verified = verified != 0
		user.Suspended = suspended != 0
		if lastActive.Valid {
			user.LastActiveAt = &lastActive.Time
		}
		users = append(users, user)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate moderated users: %w", err)
	}
	return users, nil
}

func (s *Store) UpdateUserProfile(ctx context.Context, id, displayName, notificationEmail, timezone string) error {
	displayName = strings.TrimSpace(displayName)
	notificationEmail = strings.ToLower(strings.TrimSpace(notificationEmail))
	timezone = strings.TrimSpace(timezone)
	query := s.Bind(`UPDATE users SET display_name = ?, notification_email = ?, notification_email_verified = CASE WHEN LOWER(notification_email) = LOWER(?) THEN notification_email_verified ELSE 0 END, timezone = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`)
	result, err := s.execWriteUsers(ctx, query, displayName, notificationEmail, notificationEmail, nullableTimezone(timezone), id)
	if err != nil {
		return fmt.Errorf("update regular user profile: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) UseAccountEmailForNotifications(ctx context.Context, id string) error {
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE users SET notification_email = email, notification_email_verified = verified, updated_at = CURRENT_TIMESTAMP WHERE id = ?`), id)
	if err != nil {
		return fmt.Errorf("use account email for notifications: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) UserAccountSettings(ctx context.Context, userID string) (UserAccountSettings, error) {
	var settings UserAccountSettings
	var timezone sql.NullString
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT display_name, bio, location, website, timezone FROM users WHERE id = ?`), userID).Scan(&settings.DisplayName, &settings.Bio, &settings.Location, &settings.Website, &timezone)
	if err != nil {
		return UserAccountSettings{}, err
	}
	if timezone.Valid {
		settings.Timezone = timezone.String
	}
	return settings, nil
}

func (s *Store) PublicUserProfileByUsername(ctx context.Context, username string) (PublicUserProfile, error) {
	return s.UserProfileByUsername(ctx, username, "")
}

func (s *Store) UserProfileByUsername(ctx context.Context, username, viewerID string) (PublicUserProfile, error) {
	var profile PublicUserProfile
	var email string
	var userID string
	var verified int
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT username, display_name, email, bio, location, website, visibility, verified, created_at, id FROM users WHERE LOWER(username) = LOWER(?) AND suspended = 0`), strings.TrimSpace(username)).Scan(&profile.Username, &profile.DisplayName, &email, &profile.Bio, &profile.Location, &profile.Website, &profile.Visibility, &verified, &profile.CreatedAt, &userID)
	if err != nil {
		return PublicUserProfile{}, err
	}
	if profile.Visibility != "public" && userID != viewerID {
		return PublicUserProfile{}, sql.ErrNoRows
	}
	if _, err := s.execWriteUsers(ctx, s.Bind(`INSERT INTO user_preferences (user_id) VALUES (?) ON CONFLICT (user_id) DO NOTHING`), userID); err != nil {
		return PublicUserProfile{}, fmt.Errorf("initialize public profile preferences: %w", err)
	}
	var showEmail int
	if err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT show_email FROM user_preferences WHERE user_id = ?`), userID).Scan(&showEmail); err != nil {
		return PublicUserProfile{}, fmt.Errorf("read public profile preferences: %w", err)
	}
	if showEmail != 0 || userID == viewerID {
		profile.Email = email
	}
	profile.Verified = verified != 0
	avatar, err := s.Avatar(ctx, "user", userID)
	if err != nil {
		return PublicUserProfile{}, fmt.Errorf("read public profile avatar: %w", err)
	}
	urls := make(map[string]string)
	if avatar.Type == "upload" {
		for _, size := range []string{"original", "256", "128", "64", "32"} {
			urls[size] = fmt.Sprintf("/uploads/avatars/user_%s_%s.png", userID, size)
		}
	} else {
		emailHash := md5.Sum([]byte(strings.ToLower(strings.TrimSpace(email))))
		hash := hex.EncodeToString(emailHash[:])
		for _, size := range []string{"256", "128", "64", "32"} {
			urls[size] = "https://www.gravatar.com/avatar/" + hash + "?s=" + size + "&d=identicon"
		}
	}
	profile.Avatar = map[string]any{"type": avatar.Type, "urls": urls}
	return profile, nil
}

func (s *Store) SearchPublicUsers(ctx context.Context, query string, limit int) ([]PublicUserProfile, error) {
	query = strings.TrimSpace(query)
	if len(query) < 2 || len(query) > 100 {
		return []PublicUserProfile{}, nil
	}
	if limit < 1 || limit > 50 {
		limit = 20
	}
	pattern := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(query)
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT u.username FROM users u LEFT JOIN user_preferences p ON p.user_id = u.id WHERE u.visibility = 'public' AND u.suspended = 0 AND COALESCE(p.searchable, 1) = 1 AND (LOWER(u.username) LIKE LOWER(?) ESCAPE '!' OR LOWER(u.display_name) LIKE LOWER(?) ESCAPE '!') ORDER BY u.username LIMIT ?`), "%"+pattern+"%", "%"+pattern+"%", limit)
	if err != nil {
		return nil, fmt.Errorf("search public users: %w", err)
	}
	usernames := make([]string, 0, limit)
	for rows.Next() {
		var username string
		if err := rows.Scan(&username); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("read public user search result: %w", err)
		}
		usernames = append(usernames, username)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("iterate public user search results: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close public user search results: %w", err)
	}
	profiles := make([]PublicUserProfile, 0, len(usernames))
	for _, username := range usernames {
		profile, err := s.PublicUserProfileByUsername(ctx, username)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return nil, err
		}
		profiles = append(profiles, profile)
	}
	return profiles, nil
}

func (s *Store) UpdateUserAccountSettings(ctx context.Context, userID string, settings UserAccountSettings) error {
	settings.DisplayName = strings.TrimSpace(settings.DisplayName)
	settings.Bio = strings.TrimSpace(settings.Bio)
	settings.Location = strings.TrimSpace(settings.Location)
	settings.Website = strings.TrimSpace(settings.Website)
	settings.Timezone = strings.TrimSpace(settings.Timezone)
	if len(settings.DisplayName) > 100 || len(settings.Bio) > 500 || len(settings.Location) > 200 || len(settings.Website) > 2048 || len(settings.Timezone) > 100 {
		return errors.New("account settings exceed allowed limits")
	}
	if settings.Website != "" {
		parsed, err := url.ParseRequestURI(settings.Website)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return errors.New("website must be an HTTPS URL")
		}
	}
	if settings.Timezone != "" {
		if _, err := time.LoadLocation(settings.Timezone); err != nil {
			return errors.New("timezone must be a valid IANA name or empty")
		}
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin regular user account settings update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, s.Bind(`UPDATE users SET display_name = ?, bio = ?, location = ?, website = ?, timezone = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`), settings.DisplayName, settings.Bio, settings.Location, settings.Website, nullableTimezone(settings.Timezone), userID)
	if err != nil {
		return fmt.Errorf("update regular user account settings: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return err
	}
	return tx.Commit()
}

func validUserDateFormat(value string) bool {
	return value == "auto" || value == "YYYY-MM-DD" || value == "MM/DD/YYYY" || value == "DD/MM/YYYY"
}

func validUserTimeFormat(value string) bool {
	return value == "auto" || value == "12h" || value == "24h"
}

func (s *Store) UserNotificationAppearanceSettings(ctx context.Context, userID string) (UserNotificationSettings, UserAppearanceSettings, error) {
	initializePreferences := `INSERT INTO user_preferences (user_id) SELECT id FROM users WHERE id = ? ON CONFLICT(user_id) DO NOTHING`
	if s.driver == "sqlserver" {
		initializePreferences = `MERGE user_preferences WITH (HOLDLOCK) AS target USING (SELECT id AS user_id FROM users WHERE id = ?) AS source ON target.user_id = source.user_id WHEN NOT MATCHED THEN INSERT (user_id) VALUES (source.user_id);`
	}
	if _, err := s.execWriteUsers(ctx, s.Bind(initializePreferences), userID); err != nil {
		return UserNotificationSettings{}, UserAppearanceSettings{}, fmt.Errorf("initialize user preferences: %w", err)
	}
	var notifications UserNotificationSettings
	var appearance UserAppearanceSettings
	var security, mentions, updates, pushEnabled, pushMentions, reduceMotion int
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT email_security, email_mentions, email_updates, email_digest, push_enabled, push_mentions, theme, font_size, reduce_motion, date_format, time_format FROM user_preferences WHERE user_id = ?`), userID).Scan(&security, &mentions, &updates, &notifications.EmailDigest, &pushEnabled, &pushMentions, &appearance.Theme, &appearance.FontSize, &reduceMotion, &appearance.DateFormat, &appearance.TimeFormat)
	if err != nil {
		return UserNotificationSettings{}, UserAppearanceSettings{}, fmt.Errorf("read user notification and appearance settings: %w", err)
	}
	notifications.EmailSecurity, notifications.EmailMentions, notifications.EmailUpdates = security != 0, mentions != 0, updates != 0
	notifications.PushEnabled, notifications.PushMentions = pushEnabled != 0, pushMentions != 0
	appearance.ReduceMotion = reduceMotion != 0
	return notifications, appearance, nil
}

func (s *Store) UpdateUserNotificationSettings(ctx context.Context, userID string, settings UserNotificationSettings) error {
	if !settings.EmailSecurity || (settings.EmailDigest != "never" && settings.EmailDigest != "daily" && settings.EmailDigest != "weekly") {
		return errors.New("notification settings are invalid")
	}
	if _, _, err := s.UserNotificationAppearanceSettings(ctx, userID); err != nil {
		return err
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE user_preferences SET email_security = 1, email_mentions = ?, email_updates = ?, email_digest = ?, push_enabled = ?, push_mentions = ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?`), boolInt(settings.EmailMentions), boolInt(settings.EmailUpdates), settings.EmailDigest, boolInt(settings.PushEnabled), boolInt(settings.PushMentions), userID)
	if err != nil {
		return fmt.Errorf("update user notification settings: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) UpdateUserAppearanceSettings(ctx context.Context, userID string, settings UserAppearanceSettings) error {
	if (settings.Theme != "dark" && settings.Theme != "light" && settings.Theme != "auto") || (settings.FontSize != "small" && settings.FontSize != "medium" && settings.FontSize != "large") || !validUserTimeFormat(settings.TimeFormat) || !validUserDateFormat(settings.DateFormat) {
		return errors.New("appearance settings are invalid")
	}
	if _, _, err := s.UserNotificationAppearanceSettings(ctx, userID); err != nil {
		return err
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE user_preferences SET theme = ?, font_size = ?, reduce_motion = ?, date_format = ?, time_format = ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?`), settings.Theme, settings.FontSize, boolInt(settings.ReduceMotion), settings.DateFormat, settings.TimeFormat, userID)
	if err != nil {
		return fmt.Errorf("update user appearance settings: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) ChangeUserEmail(ctx context.Context, id, email string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return errors.New("account email is required")
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin regular user email change: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	query := s.Bind(`UPDATE users SET email = ?, verified = 0, updated_at = CURRENT_TIMESTAMP WHERE id = ?`)
	result, err := tx.ExecContext(ctx, query, email, id)
	if err != nil {
		return fmt.Errorf("change regular user email: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_email_verifications WHERE user_id = ? AND email_type = 'account'`), id); err != nil {
		return fmt.Errorf("invalidate old account email verifications: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_sessions WHERE user_id = ?`), id); err != nil {
		return fmt.Errorf("revoke sessions after account email change: %w", err)
	}
	return tx.Commit()
}

func (s *Store) SetUserPassword(ctx context.Context, id, passwordHash string) error {
	if strings.TrimSpace(passwordHash) == "" {
		return errors.New("password hash is required")
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin regular user password update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, s.Bind(`UPDATE users SET password_hash = ?, password_changed_at = CURRENT_TIMESTAMP, temporary_password = 0, updated_at = CURRENT_TIMESTAMP WHERE id = ?`), passwordHash, id)
	if err != nil {
		return fmt.Errorf("update regular user password: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_sessions WHERE user_id = ?`), id); err != nil {
		return fmt.Errorf("revoke regular user sessions: %w", err)
	}
	return tx.Commit()
}

func (s *Store) SetUserSuspended(ctx context.Context, id string, suspended bool) error {
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin regular user suspension update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, s.Bind(`UPDATE users SET suspended = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`), boolInt(suspended), id)
	if err != nil {
		return fmt.Errorf("update regular user suspension: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return err
	}
	if suspended {
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_sessions WHERE user_id = ?`), id); err != nil {
			return fmt.Errorf("revoke suspended user sessions: %w", err)
		}
	}
	return tx.Commit()
}

func (s *Store) MarkUserActive(ctx context.Context, id string, at time.Time) error {
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE users SET last_active_at = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND verified = 1 AND suspended = 0`), at, id)
	if err != nil {
		return fmt.Errorf("mark regular user active: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) CreateUserSession(ctx context.Context, session UserSession) error {
	if session.TokenHash == "" || session.CSRFHash == "" || session.UserID == "" || session.ExpiresAt.IsZero() {
		return errors.New("regular user session is incomplete")
	}
	query := s.Bind(`INSERT INTO user_sessions (token_hash, user_id, csrf_hash, ip_address, user_agent, expires_at, must_change_password) SELECT ?, id, ?, ?, ?, ?, ? FROM users WHERE id = ? AND verified = 1 AND suspended = 0`)
	result, err := s.execWriteUsers(ctx, query, session.TokenHash, session.CSRFHash, session.IPAddress, session.UserAgent, session.ExpiresAt, session.MustChangePassword, session.UserID)
	if err != nil {
		return fmt.Errorf("create regular user session: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) UserSessionByToken(ctx context.Context, tokenHash string, now time.Time) (UserSession, error) {
	var session UserSession
	query := s.Bind(`SELECT us.token_hash, us.user_id, us.csrf_hash, us.ip_address, us.user_agent, us.created_at, us.expires_at, us.last_active_at, us.must_change_password FROM user_sessions us JOIN users u ON u.id = us.user_id WHERE us.token_hash = ? AND us.expires_at > ? AND u.verified = 1 AND u.suspended = 0`)
	if err := s.usersRead().QueryRowContext(ctx, query, tokenHash, now).Scan(&session.TokenHash, &session.UserID, &session.CSRFHash, &session.IPAddress, &session.UserAgent, &session.CreatedAt, &session.ExpiresAt, &session.LastActive, &session.MustChangePassword); err != nil {
		return UserSession{}, err
	}
	return session, nil
}

func (s *Store) TouchUserSession(ctx context.Context, tokenHash string, now time.Time) error {
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE user_sessions SET last_active_at = ? WHERE token_hash = ? AND expires_at > ?`), now, tokenHash, now)
	if err != nil {
		return fmt.Errorf("update regular user session activity: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) UpdateUserSessionCSRF(ctx context.Context, tokenHash, csrfHash string, now time.Time) error {
	if tokenHash == "" || csrfHash == "" {
		return errors.New("regular user session and CSRF hashes are required")
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE user_sessions SET csrf_hash = ? WHERE token_hash = ? AND expires_at > ?`), csrfHash, tokenHash, now)
	if err != nil {
		return fmt.Errorf("refresh regular user session CSRF token: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) RotateUserSession(ctx context.Context, previousHash string, session UserSession, now time.Time) error {
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		result, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_sessions WHERE token_hash = ? AND expires_at > ?`), previousHash, now)
		if err != nil {
			return err
		}
		if err := requireOneRow(result); err != nil {
			return err
		}
		result, err = tx.ExecContext(ctx, s.Bind(`INSERT INTO user_sessions (token_hash, user_id, csrf_hash, ip_address, user_agent, expires_at, must_change_password) SELECT ?, id, ?, ?, ?, ?, ? FROM users WHERE id = ? AND verified = 1 AND suspended = 0`), session.TokenHash, session.CSRFHash, session.IPAddress, session.UserAgent, session.ExpiresAt, session.MustChangePassword, session.UserID)
		if err != nil {
			return err
		}
		return requireOneRow(result)
	})
}

func (s *Store) ListUserSessions(ctx context.Context, userID string, now time.Time) ([]UserSession, error) {
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT token_hash, user_id, csrf_hash, ip_address, user_agent, created_at, expires_at, last_active_at FROM user_sessions WHERE user_id = ? AND expires_at > ? ORDER BY last_active_at DESC`), userID, now)
	if err != nil {
		return nil, fmt.Errorf("list regular user sessions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	sessions := make([]UserSession, 0)
	for rows.Next() {
		var session UserSession
		if err := rows.Scan(&session.TokenHash, &session.UserID, &session.CSRFHash, &session.IPAddress, &session.UserAgent, &session.CreatedAt, &session.ExpiresAt, &session.LastActive); err != nil {
			return nil, fmt.Errorf("read regular user session: %w", err)
		}
		sessions = append(sessions, session)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate regular user sessions: %w", err)
	}
	return sessions, nil
}

func (s *Store) DeleteUserSession(ctx context.Context, userID, tokenHash string) error {
	_, err := s.execWriteUsers(ctx, s.Bind(`DELETE FROM user_sessions WHERE user_id = ? AND token_hash = ?`), userID, tokenHash)
	if err != nil {
		return fmt.Errorf("delete regular user session: %w", err)
	}
	return nil
}

func (s *Store) DeleteUserSessions(ctx context.Context, userID string) error {
	_, err := s.execWriteUsers(ctx, s.Bind(`DELETE FROM user_sessions WHERE user_id = ?`), userID)
	if err != nil {
		return fmt.Errorf("delete regular user sessions: %w", err)
	}
	return nil
}

func (s *Store) CreateUserEmailVerification(ctx context.Context, verification UserEmailVerification) error {
	if verification.TokenHash == "" || verification.UserID == "" || verification.Email == "" || verification.ExpiresAt.IsZero() {
		return errors.New("email verification is incomplete")
	}
	if verification.EmailType == "" {
		verification.EmailType = "account"
	}
	if verification.EmailType != "account" && verification.EmailType != "account_change" && verification.EmailType != "notification" {
		return errors.New("email verification type is invalid")
	}
	if verification.UserType == "" {
		verification.UserType = "user"
	}
	if verification.UserType != "user" && verification.UserType != "admin" {
		return errors.New("email verification owner type is invalid")
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin regular user email verification: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_email_verifications WHERE user_type = ? AND user_id = ? AND email_type = ? AND verified_at IS NULL`), verification.UserType, verification.UserID, verification.EmailType); err != nil {
		return fmt.Errorf("replace pending regular user email verification: %w", err)
	}
	_, err = tx.ExecContext(ctx, s.Bind(`INSERT INTO user_email_verifications (token_hash, user_id, user_type, email, email_type, expires_at) VALUES (?, ?, ?, ?, ?, ?)`), verification.TokenHash, verification.UserID, verification.UserType, strings.ToLower(strings.TrimSpace(verification.Email)), verification.EmailType, verification.ExpiresAt)
	if err != nil {
		return fmt.Errorf("create regular user email verification: %w", err)
	}
	return tx.Commit()
}

func (s *Store) DeleteUserEmailVerification(ctx context.Context, tokenHash string) error {
	_, err := s.execWriteUsers(ctx, s.Bind(`DELETE FROM user_email_verifications WHERE token_hash = ? AND verified_at IS NULL`), tokenHash)
	if err != nil {
		return fmt.Errorf("delete regular user email verification: %w", err)
	}
	return nil
}

func (s *Store) UserEmailVerificationValid(ctx context.Context, tokenHash string, now time.Time) bool {
	var expiresAt time.Time
	var verifiedAt sql.NullTime
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT expires_at, verified_at FROM user_email_verifications WHERE token_hash = ?`), tokenHash).Scan(&expiresAt, &verifiedAt)
	return err == nil && !verifiedAt.Valid && expiresAt.After(now)
}

func (s *Store) EmailVerificationUserType(ctx context.Context, tokenHash string, now time.Time) (string, error) {
	var userType string
	var expiresAt time.Time
	var verifiedAt sql.NullTime
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT user_type, expires_at, verified_at FROM user_email_verifications WHERE token_hash = ?`), tokenHash).Scan(&userType, &expiresAt, &verifiedAt)
	if err != nil {
		return "", err
	}
	if verifiedAt.Valid || !expiresAt.After(now) || (userType != "user" && userType != "admin") {
		return "", sql.ErrNoRows
	}
	return userType, nil
}

func (s *Store) VerifyUserEmail(ctx context.Context, tokenHash string, now time.Time) (User, error) {
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return User{}, fmt.Errorf("begin email verification: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var verification UserEmailVerification
	var verifiedAt sql.NullTime
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT token_hash, user_id, user_type, email, email_type, expires_at, verified_at FROM user_email_verifications WHERE token_hash = ? AND user_type = 'user'`), tokenHash).Scan(&verification.TokenHash, &verification.UserID, &verification.UserType, &verification.Email, &verification.EmailType, &verification.ExpiresAt, &verifiedAt); err != nil {
		return User{}, err
	}
	if verifiedAt.Valid || !verification.ExpiresAt.After(now) {
		return User{}, sql.ErrNoRows
	}
	var update string
	switch verification.EmailType {
	case "account":
		update = `UPDATE users SET verified = 1, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND LOWER(email) = LOWER(?)`
	case "account_change":
		update = `UPDATE users SET email = ?, verified = 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?`
	case "notification":
		update = `UPDATE users SET notification_email_verified = 1, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND LOWER(notification_email) = LOWER(?)`
	default:
		return User{}, sql.ErrNoRows
	}
	var args []any
	if verification.EmailType == "account_change" {
		args = []any{verification.Email, verification.UserID}
	} else {
		args = []any{verification.UserID, verification.Email}
	}
	result, err := tx.ExecContext(ctx, s.Bind(update), args...)
	if err != nil {
		return User{}, fmt.Errorf("verify regular user email: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return User{}, err
	}
	result, err = tx.ExecContext(ctx, s.Bind(`UPDATE user_email_verifications SET verified_at = ? WHERE token_hash = ? AND verified_at IS NULL AND expires_at > ?`), now, tokenHash, now)
	if err != nil {
		return User{}, fmt.Errorf("consume regular user email verification: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return User{}, err
	}
	user, err := scanUser(tx.QueryRowContext(ctx, s.Bind(`SELECT id, username, email, display_name, notification_email, notification_email_verified, timezone, role, password_hash, verified, suspended, created_at, updated_at, last_active_at FROM users WHERE id = ?`), verification.UserID))
	if err != nil {
		return User{}, fmt.Errorf("read verified user: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return User{}, fmt.Errorf("commit email verification: %w", err)
	}
	return user, nil
}

func (s *Store) CreateUserPasswordReset(ctx context.Context, reset UserPasswordReset) error {
	if reset.TokenHash == "" || reset.UserID == "" || reset.ExpiresAt.IsZero() {
		return errors.New("password reset is incomplete")
	}
	reset.ExpiresAt = reset.ExpiresAt.UTC()
	result, err := s.execWriteUsers(ctx, s.Bind(`INSERT INTO user_password_resets (token_hash, user_id, expires_at) SELECT ?, id, ? FROM users WHERE id = ? AND verified = 1 AND suspended = 0`), reset.TokenHash, reset.ExpiresAt, reset.UserID)
	if err != nil {
		return fmt.Errorf("create regular user password reset: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) CreateAdminUserPasswordReset(ctx context.Context, reset UserPasswordReset) error {
	if reset.TokenHash == "" || reset.UserID == "" || reset.ExpiresAt.IsZero() {
		return errors.New("password reset is incomplete")
	}
	reset.ExpiresAt = reset.ExpiresAt.UTC()
	result, err := s.execWriteUsers(ctx, s.Bind(`INSERT INTO user_password_resets (token_hash, user_id, expires_at) SELECT ?, id, ? FROM users WHERE id = ? AND verified = 1`), reset.TokenHash, reset.ExpiresAt, reset.UserID)
	if err != nil {
		return fmt.Errorf("create administrator-issued user password reset: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) DeleteUserPasswordReset(ctx context.Context, tokenHash string) error {
	if strings.TrimSpace(tokenHash) == "" {
		return errors.New("password reset token hash is required")
	}
	if _, err := s.execWriteUsers(ctx, s.Bind(`DELETE FROM user_password_resets WHERE token_hash = ?`), tokenHash); err != nil {
		return fmt.Errorf("delete user password reset: %w", err)
	}
	return nil
}

func (s *Store) CompleteUserPasswordReset(ctx context.Context, tokenHash, passwordHash string, now time.Time) error {
	if strings.TrimSpace(passwordHash) == "" {
		return errors.New("password hash is required")
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin password reset: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var userID string
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT user_id FROM user_password_resets WHERE token_hash = ? AND expires_at > ? AND used_at IS NULL`), tokenHash, now).Scan(&userID); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, s.Bind(`UPDATE user_password_resets SET used_at = ? WHERE token_hash = ? AND expires_at > ? AND used_at IS NULL`), now, tokenHash, now)
	if err != nil {
		return fmt.Errorf("consume regular user password reset: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return err
	}
	result, err = tx.ExecContext(ctx, s.Bind(`UPDATE users SET password_hash = ?, password_changed_at = ?, temporary_password = 0, updated_at = ? WHERE id = ? AND verified = 1 AND suspended = 0`), passwordHash, now, now, userID)
	if err != nil {
		return fmt.Errorf("set regular user password: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_sessions WHERE user_id = ?`), userID); err != nil {
		return fmt.Errorf("revoke sessions after password reset: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM account_login_failures WHERE kind = 'user' AND account_id = ?`), userID); err != nil {
		return fmt.Errorf("clear account failures after password reset: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM account_login_locks WHERE kind = 'user' AND account_id = ?`), userID); err != nil {
		return fmt.Errorf("clear account lock after password reset: %w", err)
	}
	return tx.Commit()
}

func (s *Store) CreateUserInvite(ctx context.Context, invite UserInvite) error {
	invite.Username = strings.ToLower(strings.TrimSpace(invite.Username))
	invite.Email = strings.ToLower(strings.TrimSpace(invite.Email))
	invite.ExpiresAt = invite.ExpiresAt.UTC()
	if invite.TokenHash == "" || invite.Username == "" || invite.CreatedBy == "" || invite.ExpiresAt.IsZero() || invite.MaxUses < 0 {
		return errors.New("user invite is incomplete")
	}
	if invite.ID == "" {
		var err error
		invite.ID, err = newID()
		if err != nil {
			return fmt.Errorf("generate regular user invite ID: %w", err)
		}
	}
	_, err := s.execWriteUsers(ctx, s.Bind(`INSERT INTO user_invites (id, token_hash, user_id, username, email, created_by, max_uses, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`), invite.ID, invite.TokenHash, invite.UserID, invite.Username, invite.Email, invite.CreatedBy, invite.MaxUses, invite.ExpiresAt)
	if err != nil {
		return fmt.Errorf("create regular user invite: %w", err)
	}
	return nil
}

func (s *Store) ListUserInvites(ctx context.Context) ([]UserInvite, error) {
	rows, err := s.usersRead().QueryContext(ctx, `SELECT id, token_hash, user_id, username, email, created_by, max_uses, use_count, created_at, expires_at, revoked_at FROM user_invites ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, fmt.Errorf("list regular user invites: %w", err)
	}
	defer func() { _ = rows.Close() }()
	invites := make([]UserInvite, 0)
	for rows.Next() {
		var invite UserInvite
		var revokedAt sql.NullTime
		if err := rows.Scan(&invite.ID, &invite.TokenHash, &invite.UserID, &invite.Username, &invite.Email, &invite.CreatedBy, &invite.MaxUses, &invite.UseCount, &invite.CreatedAt, &invite.ExpiresAt, &revokedAt); err != nil {
			return nil, fmt.Errorf("read regular user invite: %w", err)
		}
		if invite.ID == "" {
			return nil, errors.New("regular user invite is missing its ID")
		}
		if revokedAt.Valid {
			invite.RevokedAt = &revokedAt.Time
		}
		invites = append(invites, invite)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate regular user invites: %w", err)
	}
	return invites, nil
}

func (s *Store) RevokeUserInvite(ctx context.Context, id string, now time.Time) error {
	identifier := strings.TrimSpace(id)
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE user_invites SET revoked_at = ? WHERE (id = ? OR (id = '' AND token_hash = ?)) AND revoked_at IS NULL AND expires_at > ? AND (max_uses = 0 OR use_count < max_uses)`), now.UTC(), identifier, identifier, now.UTC())
	if err != nil {
		return fmt.Errorf("revoke regular user invite: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) UserInviteByTokenHash(ctx context.Context, tokenHash string, now time.Time) (UserInvite, error) {
	var invite UserInvite
	var revokedAt sql.NullTime
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT id, token_hash, user_id, username, email, created_by, max_uses, use_count, created_at, expires_at, revoked_at FROM user_invites WHERE token_hash = ? AND expires_at > ? AND revoked_at IS NULL AND (max_uses = 0 OR use_count < max_uses)`), tokenHash, now.UTC()).Scan(&invite.ID, &invite.TokenHash, &invite.UserID, &invite.Username, &invite.Email, &invite.CreatedBy, &invite.MaxUses, &invite.UseCount, &invite.CreatedAt, &invite.ExpiresAt, &revokedAt)
	if err != nil {
		return UserInvite{}, err
	}
	if revokedAt.Valid {
		invite.RevokedAt = &revokedAt.Time
	}
	return invite, nil
}

func (s *Store) CompleteUserInvite(ctx context.Context, tokenHash, email, passwordHash string, verified bool, now time.Time) (User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || strings.TrimSpace(passwordHash) == "" {
		return User{}, errors.New("regular user invite email and password are required")
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return User{}, fmt.Errorf("begin invite acceptance: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var invite UserInvite
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT id, token_hash, user_id, username, email, created_by, max_uses, use_count, created_at, expires_at FROM user_invites WHERE token_hash = ? AND expires_at > ? AND revoked_at IS NULL AND (max_uses = 0 OR use_count < max_uses)`), tokenHash, now).Scan(&invite.ID, &invite.TokenHash, &invite.UserID, &invite.Username, &invite.Email, &invite.CreatedBy, &invite.MaxUses, &invite.UseCount, &invite.CreatedAt, &invite.ExpiresAt); err != nil {
		return User{}, err
	}
	result, err := tx.ExecContext(ctx, s.Bind(`UPDATE user_invites SET use_count = use_count + 1 WHERE token_hash = ? AND expires_at > ? AND revoked_at IS NULL AND (max_uses = 0 OR use_count < max_uses)`), tokenHash, now)
	if err != nil {
		return User{}, fmt.Errorf("consume regular user invite: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return User{}, err
	}
	var duplicateEmail int
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM users WHERE LOWER(email) = LOWER(?) AND (? = '' OR id <> ?)`), email, invite.UserID, invite.UserID).Scan(&duplicateEmail); err != nil {
		return User{}, fmt.Errorf("check invited user email: %w", err)
	}
	if duplicateEmail != 0 {
		return User{}, ErrUserInviteEmailUnavailable
	}
	verifiedValue := boolInt(verified)
	var user User
	if invite.UserID != "" {
		if invite.Email != "" && !strings.EqualFold(invite.Email, email) {
			return User{}, errors.New("regular user invite email does not match the reserved account email")
		}
		result, err = tx.ExecContext(ctx, s.Bind(`UPDATE users SET email = ?, password_hash = ?, password_changed_at = ?, temporary_password = 1, verified = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND suspended = 0 AND password_hash = ''`), email, passwordHash, now, verifiedValue, invite.UserID)
		if err != nil {
			return User{}, fmt.Errorf("activate invited regular user: %w", err)
		}
		if err := requireOneRow(result); err != nil {
			return User{}, err
		}
		user, err = scanUser(tx.QueryRowContext(ctx, s.Bind(`SELECT id, username, email, display_name, notification_email, notification_email_verified, timezone, role, password_hash, verified, suspended, created_at, updated_at, last_active_at FROM users WHERE id = ?`), invite.UserID))
	} else {
		id, idErr := newID()
		if idErr != nil {
			return User{}, idErr
		}
		defaultRole, defaultErr := s.defaultUserRoleName(ctx)
		if defaultErr != nil {
			return User{}, fmt.Errorf("load configured default regular-user role: %w", defaultErr)
		}
		user = User{ID: id, Username: invite.Username, Email: email, PasswordHash: passwordHash, Verified: verified, Role: defaultRole}
		user, err = normalizeUser(user)
		if err == nil {
			var roleID int64
			err = tx.QueryRowContext(ctx, s.Bind(`SELECT id FROM server_roles WHERE name = ?`), user.Role).Scan(&roleID)
			if err == nil {
				_, err = tx.ExecContext(ctx, s.Bind(`INSERT INTO users (id, username, email, role, role_id, password_hash, password_changed_at, temporary_password, verified) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)`), user.ID, user.Username, user.Email, user.Role, roleID, passwordHash, now, verifiedValue)
			}
		}
		if err == nil {
			user, err = scanUser(tx.QueryRowContext(ctx, s.Bind(`SELECT id, username, email, display_name, notification_email, notification_email_verified, timezone, role, password_hash, verified, suspended, created_at, updated_at, last_active_at FROM users WHERE id = ?`), id))
		}
	}
	if err != nil {
		return User{}, fmt.Errorf("create invited regular user: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return User{}, fmt.Errorf("commit invite acceptance: %w", err)
	}
	return user, nil
}

func (s *Store) CreateUserAPIToken(ctx context.Context, token UserAPIToken) error {
	_, err := s.CreateUserAPITokenWithID(ctx, token)
	return err
}

func (s *Store) CreateUserAPITokenWithID(ctx context.Context, token UserAPIToken) (int64, error) {
	token.Name = strings.TrimSpace(token.Name)
	if token.UserID == "" || token.Name == "" || token.TokenHash == "" || !strings.HasPrefix(token.TokenPrefix, "usr_") {
		return 0, errors.New("user API token is incomplete")
	}
	if token.Scope == "" {
		token.Scope = "global"
	}
	if token.Scope != "global" && token.Scope != "read-write" && token.Scope != "read" {
		return 0, errors.New("user API token scope is invalid")
	}
	query := s.Bind(`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at) SELECT 'user', id, ?, ?, ?, ?, ?, ? FROM users WHERE id = ? AND verified = 1 AND suspended = 0`)
	result, err := s.execWriteUsers(ctx, query, token.Name, token.TokenHash, token.TokenPrefix, token.TokenLast4, token.Scope, token.ExpiresAt, token.UserID)
	if err != nil {
		return 0, fmt.Errorf("create regular user API token: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return 0, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read created regular user API token ID: %w", err)
	}
	return id, nil
}

func (s *Store) UserAPITokenByHash(ctx context.Context, tokenHash string, now time.Time) (UserAPIToken, error) {
	var token UserAPIToken
	var expiresAt, lastUsed sql.NullTime
	query := s.Bind(`SELECT t.id, t.owner_id, t.name, t.token_hash, t.token_prefix, t.token_last4, t.scope, t.expires_at, t.last_used_at, t.created_at FROM tokens t JOIN users u ON u.id = t.owner_id WHERE t.owner_type = 'user' AND t.token_hash = ? AND (t.expires_at IS NULL OR t.expires_at > ?) AND u.verified = 1 AND u.suspended = 0`)
	if err := s.usersRead().QueryRowContext(ctx, query, tokenHash, now).Scan(&token.ID, &token.UserID, &token.Name, &token.TokenHash, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &expiresAt, &lastUsed, &token.CreatedAt); err != nil {
		return UserAPIToken{}, err
	}
	if expiresAt.Valid {
		token.ExpiresAt = &expiresAt.Time
	}
	if lastUsed.Valid {
		token.LastUsedAt = &lastUsed.Time
	}
	return token, nil
}

func (s *Store) TouchUserAPIToken(ctx context.Context, tokenHash string, now time.Time) error {
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE tokens SET last_used_at = ? WHERE owner_type = 'user' AND token_hash = ? AND (expires_at IS NULL OR expires_at > ?)`), now, tokenHash, now)
	if err != nil {
		return fmt.Errorf("update user API token activity: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) ListUserAPITokens(ctx context.Context, userID string) ([]UserAPIToken, error) {
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT id, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at, last_used_at, created_at FROM tokens WHERE owner_type = 'user' AND owner_id = ? ORDER BY created_at DESC`), userID)
	if err != nil {
		return nil, fmt.Errorf("list user API tokens: %w", err)
	}
	defer func() { _ = rows.Close() }()
	tokens := make([]UserAPIToken, 0)
	for rows.Next() {
		var token UserAPIToken
		var expiresAt, lastUsed sql.NullTime
		if err := rows.Scan(&token.ID, &token.UserID, &token.Name, &token.TokenHash, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &expiresAt, &lastUsed, &token.CreatedAt); err != nil {
			return nil, fmt.Errorf("read user API token: %w", err)
		}
		if expiresAt.Valid {
			token.ExpiresAt = &expiresAt.Time
		}
		if lastUsed.Valid {
			token.LastUsedAt = &lastUsed.Time
		}
		tokens = append(tokens, token)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate user API tokens: %w", err)
	}
	return tokens, nil
}

func (s *Store) UserAPITokenByID(ctx context.Context, userID string, id int64) (UserAPIToken, error) {
	var token UserAPIToken
	var expiresAt, lastUsed sql.NullTime
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT id, owner_id, name, token_prefix, token_last4, scope, expires_at, last_used_at, created_at FROM tokens WHERE id = ? AND owner_type = 'user' AND owner_id = ?`), id, userID).Scan(&token.ID, &token.UserID, &token.Name, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &expiresAt, &lastUsed, &token.CreatedAt)
	if err != nil {
		return UserAPIToken{}, err
	}
	if expiresAt.Valid {
		token.ExpiresAt = &expiresAt.Time
	}
	if lastUsed.Valid {
		token.LastUsedAt = &lastUsed.Time
	}
	return token, nil
}

func (s *Store) RevokeUserAPIToken(ctx context.Context, userID string, id int64) error {
	_, err := s.execWriteUsers(ctx, s.Bind(`DELETE FROM tokens WHERE id = ? AND owner_type = 'user' AND owner_id = ?`), id, userID)
	if err != nil {
		return fmt.Errorf("revoke user API token: %w", err)
	}
	return nil
}

func (s *Store) RotateUserAPIToken(ctx context.Context, userID string, id int64, tokenHash, tokenPrefix, tokenLast4 string) error {
	if userID == "" || id < 1 || tokenHash == "" || !strings.HasPrefix(tokenPrefix, "usr_") {
		return errors.New("user API token rotation is incomplete")
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE tokens SET token_hash = ?, token_prefix = ?, token_last4 = ?, created_at = CURRENT_TIMESTAMP, last_used_at = NULL WHERE id = ? AND owner_type = 'user' AND owner_id = ?`), tokenHash, tokenPrefix, tokenLast4, id, userID)
	if err != nil {
		return fmt.Errorf("rotate user API token: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) CreateAdminAPIToken(ctx context.Context, token AdminAPIToken) error {
	_, err := s.CreateAdminAPITokenWithID(ctx, token)
	return err
}

func (s *Store) CreateAdminAPITokenWithID(ctx context.Context, token AdminAPIToken) (int64, error) {
	token.Name = strings.TrimSpace(token.Name)
	if token.AdminID == "" || token.Name == "" || token.TokenHash == "" || !strings.HasPrefix(token.TokenPrefix, "adm_") {
		return 0, errors.New("administrator API token is incomplete")
	}
	if token.Scope == "" {
		token.Scope = "global"
	}
	if token.Scope != "global" && token.Scope != "read-write" && token.Scope != "read" {
		return 0, errors.New("administrator API token scope is invalid")
	}
	query := s.Bind(`INSERT INTO tokens (owner_type, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at) SELECT 'admin', id, ?, ?, ?, ?, ?, ? FROM admins WHERE id = ?`)
	result, err := s.execWriteUsers(ctx, query, token.Name, token.TokenHash, token.TokenPrefix, token.TokenLast4, token.Scope, token.ExpiresAt, token.AdminID)
	if err != nil {
		return 0, fmt.Errorf("create administrator API token: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return 0, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read created administrator API token ID: %w", err)
	}
	return id, nil
}

func (s *Store) AdminAPITokenByHash(ctx context.Context, tokenHash string, now time.Time) (AdminAPIToken, error) {
	var token AdminAPIToken
	var expiresAt, lastUsed sql.NullTime
	query := s.Bind(`SELECT t.id, t.owner_id, t.name, t.token_hash, t.token_prefix, t.token_last4, t.scope, t.expires_at, t.last_used_at, t.created_at FROM tokens t JOIN admins a ON a.id = t.owner_id WHERE t.owner_type = 'admin' AND t.token_hash = ? AND (t.expires_at IS NULL OR t.expires_at > ?)`)
	if err := s.usersRead().QueryRowContext(ctx, query, tokenHash, now).Scan(&token.ID, &token.AdminID, &token.Name, &token.TokenHash, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &expiresAt, &lastUsed, &token.CreatedAt); err != nil {
		return AdminAPIToken{}, err
	}
	if expiresAt.Valid {
		token.ExpiresAt = &expiresAt.Time
	}
	if lastUsed.Valid {
		token.LastUsedAt = &lastUsed.Time
	}
	return token, nil
}

func (s *Store) TouchAdminAPIToken(ctx context.Context, tokenHash string, now time.Time) error {
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE tokens SET last_used_at = ? WHERE owner_type = 'admin' AND token_hash = ? AND (expires_at IS NULL OR expires_at > ?)`), now, tokenHash, now)
	if err != nil {
		return fmt.Errorf("update administrator API token activity: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) ListAdminAPITokens(ctx context.Context) ([]AdminAPIToken, error) {
	return s.listAdminAPITokens(ctx, "")
}

func (s *Store) ListAdminAPITokensForAdmin(ctx context.Context, adminID string) ([]AdminAPIToken, error) {
	if strings.TrimSpace(adminID) == "" {
		return nil, errors.New("administrator ID is required to list API tokens")
	}
	return s.listAdminAPITokens(ctx, adminID)
}

func (s *Store) listAdminAPITokens(ctx context.Context, adminID string) ([]AdminAPIToken, error) {
	query := `SELECT id, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at, last_used_at, created_at FROM tokens WHERE owner_type = 'admin'`
	args := []any{}
	if adminID != "" {
		query += ` AND owner_id = ?`
		args = append(args, adminID)
	}
	query += ` ORDER BY created_at DESC, id DESC`
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(query), args...)
	if err != nil {
		return nil, fmt.Errorf("list administrator API tokens: %w", err)
	}
	defer func() { _ = rows.Close() }()
	tokens := make([]AdminAPIToken, 0)
	for rows.Next() {
		var token AdminAPIToken
		var expiresAt, lastUsed sql.NullTime
		if err := rows.Scan(&token.ID, &token.AdminID, &token.Name, &token.TokenHash, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &expiresAt, &lastUsed, &token.CreatedAt); err != nil {
			return nil, fmt.Errorf("read administrator API token: %w", err)
		}
		if expiresAt.Valid {
			token.ExpiresAt = &expiresAt.Time
		}
		if lastUsed.Valid {
			token.LastUsedAt = &lastUsed.Time
		}
		tokens = append(tokens, token)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate administrator API tokens: %w", err)
	}
	return tokens, nil
}

func (s *Store) AdminAPITokenByID(ctx context.Context, id int64) (AdminAPIToken, error) {
	var token AdminAPIToken
	var expiresAt, lastUsed sql.NullTime
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT id, owner_id, name, token_hash, token_prefix, token_last4, scope, expires_at, last_used_at, created_at FROM tokens WHERE id = ? AND owner_type = 'admin'`), id).Scan(&token.ID, &token.AdminID, &token.Name, &token.TokenHash, &token.TokenPrefix, &token.TokenLast4, &token.Scope, &expiresAt, &lastUsed, &token.CreatedAt)
	if err != nil {
		return AdminAPIToken{}, err
	}
	if expiresAt.Valid {
		token.ExpiresAt = &expiresAt.Time
	}
	if lastUsed.Valid {
		token.LastUsedAt = &lastUsed.Time
	}
	return token, nil
}

func (s *Store) RevokeAdminAPIToken(ctx context.Context, id int64) error {
	_, err := s.execWriteUsers(ctx, s.Bind(`DELETE FROM tokens WHERE id = ? AND owner_type = 'admin'`), id)
	if err != nil {
		return fmt.Errorf("revoke administrator API token: %w", err)
	}
	return nil
}

func (s *Store) AdoptAdminAPIToken(ctx context.Context, adminID string, tokenID int64) error {
	if strings.TrimSpace(adminID) == "" || tokenID < 1 {
		return errors.New("administrator API token adoption is incomplete")
	}
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM tokens WHERE owner_type = 'admin' AND owner_id = ? AND name = 'profile' AND id <> ?`), adminID, tokenID); err != nil {
			return fmt.Errorf("revoke replaced profile API token: %w", err)
		}
		result, err := tx.ExecContext(ctx, s.Bind(`UPDATE tokens SET name = 'profile' WHERE id = ? AND owner_type = 'admin' AND owner_id = ?`), tokenID, adminID)
		if err != nil {
			return fmt.Errorf("adopt administrator API token: %w", err)
		}
		return requireOneRow(result)
	})
}

func (s *Store) RotateAdminAPIToken(ctx context.Context, id int64, tokenHash, tokenPrefix, tokenLast4 string) error {
	if id < 1 || tokenHash == "" || !strings.HasPrefix(tokenPrefix, "adm_") {
		return errors.New("administrator API token rotation is incomplete")
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE tokens SET token_hash = ?, token_prefix = ?, token_last4 = ?, created_at = CURRENT_TIMESTAMP, last_used_at = NULL WHERE id = ? AND owner_type = 'admin'`), tokenHash, tokenPrefix, tokenLast4, id)
	if err != nil {
		return fmt.Errorf("rotate administrator API token: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) CleanupUserAuthRecords(ctx context.Context, now time.Time) error {
	if err := s.cleanupAuthRecords(ctx, now,
		`DELETE FROM user_invites WHERE expires_at <= ? OR (max_uses > 0 AND use_count >= max_uses)`,
		`DELETE FROM user_email_verifications WHERE expires_at <= ? OR verified_at IS NOT NULL`,
		`DELETE FROM user_password_resets WHERE expires_at <= ? OR used_at IS NOT NULL`,
		`DELETE FROM user_sessions WHERE expires_at <= ?`,
		`DELETE FROM tokens WHERE expires_at IS NOT NULL AND expires_at <= ?`,
		`DELETE FROM org_invites WHERE expires_at <= ? OR accepted_at IS NOT NULL`,
		`DELETE FROM org_creation_invites WHERE expires_at <= ? OR accepted_at IS NOT NULL`,
		`DELETE FROM subscription_confirmations WHERE expires_at <= ?`,
		`DELETE FROM email_command_confirmations WHERE expires_at <= ?`,
	); err != nil {
		return err
	}
	_, err := s.execWriteServer(ctx, s.Bind(`DELETE FROM admin_sessions WHERE expires_at <= ?`), now)
	return err
}

func (s *Store) CleanupExpiredSessions(ctx context.Context, now time.Time) error {
	return s.CleanupExpiredSessionsWithIdle(ctx, now, 24*time.Hour, 24*time.Hour)
}

func (s *Store) CleanupExpiredSessionsWithIdle(ctx context.Context, now time.Time, adminIdle, userIdle time.Duration) error {
	if adminIdle <= 0 || userIdle <= 0 {
		return errors.New("session idle timeouts must be positive")
	}
	if err := s.cleanupAuthRecords(ctx, now,
		`DELETE FROM user_sessions WHERE expires_at <= ?`,
	); err != nil {
		return err
	}
	if _, err := s.execWriteUsers(ctx, s.Bind(`DELETE FROM user_sessions WHERE last_active_at <= ?`), now.Add(-userIdle)); err != nil {
		return fmt.Errorf("clean up inactive user sessions: %w", err)
	}
	if _, err := s.execWriteServer(ctx, s.Bind(`DELETE FROM admin_sessions WHERE expires_at <= ? OR last_active_at <= ?`), now, now.Add(-adminIdle)); err != nil {
		return fmt.Errorf("clean up inactive administrator sessions: %w", err)
	}
	return nil
}

func (s *Store) CleanupExpiredTokens(ctx context.Context, now time.Time) error {
	return s.cleanupAuthRecords(ctx, now,
		`DELETE FROM user_invites WHERE expires_at <= ? OR (max_uses > 0 AND use_count >= max_uses)`,
		`DELETE FROM user_email_verifications WHERE expires_at <= ? OR verified_at IS NOT NULL`,
		`DELETE FROM user_password_resets WHERE expires_at <= ? OR used_at IS NOT NULL`,
		`DELETE FROM tokens WHERE expires_at IS NOT NULL AND expires_at <= ?`,
		`DELETE FROM org_invites WHERE expires_at <= ? OR accepted_at IS NOT NULL`,
		`DELETE FROM org_creation_invites WHERE expires_at <= ? OR accepted_at IS NOT NULL`,
		`DELETE FROM subscription_confirmations WHERE expires_at <= ?`,
		`DELETE FROM email_command_confirmations WHERE expires_at <= ?`,
	)
}

func (s *Store) cleanupAuthRecords(ctx context.Context, now time.Time, statements ...string) error {
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin user auth cleanup: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, s.Bind(statement), now); err != nil {
			return fmt.Errorf("clean up user authentication records: %w", err)
		}
	}
	return tx.Commit()
}

func (s *Store) UserPrivacySettings(ctx context.Context, userID string) (UserPrivacySettings, error) {
	var settings UserPrivacySettings
	var orgVisibility, showEmail, showActivity, showOrgs, searchable int
	if err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT visibility, org_visibility FROM users WHERE id = ?`), userID).Scan(&settings.Visibility, &orgVisibility); err != nil {
		return UserPrivacySettings{}, err
	}
	if _, err := s.execWriteUsers(ctx, s.Bind(`INSERT INTO user_preferences (user_id) VALUES (?) ON CONFLICT (user_id) DO NOTHING`), userID); err != nil {
		return UserPrivacySettings{}, fmt.Errorf("initialize user preferences: %w", err)
	}
	query := s.Bind(`SELECT show_email, show_activity, show_orgs, searchable FROM user_preferences WHERE user_id = ?`)
	if err := s.usersRead().QueryRowContext(ctx, query, userID).Scan(&showEmail, &showActivity, &showOrgs, &searchable); err != nil {
		return UserPrivacySettings{}, fmt.Errorf("read user privacy settings: %w", err)
	}
	settings.OrgVisibility = orgVisibility != 0
	settings.ShowEmail = showEmail != 0
	settings.ShowActivity = showActivity != 0
	settings.ShowOrgs = showOrgs != 0
	settings.Searchable = searchable != 0
	return settings, nil
}

func (s *Store) UpdateUserPrivacySettings(ctx context.Context, userID string, settings UserPrivacySettings) error {
	if settings.Visibility != "public" && settings.Visibility != "private" {
		return errors.New("profile visibility must be public or private")
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin privacy settings update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, s.Bind(`UPDATE users SET visibility = ?, org_visibility = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`), settings.Visibility, boolInt(settings.OrgVisibility), userID)
	if err != nil {
		return fmt.Errorf("update user visibility: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check user visibility update: %w", err)
	}
	if changed == 0 {
		return sql.ErrNoRows
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO user_preferences (user_id) VALUES (?) ON CONFLICT (user_id) DO NOTHING`), userID); err != nil {
		return fmt.Errorf("initialize user preferences: %w", err)
	}
	_, err = tx.ExecContext(ctx, s.Bind(`UPDATE user_preferences SET show_email = ?, show_activity = ?, show_orgs = ?, searchable = ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?`), boolInt(settings.ShowEmail), boolInt(settings.ShowActivity), boolInt(settings.ShowOrgs), boolInt(settings.Searchable), userID)
	if err != nil {
		return fmt.Errorf("update user privacy preferences: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit user privacy settings: %w", err)
	}
	return nil
}

func requireOneRow(result sql.Result) error {
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}
