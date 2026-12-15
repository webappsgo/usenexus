package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

type UserDataTable struct {
	Name    string
	Columns []string
}

func (s *Store) OwnersShareTransaction() bool {
	return s != nil && s.serverWriteDB != nil && s.serverWriteDB == s.usersWriteDB
}

func (s *Store) UserDataTables(ctx context.Context, owner DatabaseOwner) ([]UserDataTable, error) {
	if owner != UsersOwner && owner != ServerOwner {
		return nil, errors.New("invalid database owner")
	}
	tables := make(map[string][]string)
	err := s.Read(ctx, owner, func(ctx context.Context, db ReadOnlyDatabase) error {
		if s.driver == "sqlite" || s.driver == "libsql" {
			rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
			if err != nil {
				return err
			}
			var names []string
			for rows.Next() {
				var name string
				if err := rows.Scan(&name); err != nil {
					_ = rows.Close()
					return err
				}
				if validUserDataIdentifier(name) {
					names = append(names, name)
				}
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
			for _, name := range names {
				columns, err := db.QueryContext(ctx, `PRAGMA table_info("`+name+`")`)
				if err != nil {
					return err
				}
				for columns.Next() {
					var cid, notNull, primaryKey int
					var column, dataType string
					var defaultValue any
					if err := columns.Scan(&cid, &column, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
						_ = columns.Close()
						return err
					}
					tables[name] = append(tables[name], column)
				}
				if err := columns.Err(); err != nil {
					_ = columns.Close()
					return err
				}
				if err := columns.Close(); err != nil {
					return err
				}
			}
			return nil
		}
		query := `SELECT c.table_name, c.column_name FROM information_schema.columns c JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name WHERE c.table_schema = current_schema() AND t.table_type = 'BASE TABLE' ORDER BY c.table_name, c.ordinal_position`
		switch s.driver {
		case "mysql":
			query = `SELECT c.table_name, c.column_name FROM information_schema.columns c JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name WHERE c.table_schema = DATABASE() AND t.table_type = 'BASE TABLE' ORDER BY c.table_name, c.ordinal_position`
		case "sqlserver":
			query = `SELECT c.table_name, c.column_name FROM information_schema.columns c JOIN information_schema.tables t ON t.table_schema = c.table_schema AND t.table_name = c.table_name WHERE c.table_schema = SCHEMA_NAME() AND t.table_type = 'BASE TABLE' ORDER BY c.table_name, c.ordinal_position`
		}
		rows, err := db.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var table, column string
			if err := rows.Scan(&table, &column); err != nil {
				return err
			}
			if validUserDataIdentifier(table) {
				tables[table] = append(tables[table], column)
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	result := make([]UserDataTable, 0, len(tables))
	for name, columns := range tables {
		result = append(result, UserDataTable{Name: name, Columns: columns})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, nil
}

func UserDataOwnershipFilter(table UserDataTable) (string, bool) {
	columns := make(map[string]struct{}, len(table.Columns))
	for _, column := range table.Columns {
		columns[strings.ToLower(column)] = struct{}{}
	}
	has := func(column string) bool {
		_, ok := columns[column]
		return ok
	}
	switch {
	case has("user_id") && has("user_type"):
		return `user_type = 'user' AND user_id = ?`, true
	case has("user_id"):
		return `user_id = ?`, true
	case has("owner_type") && has("owner_id"):
		return `owner_type = 'user' AND owner_id = ?`, true
	case has("account_type") && has("account_id"):
		return `account_type = 'user' AND account_id = ?`, true
	case has("author_user_id"):
		return `author_user_id = ?`, true
	default:
		return "", false
	}
}

func (s *Store) HasUserOwnedRows(ctx context.Context, owner DatabaseOwner, userID string) (bool, error) {
	tables, err := s.UserDataTables(ctx, owner)
	if err != nil {
		return false, err
	}
	found := false
	err = s.Read(ctx, owner, func(ctx context.Context, db ReadOnlyDatabase) error {
		for _, table := range tables {
			filter, ok := UserDataOwnershipFilter(table)
			if !ok {
				continue
			}
			var count int
			query := s.Bind(`SELECT COUNT(*) FROM ` + table.Name + ` WHERE ` + filter)
			if err := db.QueryRowContext(ctx, query, userID).Scan(&count); err != nil {
				return err
			}
			if count > 0 {
				found = true
				return nil
			}
		}
		return nil
	})
	return found, err
}

func validUserDataIdentifier(value string) bool {
	if value == "" || strings.HasPrefix(value, "sqlite_") {
		return false
	}
	for index, r := range value {
		if r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || index > 0 && r >= '0' && r <= '9' {
			continue
		}
		return false
	}
	return true
}

// UserDataRequest records lifecycle metadata only; export content lives in an encrypted file.
type UserDataRequest struct {
	ID             string
	UserID         string
	Kind           string
	State          string
	ErrorCode      string
	FilePath       string
	FileSize       int64
	CapabilityHash string
	CreatedAt      time.Time
	UpdatedAt      time.Time
	ReadyAt        sql.NullTime
	TerminalAt     sql.NullTime
	CooldownUntil  sql.NullTime
	CapabilityEnds sql.NullTime
	Attempts       int
	ClaimedAt      sql.NullTime
	ClaimedBy      string
	NextAttemptAt  sql.NullTime
}

// EnsureUserDataRequestSchema creates the lifecycle tables on existing installations.
func (s *Store) EnsureUserDataRequestSchema(ctx context.Context) error {
	if err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		statements := []string{
			`CREATE TABLE IF NOT EXISTS user_data_requests (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, kind TEXT NOT NULL, state TEXT NOT NULL, error_code TEXT NOT NULL DEFAULT '', file_path TEXT NOT NULL DEFAULT '', file_size BIGINT NOT NULL DEFAULT 0, capability_hash TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL, ready_at TIMESTAMP, terminal_at TIMESTAMP, cooldown_until TIMESTAMP, capability_ends TIMESTAMP, attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at TIMESTAMP, claimed_at TIMESTAMP, claimed_by TEXT NOT NULL DEFAULT '')`,
			`CREATE INDEX IF NOT EXISTS idx_user_data_requests_owner ON user_data_requests(user_id, created_at)`,
			`CREATE INDEX IF NOT EXISTS idx_user_data_requests_state ON user_data_requests(kind, state, created_at)`,
			`CREATE TABLE IF NOT EXISTS user_reauth_proofs (user_id TEXT NOT NULL, session_fingerprint TEXT NOT NULL, expires_at TIMESTAMP NOT NULL, PRIMARY KEY(user_id, session_fingerprint))`,
			`CREATE TABLE IF NOT EXISTS user_reauth_challenges (id_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, session_fingerprint TEXT NOT NULL, origin TEXT NOT NULL, rp_id TEXT NOT NULL, session_data BLOB NOT NULL, expires_at TIMESTAMP NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS user_moderation_deletions (user_id TEXT PRIMARY KEY, requested_by TEXT NOT NULL, reason TEXT NOT NULL, requested_at TIMESTAMP NOT NULL, purge_after TIMESTAMP NOT NULL)`,
			`CREATE TABLE IF NOT EXISTS user_activity (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, event_type TEXT NOT NULL, occurred_at TIMESTAMP NOT NULL, result TEXT NOT NULL DEFAULT '')`,
			`CREATE INDEX IF NOT EXISTS idx_user_activity_user_type_time ON user_activity(user_id, event_type, occurred_at)`,
		}
		for _, statement := range statements {
			if _, err := tx.ExecContext(ctx, s.Bind(statement)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	for _, column := range []struct {
		name       string
		definition string
	}{
		{name: "attempts", definition: `INTEGER NOT NULL DEFAULT 0`},
		{name: "next_attempt_at", definition: `TIMESTAMP`},
		{name: "claimed_at", definition: `TIMESTAMP`},
		{name: "claimed_by", definition: `TEXT NOT NULL DEFAULT ''`},
	} {
		exists, err := tableColumnExists(ctx, s.usersWriteDB, s.driver, "user_data_requests", column.name)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		if _, err := s.usersWriteDB.ExecContext(ctx, addColumnSQL(s.driver, "user_data_requests", column.name, column.definition)); err != nil && !isDuplicateColumnError(err) {
			return err
		}
	}
	return nil
}

func (s *Store) CreateUserDataRequest(ctx context.Context, request UserDataRequest) error {
	if err := s.EnsureUserDataRequestSchema(ctx); err != nil {
		return err
	}
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		if request.Kind == "export" || request.Kind == "delete" {
			var existing UserDataRequest
			err := tx.QueryRowContext(ctx, s.Bind(`SELECT id, user_id, kind, state, error_code, file_path, file_size, capability_hash, created_at, updated_at, ready_at, terminal_at, cooldown_until, capability_ends FROM user_data_requests WHERE user_id = ? AND kind = ? AND state IN ('queued', 'processing') ORDER BY created_at DESC LIMIT 1`), request.UserID, request.Kind).Scan(&existing.ID, &existing.UserID, &existing.Kind, &existing.State, &existing.ErrorCode, &existing.FilePath, &existing.FileSize, &existing.CapabilityHash, &existing.CreatedAt, &existing.UpdatedAt, &existing.ReadyAt, &existing.TerminalAt, &existing.CooldownUntil, &existing.CapabilityEnds)
			if err == nil {
				return ErrUserDataRequestActive
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO user_data_requests (id, user_id, kind, state, capability_hash, created_at, updated_at, cooldown_until) VALUES (?, ?, ?, 'queued', ?, ?, ?, ?)`), request.ID, request.UserID, request.Kind, request.CapabilityHash, request.CreatedAt, request.UpdatedAt, request.CooldownUntil)
		return err
	})
}

var ErrUserDataRequestActive = errors.New("active data request already exists")

func (s *Store) UserDataRequest(ctx context.Context, requestID, userID string) (UserDataRequest, error) {
	if err := s.EnsureUserDataRequestSchema(ctx); err != nil {
		return UserDataRequest{}, err
	}
	var request UserDataRequest
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT id, user_id, kind, state, error_code, file_path, file_size, capability_hash, created_at, updated_at, ready_at, terminal_at, cooldown_until, capability_ends, attempts, claimed_at, claimed_by, next_attempt_at FROM user_data_requests WHERE id = ? AND user_id = ?`), requestID, userID).Scan(&request.ID, &request.UserID, &request.Kind, &request.State, &request.ErrorCode, &request.FilePath, &request.FileSize, &request.CapabilityHash, &request.CreatedAt, &request.UpdatedAt, &request.ReadyAt, &request.TerminalAt, &request.CooldownUntil, &request.CapabilityEnds, &request.Attempts, &request.ClaimedAt, &request.ClaimedBy, &request.NextAttemptAt)
	return request, err
}

func (s *Store) UserDataRequestByID(ctx context.Context, requestID string) (UserDataRequest, error) {
	if err := s.EnsureUserDataRequestSchema(ctx); err != nil {
		return UserDataRequest{}, err
	}
	var request UserDataRequest
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT id, user_id, kind, state, error_code, file_path, file_size, capability_hash, created_at, updated_at, ready_at, terminal_at, cooldown_until, capability_ends, attempts, claimed_at, claimed_by, next_attempt_at FROM user_data_requests WHERE id = ?`), requestID).Scan(&request.ID, &request.UserID, &request.Kind, &request.State, &request.ErrorCode, &request.FilePath, &request.FileSize, &request.CapabilityHash, &request.CreatedAt, &request.UpdatedAt, &request.ReadyAt, &request.TerminalAt, &request.CooldownUntil, &request.CapabilityEnds, &request.Attempts, &request.ClaimedAt, &request.ClaimedBy, &request.NextAttemptAt)
	return request, err
}

func (s *Store) ListUserDataRequests(ctx context.Context, userID string) ([]UserDataRequest, error) {
	if err := s.EnsureUserDataRequestSchema(ctx); err != nil {
		return nil, err
	}
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT id, user_id, kind, state, error_code, file_path, file_size, capability_hash, created_at, updated_at, ready_at, terminal_at, cooldown_until, capability_ends, attempts, claimed_at, claimed_by, next_attempt_at FROM user_data_requests WHERE user_id = ? ORDER BY created_at DESC`), userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var requests []UserDataRequest
	for rows.Next() {
		var request UserDataRequest
		if err := rows.Scan(&request.ID, &request.UserID, &request.Kind, &request.State, &request.ErrorCode, &request.FilePath, &request.FileSize, &request.CapabilityHash, &request.CreatedAt, &request.UpdatedAt, &request.ReadyAt, &request.TerminalAt, &request.CooldownUntil, &request.CapabilityEnds, &request.Attempts, &request.ClaimedAt, &request.ClaimedBy, &request.NextAttemptAt); err != nil {
			return nil, err
		}
		request.CapabilityHash = ""
		request.FilePath = ""
		requests = append(requests, request)
	}
	return requests, rows.Err()
}

// ClaimUserDataRequest atomically advances a queued request to processing.
func (s *Store) ClaimUserDataRequest(ctx context.Context, requestID, kind string, now time.Time) (UserDataRequest, error) {
	if err := s.EnsureUserDataRequestSchema(ctx); err != nil {
		return UserDataRequest{}, err
	}
	var request UserDataRequest
	claimedBy, err := os.Hostname()
	if err != nil || claimedBy == "" {
		claimedBy = "unknown"
	}
	claimedBy += ":" + strconv.Itoa(os.Getpid())
	err = s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		result, err := tx.ExecContext(ctx, s.Bind(`UPDATE user_data_requests SET state = 'processing', attempts = attempts + 1, claimed_at = ?, claimed_by = ?, next_attempt_at = NULL, updated_at = ? WHERE id = ? AND kind = ? AND state = 'queued' AND (cooldown_until IS NULL OR cooldown_until <= ?) AND (next_attempt_at IS NULL OR next_attempt_at <= ?)`), now, claimedBy, now, requestID, kind, now, now)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			if err != nil {
				return err
			}
			return sql.ErrNoRows
		}
		return tx.QueryRowContext(ctx, s.Bind(`SELECT id, user_id, kind, state, error_code, file_path, file_size, capability_hash, created_at, updated_at, ready_at, terminal_at, cooldown_until, capability_ends, attempts, claimed_at, claimed_by, next_attempt_at FROM user_data_requests WHERE id = ?`), requestID).Scan(&request.ID, &request.UserID, &request.Kind, &request.State, &request.ErrorCode, &request.FilePath, &request.FileSize, &request.CapabilityHash, &request.CreatedAt, &request.UpdatedAt, &request.ReadyAt, &request.TerminalAt, &request.CooldownUntil, &request.CapabilityEnds, &request.Attempts, &request.ClaimedAt, &request.ClaimedBy, &request.NextAttemptAt)
	})
	return request, err
}

func (s *Store) QueuedUserDataRequests(ctx context.Context, now time.Time, limit int) ([]UserDataRequest, error) {
	if err := s.EnsureUserDataRequestSchema(ctx); err != nil {
		return nil, err
	}
	if limit < 1 || limit > 100 {
		limit = 25
	}
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT id, user_id, kind, created_at, updated_at, cooldown_until FROM user_data_requests WHERE state = 'queued' AND (cooldown_until IS NULL OR cooldown_until <= ?) AND (next_attempt_at IS NULL OR next_attempt_at <= ?) ORDER BY created_at, id LIMIT ?`), now, now, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var requests []UserDataRequest
	for rows.Next() {
		var request UserDataRequest
		if err := rows.Scan(&request.ID, &request.UserID, &request.Kind, &request.CreatedAt, &request.UpdatedAt, &request.CooldownUntil); err != nil {
			return nil, err
		}
		requests = append(requests, request)
	}
	return requests, rows.Err()
}

// RecoverAbandonedUserDataRequests requeues crashed-worker claims and returns terminal failures.
func (s *Store) RecoverAbandonedUserDataRequests(ctx context.Context, now time.Time) ([]UserDataRequest, error) {
	if err := s.EnsureUserDataRequestSchema(ctx); err != nil {
		return nil, err
	}
	cutoff := now.Add(-15 * time.Minute)
	var failed []UserDataRequest
	err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		rows, err := tx.QueryContext(ctx, s.Bind(`SELECT id, user_id, kind FROM user_data_requests WHERE state = 'processing' AND attempts >= 3 AND COALESCE(claimed_at, updated_at) <= ?`), cutoff)
		if err != nil {
			return err
		}
		for rows.Next() {
			var request UserDataRequest
			if err := rows.Scan(&request.ID, &request.UserID, &request.Kind); err != nil {
				if closeErr := rows.Close(); closeErr != nil {
					return fmt.Errorf("close abandoned user data requests: %w", closeErr)
				}
				return err
			}
			failed = append(failed, request)
		}
		if err := rows.Err(); err != nil {
			if closeErr := rows.Close(); closeErr != nil {
				return fmt.Errorf("close abandoned user data requests: %w", closeErr)
			}
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE user_data_requests SET state = 'failed', error_code = 'worker_lost', terminal_at = ?, capability_ends = CASE WHEN kind = 'delete' THEN ? ELSE capability_ends END, claimed_at = NULL, claimed_by = '', updated_at = ? WHERE state = 'processing' AND attempts >= 3 AND COALESCE(claimed_at, updated_at) <= ?`), now, now.Add(30*24*time.Hour), now, cutoff); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.Bind(`UPDATE user_data_requests SET state = 'queued', error_code = 'worker_lost', next_attempt_at = ?, claimed_at = NULL, claimed_by = '', updated_at = ? WHERE state = 'processing' AND attempts < 3 AND COALESCE(claimed_at, updated_at) <= ?`), now, now, cutoff)
		return err
	})
	return failed, err
}

// RetryUserDataRequest applies bounded exponential backoff or makes the failure terminal.
func (s *Store) RetryUserDataRequest(ctx context.Context, requestID, errorCode string, now time.Time, permanent bool) error {
	if err := s.EnsureUserDataRequestSchema(ctx); err != nil {
		return err
	}
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		var attempts int
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT attempts FROM user_data_requests WHERE id = ? AND state = 'processing'`), requestID).Scan(&attempts); err != nil {
			return err
		}
		nextDelay := time.Minute * time.Duration(1<<min(attempts-1, 10))
		if nextDelay > time.Hour {
			nextDelay = time.Hour
		}
		nextAttempt := now.Add(nextDelay)
		if permanent || attempts >= 3 {
			_, err := tx.ExecContext(ctx, s.Bind(`UPDATE user_data_requests SET state = 'failed', error_code = ?, next_attempt_at = NULL, claimed_at = NULL, claimed_by = '', terminal_at = ?, updated_at = ?, capability_ends = CASE WHEN kind = 'delete' THEN ? ELSE capability_ends END WHERE id = ? AND state = 'processing'`), errorCode, now, now, now.Add(30*24*time.Hour), requestID)
			return err
		}
		_, err := tx.ExecContext(ctx, s.Bind(`UPDATE user_data_requests SET state = 'queued', error_code = ?, next_attempt_at = ?, claimed_at = NULL, claimed_by = '', updated_at = ? WHERE id = ? AND state = 'processing'`), errorCode, nextAttempt, now, requestID)
		return err
	})
}

func (s *Store) CompleteUserDataDeletion(ctx context.Context, requestID, userID string, now time.Time) error {
	if err := s.EnsureUserDataRequestSchema(ctx); err != nil {
		return err
	}
	if !s.OwnersShareTransaction() {
		hasUserOwnedRows, err := s.HasUserOwnedRows(ctx, ServerOwner, userID)
		if err != nil {
			return err
		}
		if hasUserOwnedRows {
			return ErrUserDataDeletionRequiresSharedDatabase
		}
	}
	userTables, err := s.UserDataTables(ctx, UsersOwner)
	if err != nil {
		return err
	}
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		var state string
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT state FROM user_data_requests WHERE id = ? AND user_id = ? AND kind = 'delete'`), requestID, userID).Scan(&state); err != nil {
			return err
		}
		if state != "processing" {
			return sql.ErrNoRows
		}
		var ownsOrganization int
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM organizations WHERE owner_id = ?`), userID).Scan(&ownsOrganization); err != nil {
			return err
		}
		if ownsOrganization != 0 {
			return ErrUserDataDeletionOwnershipTransferRequired
		}
		if s.OwnersShareTransaction() {
			for _, query := range []string{
				`DELETE FROM group_articles WHERE message_id IN (SELECT message_id FROM articles WHERE author_user_id = ?)`,
				`DELETE FROM moderation_queue WHERE message_id IN (SELECT message_id FROM articles WHERE author_user_id = ?)`,
				`DELETE FROM article_delivery_fanout WHERE message_id IN (SELECT message_id FROM articles WHERE author_user_id = ?)`,
				`DELETE FROM articles WHERE author_user_id = ?`,
			} {
				if _, err := tx.ExecContext(ctx, s.Bind(query), userID); err != nil {
					return err
				}
			}
		}
		statements := []struct {
			query string
			args  []any
		}{
			{`DELETE FROM custom_domain_audit WHERE domain_id IN (SELECT id FROM custom_domains WHERE owner_type = 'user' AND owner_id = ?)`, []any{userID}},
			{`DELETE FROM subscription_confirmations WHERE subscription_id IN (SELECT id FROM subscriptions WHERE user_id = ?)`, []any{userID}},
			{`DELETE FROM custom_domains WHERE owner_type = 'user' AND owner_id = ?`, []any{userID}},
			{`DELETE FROM user_reauth_challenges WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM user_activity WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM user_moderation_deletions WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM user_reauth_proofs WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM user_recovery_keys WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM user_totp_secrets WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM user_sessions WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM user_invites WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM user_email_verifications WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM user_password_resets WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM push_subscriptions WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM user_preferences WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM user_notifications WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM user_consents WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM org_members WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM org_invites WHERE created_by = ?`, []any{userID}},
			{`DELETE FROM org_creation_invites WHERE created_by = ?`, []any{userID}},
			{`DELETE FROM subscriptions WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM email_command_confirmations WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM outbound_deliveries WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM digest_queue WHERE user_id = ?`, []any{userID}},
			{`DELETE FROM moderators WHERE user_id = ?`, []any{userID}},
			{`UPDATE moderators SET granted_by = '' WHERE granted_by = ?`, []any{userID}},
			{`DELETE FROM passkeys WHERE owner_id = ?`, []any{userID}},
			{`DELETE FROM tokens WHERE owner_type = 'user' AND owner_id = ?`, []any{userID}},
			{`DELETE FROM name_registry WHERE owner_type = 'user' AND owner_id = ?`, []any{userID}},
			{`DELETE FROM user_data_requests WHERE user_id = ? AND id <> ?`, []any{userID, requestID}},
		}
		for _, statement := range statements {
			if _, err := tx.ExecContext(ctx, s.Bind(statement.query), statement.args...); err != nil {
				return err
			}
		}
		for _, table := range userTables {
			baseName := strings.TrimPrefix(strings.ToLower(table.Name), "usr_")
			if baseName == "users" || baseName == "user_data_requests" {
				continue
			}
			filter, ok := UserDataOwnershipFilter(table)
			if !ok {
				continue
			}
			query := s.Bind(`DELETE FROM ` + table.Name + ` WHERE ` + filter)
			if _, err := tx.ExecContext(ctx, query, userID); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM users WHERE id = ?`), userID); err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, s.Bind(`UPDATE user_data_requests SET state = 'completed', error_code = '', file_path = '', file_size = 0, claimed_at = NULL, claimed_by = '', terminal_at = ?, updated_at = ?, capability_ends = ? WHERE id = ? AND user_id = ? AND state = 'processing'`), now, now, now.Add(30*24*time.Hour), requestID, userID)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return sql.ErrNoRows
		}
		return nil
	})
}

func (s *Store) UserDataExportFiles(ctx context.Context, userID string) ([]string, error) {
	if err := s.EnsureUserDataRequestSchema(ctx); err != nil {
		return nil, err
	}
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT file_path FROM user_data_requests WHERE user_id = ? AND kind = 'export' AND file_path <> ''`), userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var paths []string
	for rows.Next() {
		var path string
		if err := rows.Scan(&path); err != nil {
			return nil, err
		}
		paths = append(paths, path)
	}
	return paths, rows.Err()
}

var ErrUserDataDeletionOwnershipTransferRequired = errors.New("organization ownership transfer is required")
var ErrUserDataDeletionRequiresSharedDatabase = errors.New("user-owned records span databases without a coordinated transaction")

func (s *Store) FinishUserDataRequest(ctx context.Context, requestID, state, errorCode, filePath string, size int64, now time.Time) error {
	if state != "ready" && state != "failed" && state != "completed" {
		return errors.New("invalid terminal data request state")
	}
	if err := s.EnsureUserDataRequestSchema(ctx); err != nil {
		return err
	}
	readyAt := any(nil)
	if state == "ready" {
		readyAt = now
	}
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`UPDATE user_data_requests SET state = ?, error_code = ?, file_path = ?, file_size = ?, ready_at = CASE WHEN ? = 'ready' THEN ? ELSE ready_at END, terminal_at = CASE WHEN ? = 'ready' THEN NULL ELSE ? END, claimed_at = NULL, claimed_by = '', updated_at = ?, capability_ends = CASE WHEN kind = 'delete' AND ? <> 'ready' THEN ? ELSE capability_ends END WHERE id = ? AND state = 'processing'`), state, errorCode, filePath, size, state, readyAt, state, now, now, state, now.Add(30*24*time.Hour), requestID)
		return err
	})
}

// CleanupUserDataRequests expires ready exports and removes old terminal metadata.
func (s *Store) CleanupUserDataRequests(ctx context.Context, now time.Time) ([]string, error) {
	if err := s.EnsureUserDataRequestSchema(ctx); err != nil {
		return nil, err
	}
	var paths []string
	err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		rows, err := tx.QueryContext(ctx, s.Bind(`SELECT id FROM user_data_requests WHERE kind = 'export' AND state = 'ready' AND ready_at <= ?`), now.Add(-7*24*time.Hour))
		if err != nil {
			return err
		}
		var expired []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			expired = append(expired, id)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, id := range expired {
			if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE user_data_requests SET state = 'expired', file_size = 0, terminal_at = ?, updated_at = ? WHERE id = ? AND state = 'ready'`), now, now, id); err != nil {
				return err
			}
		}
		rows, err = tx.QueryContext(ctx, s.Bind(`SELECT file_path FROM user_data_requests WHERE state = 'expired' AND file_path <> ''`))
		if err != nil {
			return err
		}
		for rows.Next() {
			var path string
			if err := rows.Scan(&path); err != nil {
				_ = rows.Close()
				return err
			}
			paths = append(paths, path)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.Bind(`DELETE FROM user_data_requests WHERE terminal_at IS NOT NULL AND terminal_at <= ? AND file_path = ''`), now.Add(-30*24*time.Hour))
		return err
	})
	return paths, err
}

// ClearExpiredUserDataExportPath forgets a file only after cleanup removes it.
func (s *Store) ClearExpiredUserDataExportPath(ctx context.Context, filePath string) error {
	if err := s.EnsureUserDataRequestSchema(ctx); err != nil {
		return err
	}
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`UPDATE user_data_requests SET file_path = '', updated_at = ? WHERE state = 'expired' AND file_path = ?`), time.Now().UTC(), filePath)
		return err
	})
}

func (s *Store) CancelUserDataDeletion(ctx context.Context, requestID, userID string, now time.Time) error {
	if err := s.EnsureUserDataRequestSchema(ctx); err != nil {
		return err
	}
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		result, err := tx.ExecContext(ctx, s.Bind(`UPDATE user_data_requests SET state = 'cancelled', terminal_at = ?, updated_at = ?, capability_hash = '', capability_ends = ? WHERE id = ? AND user_id = ? AND kind = 'delete' AND state = 'queued'`), now, now, now.Add(30*24*time.Hour), requestID, userID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return sql.ErrNoRows
		}
		return nil
	})
}

func (s *Store) ConsumeUserDataStatusCapability(ctx context.Context, requestID, capabilityHash string, now time.Time) (UserDataRequest, error) {
	if err := s.EnsureUserDataRequestSchema(ctx); err != nil {
		return UserDataRequest{}, err
	}
	var request UserDataRequest
	err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT id, user_id, kind, state, error_code, file_path, file_size, capability_hash, created_at, updated_at, ready_at, terminal_at, cooldown_until, capability_ends FROM user_data_requests WHERE id = ?`), requestID).Scan(&request.ID, &request.UserID, &request.Kind, &request.State, &request.ErrorCode, &request.FilePath, &request.FileSize, &request.CapabilityHash, &request.CreatedAt, &request.UpdatedAt, &request.ReadyAt, &request.TerminalAt, &request.CooldownUntil, &request.CapabilityEnds); err != nil {
			return err
		}
		if request.Kind != "delete" || (request.State != "completed" && request.State != "failed" && request.State != "cancelled") || !request.CapabilityEnds.Valid || !request.CapabilityEnds.Time.After(now) || len(request.CapabilityHash) != len(capabilityHash) || subtle.ConstantTimeCompare([]byte(request.CapabilityHash), []byte(capabilityHash)) != 1 {
			return sql.ErrNoRows
		}
		result, err := tx.ExecContext(ctx, s.Bind(`UPDATE user_data_requests SET capability_hash = '', updated_at = ? WHERE id = ? AND capability_hash = ?`), now, requestID, request.CapabilityHash)
		if err != nil {
			return err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if rows != 1 {
			return sql.ErrNoRows
		}
		return nil
	})
	request.CapabilityHash = ""
	request.FilePath = ""
	return request, err
}

func (s *Store) SaveUserReauthProof(ctx context.Context, userID, fingerprint string, expiry time.Time) error {
	if err := s.EnsureUserDataRequestSchema(ctx); err != nil {
		return err
	}
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_reauth_proofs WHERE user_id = ? AND session_fingerprint = ?`), userID, fingerprint)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.Bind(`INSERT INTO user_reauth_proofs (user_id, session_fingerprint, expires_at) VALUES (?, ?, ?)`), userID, fingerprint, expiry)
		return err
	})
}

func (s *Store) OwnsOrganization(ctx context.Context, userID string) (bool, error) {
	var count int
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT COUNT(*) FROM organizations WHERE owner_id = ?`), userID).Scan(&count)
	return count > 0, err
}

func (s *Store) ConsumeUserReauthProof(ctx context.Context, userID, fingerprint string, now time.Time) (bool, error) {
	if err := s.EnsureUserDataRequestSchema(ctx); err != nil {
		return false, err
	}
	consumed := false
	err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		result, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM user_reauth_proofs WHERE user_id = ? AND session_fingerprint = ? AND expires_at > ?`), userID, fingerprint, now)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		consumed = count == 1
		return err
	})
	return consumed, err
}
