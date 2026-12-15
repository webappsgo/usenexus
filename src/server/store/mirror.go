package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type mirroredWriteTx struct {
	store        *Store
	remote       *sql.Tx
	mirror       *sql.Tx
	journalStart int64
	remoteErr    error
	mirrorErr    error
}

// MirrorEvent describes a database fallback, replay conflict, or recovery transition.
type MirrorEvent struct {
	Type            string
	Error           string
	Table           string
	RowKey          string
	LocalUpdatedAt  string
	RemoteUpdatedAt string
	Conflicts       int64
}

var ErrDatabaseSync = errors.New("database mirror synchronization is in progress")

func (tx *mirroredWriteTx) Exec(query string, args ...any) (sql.Result, error) {
	return tx.ExecContext(context.Background(), query, args...)
}

func (tx *mirroredWriteTx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if tx.remoteErr != nil && tx.mirror != nil {
		return tx.mirror.ExecContext(ctx, query, args...)
	}
	result, err := tx.remote.ExecContext(ctx, query, args...)
	if err != nil {
		if tx.useMirrorAfterConnectionError(err) {
			return tx.mirror.ExecContext(ctx, query, args...)
		}
		return result, err
	}
	if tx.mirror != nil && tx.mirrorErr == nil {
		if _, mirrorErr := tx.mirror.ExecContext(ctx, query, args...); mirrorErr != nil {
			tx.mirrorErr = mirrorErr
		}
	}
	return result, nil
}

func (tx *mirroredWriteTx) Prepare(query string) (*sql.Stmt, error) {
	return tx.PrepareContext(context.Background(), query)
}

func (tx *mirroredWriteTx) PrepareContext(ctx context.Context, query string) (*sql.Stmt, error) {
	if tx.mirror != nil {
		tx.mirrorErr = errors.New("prepared statements are not mirrored")
	}
	return tx.remote.PrepareContext(ctx, query)
}

func (tx *mirroredWriteTx) Query(query string, args ...any) (*sql.Rows, error) {
	return tx.QueryContext(context.Background(), query, args...)
}

func (tx *mirroredWriteTx) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if tx.remoteErr != nil && tx.mirror != nil {
		return tx.mirror.QueryContext(ctx, query, args...)
	}
	rows, err := tx.remote.QueryContext(ctx, query, args...)
	if err != nil && tx.useMirrorAfterConnectionError(err) {
		return tx.mirror.QueryContext(ctx, query, args...)
	}
	if err == nil && tx.mirror != nil && tx.mirrorErr == nil && isWriteQuery(query) {
		if mirrorErr := drainMirrorQuery(ctx, tx.mirror, query, args...); mirrorErr != nil {
			tx.mirrorErr = mirrorErr
		}
	}
	return rows, err
}

func (tx *mirroredWriteTx) QueryRow(query string, args ...any) *sql.Row {
	return tx.QueryRowContext(context.Background(), query, args...)
}

func (tx *mirroredWriteTx) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	if tx.remoteErr != nil && tx.mirror != nil {
		return tx.mirror.QueryRowContext(ctx, query, args...)
	}
	row := tx.remote.QueryRowContext(ctx, query, args...)
	if tx.mirror != nil && tx.mirrorErr == nil && isWriteQuery(query) {
		if mirrorErr := drainMirrorQuery(ctx, tx.mirror, query, args...); mirrorErr != nil {
			tx.mirrorErr = mirrorErr
		}
	}
	return row
}

func (tx *mirroredWriteTx) useMirrorAfterConnectionError(err error) bool {
	if tx == nil || tx.store == nil || tx.mirror == nil || !isDatabaseConnectionError(err) {
		return false
	}
	tx.remoteErr = err
	tx.store.setDegradedWithError(err)
	return true
}

func (tx *mirroredWriteTx) Commit() error {
	if tx.remoteErr != nil && tx.mirror != nil {
		_ = tx.remote.Rollback()
		return tx.mirror.Commit()
	}
	if err := tx.remote.Commit(); err != nil {
		if tx.store != nil && tx.mirror != nil && isDatabaseConnectionError(err) {
			tx.store.setDegradedWithError(err)
			_ = tx.remote.Rollback()
			if mirrorErr := tx.mirror.Commit(); mirrorErr != nil {
				tx.store.setMirrorDirty()
				return mirrorErr
			}
			return nil
		}
		if tx.mirror != nil {
			_ = tx.mirror.Rollback()
		}
		return err
	}
	if tx.mirror == nil {
		return nil
	}
	if tx.mirrorErr != nil {
		_ = tx.mirror.Rollback()
		if tx.store != nil {
			tx.store.setMirrorDirty()
		}
		return nil
	}
	if _, err := tx.mirror.ExecContext(context.Background(), `DELETE FROM mirror_journal WHERE seq>?`, tx.journalStart); err != nil {
		_ = tx.mirror.Rollback()
		if tx.store != nil {
			tx.store.setMirrorDirty()
		}
		return nil
	}
	if err := tx.mirror.Commit(); err != nil && tx.store != nil {
		tx.store.setMirrorDirty()
	}
	return nil
}

func (tx *mirroredWriteTx) Rollback() error {
	if tx == nil {
		return nil
	}
	remoteErr := tx.remote.Rollback()
	if tx.mirror != nil {
		mirrorErr := tx.mirror.Rollback()
		if remoteErr != nil {
			return remoteErr
		}
		return mirrorErr
	}
	return remoteErr
}

func (tx *mirroredWriteTx) Stmt(statement *sql.Stmt) *sql.Stmt {
	if tx.mirror != nil {
		tx.mirrorErr = errors.New("prepared statements are not mirrored")
	}
	return tx.remote.Stmt(statement)
}

func (tx *mirroredWriteTx) StmtContext(ctx context.Context, statement *sql.Stmt) *sql.Stmt {
	if tx.mirror != nil {
		tx.mirrorErr = errors.New("prepared statements are not mirrored")
	}
	return tx.remote.StmtContext(ctx, statement)
}

func isWriteQuery(query string) bool {
	query = strings.TrimSpace(query)
	for strings.HasPrefix(query, "--") {
		if index := strings.IndexByte(query, '\n'); index >= 0 {
			query = strings.TrimSpace(query[index+1:])
		} else {
			return false
		}
	}
	upper := strings.ToUpper(query)
	return strings.HasPrefix(upper, "INSERT ") || strings.HasPrefix(upper, "UPDATE ") || strings.HasPrefix(upper, "DELETE ") || strings.HasPrefix(upper, "REPLACE ") || strings.HasPrefix(upper, "MERGE ")
}

func drainMirrorQuery(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	columns, err := rows.Columns()
	if err != nil {
		return err
	}
	values := make([]any, len(columns))
	pointers := make([]any, len(columns))
	for index := range values {
		pointers[index] = &values[index]
	}
	for rows.Next() {
		if err := rows.Scan(pointers...); err != nil {
			return err
		}
	}
	return rows.Err()
}

func isDatabaseConnectionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, sql.ErrConnDone) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var networkError net.Error
	if errors.As(err, &networkError) {
		return true
	}
	var stateError interface{ SQLState() string }
	if errors.As(err, &stateError) && strings.HasPrefix(stateError.SQLState(), "08") {
		return true
	}
	message := strings.ToLower(err.Error())
	for _, phrase := range []string{"connection refused", "connection reset", "broken pipe", "server closed the connection", "connection timed out", "network is unreachable", "no connection", "failed to connect", "dial tcp", "database is closed", "transport is closing"} {
		if strings.Contains(message, phrase) {
			return true
		}
	}
	return false
}

func (s *Store) writeToMirror(ctx context.Context, fn func(context.Context, WriteTx) error) error {
	if s == nil || s.mirrorDB == nil || !s.hasMirrorSnapshot() || s.isMirrorDirty() {
		return errors.New("remote database is unavailable and no completed SQLite mirror can serve the write")
	}
	tx, err := s.mirrorDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin degraded mirror write: %w", err)
	}
	if err := fn(ctx, tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit degraded mirror write: %w", err)
	}
	s.setDegraded(true)
	return nil
}

func (s *Store) hasMirrorSnapshot() bool {
	if s == nil || s.mirrorDB == nil {
		return false
	}
	s.mirrorStateMu.RLock()
	defer s.mirrorStateMu.RUnlock()
	return !s.mirrorLastSync.IsZero()
}

func (s *Store) isDegraded() bool {
	if s == nil {
		return false
	}
	s.mirrorStateMu.RLock()
	defer s.mirrorStateMu.RUnlock()
	return s.degraded
}

func (s *Store) setDegraded(value bool) {
	if s == nil {
		return
	}
	s.mirrorStateMu.Lock()
	changed := s.degraded != value
	s.degraded = value
	handler := s.mirrorEventHandler
	conflicts := s.mirrorConflicts
	failure := s.mirrorFailure
	eventType := "database.recovered"
	if value {
		eventType = "database.degraded"
	}
	event := MirrorEvent{Type: eventType, Error: failure, Conflicts: conflicts}
	if changed && handler == nil {
		s.pendingMirrorEvents = append(s.pendingMirrorEvents, event)
	}
	s.mirrorStateMu.Unlock()
	if changed && handler != nil {
		go handler(event)
	}
}

func (s *Store) setDegradedWithError(err error) {
	if s == nil {
		return
	}
	s.mirrorStateMu.Lock()
	if err != nil && (!s.degraded || s.mirrorFailure == "") {
		s.mirrorFailure = safeMirrorFailure(err)
	}
	s.mirrorStateMu.Unlock()
	s.setDegraded(true)
}

func safeMirrorFailure(err error) string {
	message := strings.ToLower(err.Error())
	for _, phrase := range []string{"connection refused", "connection reset", "broken pipe", "server closed the connection", "connection timed out", "network is unreachable", "no connection", "failed to connect", "dial tcp", "database is closed", "transport is closing"} {
		if strings.Contains(message, phrase) {
			return phrase
		}
	}
	return "remote database connection failed"
}

// SetMirrorEventHandler registers a callback for fallback, replay conflict, and recovery events.
func (s *Store) SetMirrorEventHandler(handler func(MirrorEvent)) {
	if s == nil {
		return
	}
	s.mirrorStateMu.Lock()
	s.mirrorEventHandler = handler
	degraded := s.degraded
	conflicts := s.mirrorConflicts
	failure := s.mirrorFailure
	pending := append([]MirrorEvent(nil), s.pendingMirrorEvents...)
	s.pendingMirrorEvents = nil
	s.mirrorStateMu.Unlock()
	if handler == nil {
		return
	}
	hasDegradedEvent := false
	for _, event := range pending {
		if event.Type == "database.degraded" {
			hasDegradedEvent = true
		}
		handler(event)
	}
	if degraded && !hasDegradedEvent {
		handler(MirrorEvent{Type: "database.degraded", Error: failure, Conflicts: conflicts})
	}
}

func (s *Store) reportMirrorEvent(event MirrorEvent) {
	if s == nil {
		return
	}
	s.mirrorStateMu.Lock()
	handler := s.mirrorEventHandler
	if handler == nil {
		s.pendingMirrorEvents = append(s.pendingMirrorEvents, event)
	}
	s.mirrorStateMu.Unlock()
	if handler != nil {
		handler(event)
	}
}

func (s *Store) isMirrorDirty() bool {
	if s == nil {
		return true
	}
	s.mirrorStateMu.RLock()
	defer s.mirrorStateMu.RUnlock()
	return s.mirrorDirty
}

func (s *Store) setMirrorDirty() {
	if s == nil {
		return
	}
	s.mirrorStateMu.Lock()
	s.mirrorDirty = true
	s.mirrorStateMu.Unlock()
}

func (s *Store) configureMirror(ctx context.Context, path string, syncEvery, maxAge time.Duration) error {
	if s == nil || s.driver == "sqlite" {
		return nil
	}
	if syncEvery <= 0 || maxAge <= 0 {
		return errors.New("database mirror sync interval and max age must be positive")
	}
	if path == "" {
		path = filepath.Join(s.dataDir, "db", "cache.db")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create database mirror directory: %w", err)
	}
	if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("secure database mirror directory: %w", err)
	}
	db, err := openDatabase(ctx, "sqlite", sqliteDataSource(path, true), &dbMetricObserver{})
	if err != nil {
		return fmt.Errorf("open SQLite database mirror: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := os.Chmod(path, 0600); err != nil {
		_ = db.Close()
		return fmt.Errorf("secure database mirror file: %w", err)
	}
	if err := ensureMirrorSchema(ctx, db, s.driver); err != nil {
		_ = db.Close()
		return err
	}
	s.mirrorDB = db
	s.mirrorPath = path
	s.mirrorSyncEvery = syncEvery
	s.mirrorMaxAge = maxAge
	var pending int64
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mirror_journal`).Scan(&pending); err != nil {
		_ = db.Close()
		s.mirrorDB = nil
		return fmt.Errorf("inspect pending mirror journal: %w", err)
	}
	hadPending := pending > 0
	if pending > 0 {
		if _, err := s.replayMirrorJournal(ctx); err != nil {
			_ = db.Close()
			s.mirrorDB = nil
			return err
		}
	}
	if err := s.syncMirror(ctx); err != nil {
		_ = db.Close()
		s.mirrorDB = nil
		return err
	}
	if hadPending {
		s.reportMirrorEvent(MirrorEvent{Type: "database.recovered", Conflicts: s.MirrorConflictCount()})
	}
	s.startMirrorSync()
	return nil
}

func (s *Store) openExistingMirror(ctx context.Context, path string, syncEvery, maxAge time.Duration) error {
	if path == "" {
		return errors.New("database mirror path is required")
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("inspect existing database mirror: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("existing database mirror path is not a regular file")
	}
	if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("secure existing database mirror directory: %w", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		return fmt.Errorf("secure existing database mirror file: %w", err)
	}
	db, err := openDatabase(ctx, "sqlite", sqliteDataSource(path, true), &dbMetricObserver{})
	if err != nil {
		return fmt.Errorf("open existing SQLite database mirror: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := ensureMirrorSchema(ctx, db, s.driver); err != nil {
		_ = db.Close()
		return err
	}
	for _, table := range mirrorTables() {
		var synced int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cache_meta WHERE table_name=?`, table).Scan(&synced); err != nil {
			_ = db.Close()
			return fmt.Errorf("inspect freshness for mirror table %s: %w", table, err)
		}
		if synced != 1 {
			_ = db.Close()
			return fmt.Errorf("existing SQLite mirror has no completed sync for %s", table)
		}
	}
	var oldest sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT MIN(synced_at) FROM cache_meta`).Scan(&oldest); err != nil || !oldest.Valid {
		_ = db.Close()
		return errors.New("existing SQLite mirror has no completed table sync")
	}
	lastSync, err := time.Parse(time.RFC3339Nano, oldest.String)
	if err != nil {
		_ = db.Close()
		return fmt.Errorf("existing SQLite mirror has invalid freshness metadata: %w", err)
	}
	s.mirrorDB = db
	s.mirrorPath = path
	s.mirrorSyncEvery = syncEvery
	s.mirrorMaxAge = maxAge
	s.mirrorStateMu.Lock()
	s.mirrorLastSync = lastSync
	s.degraded = true
	s.mirrorDirty = false
	s.mirrorStateMu.Unlock()
	s.startMirrorSync()
	return nil
}

func (s *Store) startMirrorSync() {
	s.mirrorStop = make(chan struct{})
	s.mirrorDone = make(chan struct{})
	go s.runMirrorSync()
}

func ensureMirrorSchema(ctx context.Context, db *sql.DB, remoteDriver string) error {
	seen := make(map[string]struct{})
	for index, statement := range schema {
		table := schemaTableName(statement)
		if table == "" || table == "rate_limits" {
			continue
		}
		_, serverOwned := serverOwnedTables[table]
		_, usersOwned := userOwnedTables[table]
		if !serverOwned && !usersOwned {
			continue
		}
		if _, done := seen[table]; done && strings.Contains(strings.ToUpper(statement), "CREATE TABLE") {
			continue
		}
		remoteTable := mirrorTableName(remoteDriver, table)
		statement = rewriteSQLIdentifiers(statement, func(identifier string) string {
			if strings.EqualFold(identifier, table) {
				return remoteTable
			}
			if userOwnedTable(identifier) || serverOwnedTable(identifier) {
				return mirrorTableName(remoteDriver, identifier)
			}
			return identifier
		})
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("initialize database mirror schema statement %d: %w", index+1, err)
		}
		if strings.Contains(strings.ToUpper(statement), "CREATE TABLE") {
			seen[table] = struct{}{}
		}
	}
	auditTable := mirrorTableName(remoteDriver, "audit_log")
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS "`+auditTable+`" (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id TEXT NOT NULL DEFAULT '', event TEXT NOT NULL, resource_type TEXT NOT NULL DEFAULT '', resource_id TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		return fmt.Errorf("initialize database mirror audit table: %w", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_audit_log_created ON "`+auditTable+`"(created_at)`); err != nil {
		return fmt.Errorf("initialize database mirror audit index: %w", err)
	}
	_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS cache_meta (table_name TEXT PRIMARY KEY, synced_at TEXT NOT NULL, watermark TEXT NOT NULL DEFAULT '')`)
	if err != nil {
		return fmt.Errorf("initialize database mirror metadata: %w", err)
	}
	_, err = db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS mirror_journal (seq INTEGER PRIMARY KEY AUTOINCREMENT, table_name TEXT NOT NULL, row_key TEXT NOT NULL, op TEXT NOT NULL CHECK(op IN ('insert','update','delete')), row_data TEXT NOT NULL, base_updated_at TEXT, base_row TEXT, written_at TEXT NOT NULL)`)
	if err != nil {
		return fmt.Errorf("initialize database mirror journal: %w", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS mirror_control (id INTEGER PRIMARY KEY CHECK(id=1), syncing INTEGER NOT NULL DEFAULT 0)`); err != nil {
		return fmt.Errorf("initialize database mirror control: %w", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO mirror_control (id, syncing) VALUES (1, 0) ON CONFLICT(id) DO NOTHING`); err != nil {
		return fmt.Errorf("initialize database mirror control state: %w", err)
	}
	for _, table := range mirrorTables() {
		if err := ensureMirrorJournalTriggers(ctx, db, mirrorTableName(remoteDriver, table)); err != nil {
			return err
		}
	}
	return nil
}

func mirrorTableName(driver, table string) string {
	if serverOwnedTable(table) || strings.HasPrefix(strings.ToLower(table), "org_audit_") {
		return "srv_" + table
	}
	if userOwnedTable(table) {
		return "usr_" + table
	}
	return databaseTable(driver, table)
}

func mirrorTables() []string {
	seen := make(map[string]struct{})
	tables := make([]string, 0, len(serverOwnedTables)+len(userOwnedTables))
	for _, statement := range schema {
		table := schemaTableName(statement)
		if table == "" || table == "rate_limits" || !serverOwnedTable(table) && !userOwnedTable(table) {
			continue
		}
		if _, ok := seen[table]; ok {
			continue
		}
		seen[table] = struct{}{}
		tables = append(tables, table)
	}
	if _, ok := seen["audit_log"]; !ok {
		tables = append(tables, "audit_log")
	}
	sort.Strings(tables)
	return tables
}

func (s *Store) syncMirror(ctx context.Context) error {
	if s == nil || s.mirrorDB == nil || s.serverWriteDB == nil {
		return errors.New("database mirror handles are unavailable")
	}
	for _, table := range mirrorTables() {
		remoteName := mirrorTableName(s.driver, table)
		if err := s.syncMirrorTable(ctx, table, remoteName); err != nil {
			return err
		}
	}
	s.mirrorStateMu.Lock()
	s.mirrorLastSync = time.Now().UTC()
	s.mirrorDirty = false
	s.mirrorStateMu.Unlock()
	return nil
}

func (s *Store) syncMirrorTable(ctx context.Context, logicalName, remoteName string) error {
	query := `SELECT * FROM "` + strings.ReplaceAll(remoteName, `"`, `""`) + `"`
	rows, err := s.serverWriteDB.QueryContext(ctx, query)
	if err != nil {
		if logicalName == "audit_log" && isMissingMirrorTable(err) {
			return s.clearMissingMirrorTable(ctx, logicalName, remoteName)
		}
		return fmt.Errorf("read remote table %s for mirror: %w", remoteName, err)
	}
	columns, err := rows.Columns()
	if err != nil {
		_ = rows.Close()
		return fmt.Errorf("read remote table %s columns: %w", remoteName, err)
	}
	columnTypes, err := rows.ColumnTypes()
	if err != nil {
		_ = rows.Close()
		return fmt.Errorf("read remote table %s column types: %w", remoteName, err)
	}
	if err := ensureMirrorColumns(ctx, s.mirrorDB, remoteName, columnTypes); err != nil {
		_ = rows.Close()
		return err
	}
	if err := ensureMirrorJournalTriggers(ctx, s.mirrorDB, remoteName); err != nil {
		_ = rows.Close()
		return err
	}
	if _, err := s.mirrorDB.ExecContext(ctx, `PRAGMA foreign_keys=OFF`); err != nil {
		_ = rows.Close()
		return fmt.Errorf("disable mirror foreign keys during table refresh: %w", err)
	}
	defer func() { _, _ = s.mirrorDB.ExecContext(context.Background(), `PRAGMA foreign_keys=ON`) }()
	tx, err := s.mirrorDB.BeginTx(ctx, nil)
	if err != nil {
		_ = rows.Close()
		return fmt.Errorf("begin mirror table batch %s: %w", remoteName, err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE mirror_control SET syncing=1 WHERE id=1`); err != nil {
		_ = rows.Close()
		return fmt.Errorf("mark mirror table refresh active: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM "`+remoteName+`"`); err != nil {
		_ = rows.Close()
		return fmt.Errorf("clear mirror table %s: %w", remoteName, err)
	}
	quoted := make([]string, len(columns))
	placeholders := make([]string, len(columns))
	for i, column := range columns {
		quoted[i] = `"` + strings.ReplaceAll(column, `"`, `""`) + `"`
		placeholders[i] = "?"
	}
	insertQuery := `INSERT INTO "` + remoteName + `" (` + strings.Join(quoted, ",") + `) VALUES (` + strings.Join(placeholders, ",") + `)`
	insert, err := tx.PrepareContext(ctx, insertQuery)
	if err != nil {
		_ = rows.Close()
		return fmt.Errorf("prepare mirror insert for %s: %w", remoteName, err)
	}
	defer func() { _ = insert.Close() }()
	values := make([]any, len(columns))
	valuePointers := make([]any, len(columns))
	for i := range values {
		valuePointers[i] = &values[i]
	}
	var watermark string
	updatedIndex := -1
	for i, column := range columns {
		if strings.EqualFold(column, "updated_at") {
			updatedIndex = i
			break
		}
	}
	for rows.Next() {
		if err := rows.Scan(valuePointers...); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan remote table %s: %w", remoteName, err)
		}
		if updatedIndex >= 0 && values[updatedIndex] != nil {
			watermark = fmt.Sprint(values[updatedIndex])
		}
		if _, err := insert.ExecContext(ctx, values...); err != nil {
			_ = rows.Close()
			return fmt.Errorf("write mirror table %s: %w", remoteName, err)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate remote table %s: %w", remoteName, err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close remote table %s: %w", remoteName, err)
	}
	syncedAt := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `INSERT INTO cache_meta (table_name, synced_at, watermark) VALUES (?, ?, ?) ON CONFLICT(table_name) DO UPDATE SET synced_at=excluded.synced_at, watermark=excluded.watermark`, logicalName, syncedAt, watermark); err != nil {
		return fmt.Errorf("update mirror freshness for %s: %w", logicalName, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE mirror_control SET syncing=0 WHERE id=1`); err != nil {
		return fmt.Errorf("mark mirror table refresh complete: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit mirror table %s: %w", remoteName, err)
	}
	return nil
}

func (s *Store) clearMissingMirrorTable(ctx context.Context, logicalName, table string) error {
	tx, err := s.mirrorDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin missing audit mirror cleanup: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE mirror_control SET syncing=1 WHERE id=1`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM "`+quoteMirrorIdentifier(table)+`"`); err != nil {
		return fmt.Errorf("clear absent remote audit mirror: %w", err)
	}
	syncedAt := time.Now().UTC().Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `INSERT INTO cache_meta(table_name,synced_at,watermark) VALUES(?,?,'') ON CONFLICT(table_name) DO UPDATE SET synced_at=excluded.synced_at, watermark=''`, logicalName, syncedAt); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE mirror_control SET syncing=0 WHERE id=1`); err != nil {
		return err
	}
	return tx.Commit()
}

func ensureMirrorJournalTriggers(ctx context.Context, db *sql.DB, table string) error {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info("`+strings.ReplaceAll(table, `"`, `""`)+`")`)
	if err != nil {
		return fmt.Errorf("inspect mirror journal table %s: %w", table, err)
	}
	type column struct {
		name       string
		primaryKey int
	}
	columns := make([]column, 0)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read mirror journal table %s: %w", table, err)
		}
		columns = append(columns, column{name: name, primaryKey: primaryKey})
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(columns) == 0 {
		return fmt.Errorf("mirror journal table %s has no columns", table)
	}
	if _, err := db.ExecContext(ctx, `DROP TRIGGER IF EXISTS "`+table+`_journal_insert"`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `DROP TRIGGER IF EXISTS "`+table+`_journal_update"`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `DROP TRIGGER IF EXISTS "`+table+`_journal_delete"`); err != nil {
		return err
	}
	keys := make([]column, 0)
	updatedAt := "NULL"
	for _, item := range columns {
		if item.primaryKey > 0 {
			keys = append(keys, item)
		}
		if strings.EqualFold(item.name, "updated_at") {
			updatedAt = `CAST(OLD."` + item.name + `" AS TEXT)`
		}
	}
	keyExpr := func(prefix string) string {
		if len(keys) == 0 {
			return `CAST(` + prefix + `.rowid AS TEXT)`
		}
		args := make([]string, 0, len(keys)*2)
		for _, key := range keys {
			args = append(args, `'`+strings.ReplaceAll(key.name, `'`, `''`)+`'`, prefix+`."`+key.name+`"`)
		}
		return `json_object(` + strings.Join(args, ",") + `)`
	}
	rowExpr := func(prefix string) string {
		args := make([]string, 0, len(columns)*2)
		for _, item := range columns {
			name := strings.ReplaceAll(item.name, `'`, `''`)
			value := prefix + `."` + item.name + `"`
			value = `CASE WHEN typeof(` + value + `)='blob' THEN 'hex:'||hex(` + prefix + `."` + item.name + `") ELSE ` + prefix + `."` + item.name + `" END`
			args = append(args, `'`+name+`'`, value)
		}
		return `json_object(` + strings.Join(args, ",") + `)`
	}
	when := `WHEN COALESCE((SELECT syncing FROM mirror_control WHERE id=1), 0)=0`
	triggerBase := `CREATE TRIGGER "` + table + `_journal_`
	insert := triggerBase + `insert" AFTER INSERT ON "` + table + `" ` + when + ` BEGIN INSERT INTO mirror_journal(table_name,row_key,op,row_data,base_updated_at,base_row,written_at) VALUES ('` + strings.ReplaceAll(table, `'`, `''`) + `',` + keyExpr("NEW") + `,'insert',` + rowExpr("NEW") + `,NULL,NULL,strftime('%Y-%m-%dT%H:%M:%fZ','now')); END`
	update := triggerBase + `update" AFTER UPDATE ON "` + table + `" ` + when + ` BEGIN INSERT INTO mirror_journal(table_name,row_key,op,row_data,base_updated_at,base_row,written_at) VALUES ('` + strings.ReplaceAll(table, `'`, `''`) + `',` + keyExpr("NEW") + `,'update',` + rowExpr("NEW") + `,` + updatedAt + `,` + rowExpr("OLD") + `,strftime('%Y-%m-%dT%H:%M:%fZ','now')); END`
	delete := triggerBase + `delete" AFTER DELETE ON "` + table + `" ` + when + ` BEGIN INSERT INTO mirror_journal(table_name,row_key,op,row_data,base_updated_at,base_row,written_at) VALUES ('` + strings.ReplaceAll(table, `'`, `''`) + `',` + keyExpr("OLD") + `,'delete','{}',` + updatedAt + `,` + rowExpr("OLD") + `,strftime('%Y-%m-%dT%H:%M:%fZ','now')); END`
	for _, statement := range []string{insert, update, delete} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("create mirror journal trigger for %s: %w", table, err)
		}
	}
	return nil
}

func isMissingMirrorTable(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "no such table") || strings.Contains(message, "undefined table") || strings.Contains(message, "does not exist") || strings.Contains(message, "invalid object name")
}

func ensureMirrorColumns(ctx context.Context, db *sql.DB, table string, remoteColumns []*sql.ColumnType) error {
	localColumns, err := db.QueryContext(ctx, `PRAGMA table_info("`+strings.ReplaceAll(table, `"`, `""`)+`")`)
	if err != nil {
		return fmt.Errorf("inspect mirror table %s: %w", table, err)
	}
	known := make(map[string]struct{})
	for localColumns.Next() {
		var cid, notNull, primary int
		var name, kind string
		var defaultValue any
		if err := localColumns.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primary); err != nil {
			_ = localColumns.Close()
			return err
		}
		known[strings.ToLower(name)] = struct{}{}
	}
	if err := localColumns.Close(); err != nil {
		return err
	}
	for _, column := range remoteColumns {
		if _, ok := known[strings.ToLower(column.Name())]; ok {
			continue
		}
		kind := strings.ToUpper(column.DatabaseTypeName())
		switch {
		case strings.Contains(kind, "INT"):
			kind = "INTEGER"
		case strings.Contains(kind, "BLOB") || strings.Contains(kind, "BINARY") || strings.Contains(kind, "BYTEA"):
			kind = "BLOB"
		case strings.Contains(kind, "REAL") || strings.Contains(kind, "FLOAT") || strings.Contains(kind, "DOUBLE"):
			kind = "REAL"
		case strings.Contains(kind, "NUMERIC") || strings.Contains(kind, "DECIMAL"):
			kind = "NUMERIC"
		default:
			kind = "TEXT"
		}
		query := `ALTER TABLE "` + strings.ReplaceAll(table, `"`, `""`) + `" ADD COLUMN "` + strings.ReplaceAll(column.Name(), `"`, `""`) + `" ` + kind
		if _, err := db.ExecContext(ctx, query); err != nil {
			return fmt.Errorf("add mirror column %s.%s: %w", table, column.Name(), err)
		}
	}
	return nil
}

func (s *Store) runMirrorSync() {
	defer close(s.mirrorDone)
	ticker := time.NewTicker(s.mirrorSyncEvery)
	defer ticker.Stop()
	for {
		select {
		case <-s.mirrorStop:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), s.mirrorSyncEvery)
			if err := s.serverWriteDB.PingContext(ctx); err != nil {
				if ctx.Err() == nil && isDatabaseConnectionError(err) {
					s.setDegradedWithError(err)
				}
				cancel()
				continue
			}
			recovering := s.isDegraded()
			if recovering {
				if _, err := s.replayMirrorJournal(ctx); err != nil {
					cancel()
					continue
				}
				s.setMirrorSyncing(true)
			}
			syncErr := s.syncMirror(ctx)
			if syncErr != nil {
				if ctx.Err() == nil && isDatabaseConnectionError(syncErr) {
					s.setDegradedWithError(syncErr)
				} else {
					s.setMirrorDirty()
				}
			}
			if recovering {
				s.setMirrorSyncing(false)
			}
			if syncErr == nil {
				s.setDegraded(false)
			}
			cancel()
		}
	}
}

func (s *Store) mirrorReadable() bool {
	if s == nil || s.mirrorDB == nil {
		return false
	}
	s.mirrorStateMu.RLock()
	defer s.mirrorStateMu.RUnlock()
	if s.mirrorLastSync.IsZero() {
		return false
	}
	if s.degraded {
		return true
	}
	return !s.mirrorDirty && time.Since(s.mirrorLastSync) <= s.mirrorMaxAge
}

func (s *Store) setMirrorSyncing(value bool) {
	if s == nil {
		return
	}
	s.mirrorStateMu.Lock()
	s.mirrorSyncing = value
	s.mirrorStateMu.Unlock()
}

// IsMirrorSyncing reports whether recovery is replacing mirror tables.
func (s *Store) IsMirrorSyncing() bool {
	if s == nil {
		return false
	}
	s.mirrorStateMu.RLock()
	defer s.mirrorStateMu.RUnlock()
	return s.mirrorSyncing
}

// IsDegraded reports whether the remote-backed store is serving from its local mirror.
func (s *Store) IsDegraded() bool { return s.isDegraded() }

// DegradedMessage returns the safe operator message shown while the mirror serves requests.
func (s *Store) DegradedMessage() string {
	failure := "remote database connection failed"
	if s != nil {
		s.mirrorStateMu.RLock()
		if s.mirrorFailure != "" {
			failure = s.mirrorFailure
		}
		s.mirrorStateMu.RUnlock()
	}
	return fmt.Sprintf("Database degraded: the remote database is unreachable (%s); running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns.", failure)
}

// MirrorConflictCount reports the number of journal rows rejected during replay.
func (s *Store) MirrorConflictCount() int64 {
	if s == nil {
		return 0
	}
	s.mirrorStateMu.RLock()
	defer s.mirrorStateMu.RUnlock()
	return s.mirrorConflicts
}

func (s *Store) stopMirrorSync() {
	if s == nil || s.mirrorStop == nil {
		return
	}
	s.mirrorCloseOnce.Do(func() {
		close(s.mirrorStop)
		<-s.mirrorDone
	})
}
