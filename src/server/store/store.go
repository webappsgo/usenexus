package store

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	sqldriver "database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	mysql "github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/stdlib"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"
	_ "github.com/tursodatabase/libsql-client-go/libsql"
	"github.com/webappsgo/usenexus/src/common/adminroute"
	"github.com/webappsgo/usenexus/src/config"
	nameutil "github.com/webappsgo/usenexus/src/name"
	"modernc.org/sqlite"
)

type Store struct {
	serverWriteDB         *sql.DB
	usersWriteDB          *sql.DB
	serverReadDB          *sql.DB
	usersReadDB           *sql.DB
	combinedRead          *sql.Conn
	mirrorDB              *sql.DB
	mirrorPath            string
	mirrorSyncEvery       time.Duration
	mirrorMaxAge          time.Duration
	mirrorStop            chan struct{}
	mirrorDone            chan struct{}
	mirrorStateMu         sync.RWMutex
	mirrorLastSync        time.Time
	mirrorDirty           bool
	degraded              bool
	mirrorSyncing         bool
	mirrorFailure         string
	mirrorConflicts       int64
	mirrorEventHandler    func(MirrorEvent)
	pendingMirrorEvents   []MirrorEvent
	mirrorCloseOnce       sync.Once
	combinedMu            sync.Mutex
	articleExpiryMu       sync.Mutex
	driver                string
	postgresAdvisoryLocks bool
	rateMu                sync.Mutex
	rateLocks             map[string]*rateLimitLock
	hotRateLimitMu        sync.Mutex
	hotRateLimits         map[string]RateLimitCounter
	rateFlushStop         chan struct{}
	rateFlushDone         chan struct{}
	rateFlushOnce         sync.Once
	closeOnce             sync.Once
	closeErr              error
	metrics               *dbMetricObserver
	dataDir               string
	serverPath            string
	usersPath             string
	defaultUserRole       string
	defaultUserRoleID     int64
}

type rateLimitLock struct {
	mu   sync.Mutex
	refs int
}

// IsSQLite reports whether this store uses local SQLite database files.
func (s *Store) IsSQLite() bool {
	return s != nil && s.driver == "sqlite"
}

type DatabaseOwner string

type ReadOnlyDatabase interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// WriteTx exposes transaction queries without allowing callers to commit or roll back.
type WriteTx interface {
	Exec(string, ...any) (sql.Result, error)
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	Prepare(string) (*sql.Stmt, error)
	PrepareContext(context.Context, string) (*sql.Stmt, error)
	Query(string, ...any) (*sql.Rows, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRow(string, ...any) *sql.Row
	QueryRowContext(context.Context, string, ...any) *sql.Row
	Stmt(*sql.Stmt) *sql.Stmt
	StmtContext(context.Context, *sql.Stmt) *sql.Stmt
}

type managedWriteTx interface {
	WriteTx
	Commit() error
	Rollback() error
}

type readOnlyDatabase struct {
	queryer interface {
		QueryContext(context.Context, string, ...any) (*sql.Rows, error)
		QueryRowContext(context.Context, string, ...any) *sql.Row
	}
}

type directConnector struct {
	driver sqldriver.Driver
	dsn    string
}

func (c directConnector) Connect(context.Context) (sqldriver.Conn, error) {
	return c.driver.Open(c.dsn)
}
func (c directConnector) Driver() sqldriver.Driver { return c.driver }

func (db readOnlyDatabase) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return db.queryer.QueryContext(ctx, query, args...)
}
func (db readOnlyDatabase) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return db.queryer.QueryRowContext(ctx, query, args...)
}

const (
	ServerOwner DatabaseOwner = "server"
	UsersOwner  DatabaseOwner = "users"
)

func (s *Store) Read(ctx context.Context, owner DatabaseOwner, fn func(context.Context, ReadOnlyDatabase) error) error {
	if s == nil || fn == nil {
		return errors.New("database read callback is required")
	}
	readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	db := s.serverRead()
	if owner == UsersOwner {
		db = s.usersRead()
	}
	if db == nil {
		return errors.New("database read handle is unavailable")
	}
	return fn(readCtx, readOnlyDatabase{queryer: db})
}

func (s *Store) Write(ctx context.Context, owner DatabaseOwner, fn func(context.Context, WriteTx) error) error {
	return s.WriteWithTimeout(ctx, owner, 10*time.Second, fn)
}

// WriteWithTimeout runs one transaction with an operation-specific deadline.
func (s *Store) WriteWithTimeout(ctx context.Context, owner DatabaseOwner, timeout time.Duration, fn func(context.Context, WriteTx) error) error {
	if s == nil || fn == nil {
		return errors.New("database write callback is required")
	}
	if timeout <= 0 {
		return errors.New("database write timeout must be positive")
	}
	if s.IsMirrorSyncing() {
		return ErrDatabaseSync
	}
	writeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if s.isDegraded() {
		return s.writeToMirror(writeCtx, fn)
	}
	tx, err := s.beginRemoteWrite(writeCtx, owner)
	if err != nil {
		if s.mirrorDB != nil && writeCtx.Err() == nil && isDatabaseConnectionError(err) {
			s.setDegradedWithError(err)
			return s.writeToMirror(writeCtx, fn)
		}
		return err
	}
	if s.isDegraded() {
		if err := fn(writeCtx, tx); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit degraded mirror write: %w", err)
		}
		return nil
	}
	defer func() { _ = tx.Rollback() }()
	var mirrorTx *sql.Tx
	var mirrorErr error
	if s.mirrorDB != nil && !s.isMirrorDirty() {
		mirrorTx, mirrorErr = s.mirrorDB.BeginTx(writeCtx, nil)
		if mirrorErr == nil {
			if _, mirrorErr = mirrorTx.ExecContext(writeCtx, `UPDATE mirror_control SET syncing=1 WHERE id=1`); mirrorErr != nil {
				_ = mirrorTx.Rollback()
				mirrorTx = nil
			}
		}
	}
	dualTx := &mirroredWriteTx{remote: tx, mirror: mirrorTx}
	if err := fn(writeCtx, dualTx); err != nil {
		if mirrorTx != nil {
			_ = mirrorTx.Rollback()
		}
		if writeCtx.Err() == nil && s.mirrorDB != nil && isDatabaseConnectionError(err) {
			s.setDegradedWithError(err)
			return s.writeToMirror(writeCtx, fn)
		}
		if mirrorTx == nil && mirrorErr != nil {
			s.setMirrorDirty()
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		if mirrorTx != nil {
			_ = mirrorTx.Rollback()
		}
		if writeCtx.Err() == nil && s.mirrorDB != nil && isDatabaseConnectionError(err) {
			s.setDegradedWithError(err)
			return s.writeToMirror(writeCtx, fn)
		}
		return err
	}
	if mirrorTx == nil {
		if mirrorErr != nil || s.mirrorDB != nil {
			s.setMirrorDirty()
		}
		return nil
	}
	if dualTx.mirrorErr != nil {
		_ = mirrorTx.Rollback()
		s.setMirrorDirty()
		return nil
	}
	if _, err := mirrorTx.ExecContext(writeCtx, `UPDATE mirror_control SET syncing=0 WHERE id=1`); err != nil {
		_ = mirrorTx.Rollback()
		s.setMirrorDirty()
		return nil
	}
	if err := mirrorTx.Commit(); err != nil {
		s.setMirrorDirty()
	}
	return nil
}

func (s *Store) beginWrite(ctx context.Context, owner DatabaseOwner) (managedWriteTx, error) {
	if s == nil {
		return nil, errors.New("database write handle is unavailable")
	}
	if s.IsMirrorSyncing() {
		return nil, ErrDatabaseSync
	}
	if s.isDegraded() {
		if s.mirrorDB == nil || !s.hasMirrorSnapshot() || s.isMirrorDirty() {
			return nil, errors.New("remote database is unavailable and no completed SQLite mirror can serve the write")
		}
		return s.mirrorDB.BeginTx(ctx, nil)
	}
	db := s.serverWriteDB
	if owner == UsersOwner {
		db = s.usersWriteDB
	}
	if db == nil {
		return nil, errors.New("database write handle is unavailable")
	}
	remote, err := db.BeginTx(ctx, nil)
	if err != nil {
		if s.mirrorDB != nil && ctx.Err() == nil && isDatabaseConnectionError(err) && s.hasMirrorSnapshot() && !s.isMirrorDirty() {
			s.setDegradedWithError(err)
			return s.mirrorDB.BeginTx(ctx, nil)
		}
		return nil, err
	}
	if s.mirrorDB == nil || s.isMirrorDirty() {
		return remote, nil
	}
	mirror, err := s.mirrorDB.BeginTx(ctx, nil)
	if err != nil {
		s.setMirrorDirty()
		return remote, nil
	}
	var journalStart int64
	if err := mirror.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq),0) FROM mirror_journal`).Scan(&journalStart); err != nil {
		_ = mirror.Rollback()
		s.setMirrorDirty()
		return remote, nil
	}
	return &mirroredWriteTx{store: s, remote: remote, mirror: mirror, journalStart: journalStart}, nil
}

func (s *Store) beginRemoteWrite(ctx context.Context, owner DatabaseOwner) (*sql.Tx, error) {
	if s == nil {
		return nil, errors.New("database write handle is unavailable")
	}
	db := s.serverWriteDB
	if owner == UsersOwner {
		db = s.usersWriteDB
	}
	if db == nil {
		return nil, errors.New("database write handle is unavailable")
	}
	return db.BeginTx(ctx, nil)
}

func (s *Store) execWriteServer(ctx context.Context, query string, args ...any) (sql.Result, error) {
	var result sql.Result
	err := s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		var err error
		result, err = tx.ExecContext(ctx, query, args...)
		return err
	})
	return result, err
}

func (s *Store) execWriteUsers(ctx context.Context, query string, args ...any) (sql.Result, error) {
	var result sql.Result
	err := s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		var err error
		result, err = tx.ExecContext(ctx, query, args...)
		return err
	})
	return result, err
}

func (s *Store) ReadCombined(ctx context.Context, fn func(context.Context, ReadOnlyDatabase) error) error {
	if s == nil || fn == nil {
		return errors.New("combined database read is unavailable")
	}
	readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	s.combinedMu.Lock()
	defer s.combinedMu.Unlock()
	if s.mirrorReadable() {
		conn, err := s.mirrorDB.Conn(readCtx)
		if err != nil {
			return err
		}
		defer func() { _ = conn.Close() }()
		return fn(readCtx, readOnlyDatabase{queryer: conn})
	}
	if s.combinedRead == nil {
		return errors.New("combined database read is unavailable")
	}
	return fn(readCtx, readOnlyDatabase{queryer: s.combinedRead})
}

func (s *Store) Ping(ctx context.Context, owner DatabaseOwner) error {
	readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	db := s.serverWriteDB
	if owner == UsersOwner {
		db = s.usersWriteDB
	}
	if db == nil {
		return errors.New("database read handle is unavailable")
	}
	err := db.PingContext(readCtx)
	if err != nil && readCtx.Err() == nil && s.mirrorDB != nil && isDatabaseConnectionError(err) {
		s.setDegradedWithError(err)
	}
	return err
}

func (s *Store) Stats(owner DatabaseOwner) sql.DBStats {
	db := s.serverRead()
	if owner == UsersOwner {
		db = s.usersRead()
	}
	if db == nil {
		return sql.DBStats{}
	}
	return db.Stats()
}

func (s *Store) Bind(query string) string {
	query = s.rewriteTableNames(query, false)
	query = rewriteConflictSyntax(query, s.driver)
	if s.driver == "sqlserver" {
		query = rewriteLimitSyntax(rewriteReturningSyntax(rewriteMSSQLExpressions(query)))
	}
	return s.bindParameters(query)
}

// BindCombined qualifies user-owned SQLite tables on the attached read-only users database.
func (s *Store) BindCombined(query string) string {
	query = s.rewriteTableNames(query, true)
	query = rewriteConflictSyntax(query, s.driver)
	if s.driver == "sqlserver" {
		query = rewriteLimitSyntax(rewriteReturningSyntax(rewriteMSSQLExpressions(query)))
	}
	return s.bindParameters(query)
}

var limitClause = regexp.MustCompile(`(?is)\s+LIMIT\s+(\?|[0-9]+)(?:\s+OFFSET\s+(\?|[0-9]+))?\s*$`)
var returningClause = regexp.MustCompile(`(?is)^(UPDATE\s+[A-Za-z0-9_\.]+\s+SET\s+.*?)(\s+WHERE\s+.*)\s+RETURNING\s+([A-Za-z0-9_]+)\s*$`)

func rewriteReturningSyntax(query string) string {
	parts := returningClause.FindStringSubmatch(query)
	if parts == nil {
		return query
	}
	return parts[1] + " OUTPUT INSERTED." + parts[3] + parts[2]
}

func rewriteMSSQLExpressions(query string) string {
	return strings.ReplaceAll(query, "(g.visibility = 'public') DESC", "CASE WHEN g.visibility = 'public' THEN 1 ELSE 0 END DESC")
}

func rewriteLimitSyntax(query string) string {
	matches := limitClause.FindStringSubmatchIndex(query)
	if matches == nil {
		return query
	}
	limit := query[matches[2]:matches[3]]
	offsetStart, offsetEnd := matches[4], matches[5]
	base := strings.TrimSpace(query[:matches[0]])
	if !strings.Contains(strings.ToUpper(base), " ORDER BY ") {
		base += " ORDER BY (SELECT NULL)"
	}
	if offsetStart >= 0 {
		offset := query[offsetStart:offsetEnd]
		if limit == "?" && offset == "?" {
			prior := strings.Count(base, "?")
			return fmt.Sprintf("%s OFFSET @p%d ROWS FETCH NEXT @p%d ROWS ONLY", base, prior+2, prior+1)
		}
		return fmt.Sprintf("%s OFFSET %s ROWS FETCH NEXT %s ROWS ONLY", base, offset, limit)
	}
	if limit == "?" {
		prior := strings.Count(base, "?")
		selectAt := strings.Index(strings.ToUpper(base), "SELECT ")
		if selectAt >= 0 {
			return base[:selectAt+7] + fmt.Sprintf("TOP (@p%d) ", prior+1) + base[selectAt+7:]
		}
	}
	return strings.Replace(base, "SELECT ", "SELECT TOP ("+limit+") ", 1)
}

func rewriteConflictSyntax(query, driver string) string {
	if driver == "sqlserver" {
		return rewriteMSSQLConflict(query)
	}
	if driver != "mysql" {
		return query
	}
	upper := strings.ToUpper(query)
	conflict := strings.Index(upper, " ON CONFLICT")
	if conflict < 0 {
		return query
	}
	insertAt := strings.Index(upper, "INSERT INTO ")
	if insertAt < 0 {
		return query
	}
	clause := query[conflict:]
	if strings.Contains(strings.ToUpper(clause), " DO NOTHING") {
		query = query[:insertAt] + "INSERT IGNORE INTO " + query[insertAt+len("INSERT INTO "):conflict]
		return query
	}
	updateAt := strings.Index(strings.ToUpper(clause), " DO UPDATE SET ")
	if updateAt < 0 {
		return query
	}
	set := strings.TrimSpace(clause[updateAt+len(" DO UPDATE SET "):])
	set = regexp.MustCompile(`excluded\.([A-Za-z_][A-Za-z0-9_]*)`).ReplaceAllString(set, "VALUES($1)")
	return query[:conflict] + " ON DUPLICATE KEY UPDATE " + set
}

var conflictInsert = regexp.MustCompile(`(?is)^\s*INSERT\s+INTO\s+([A-Za-z0-9_\.]+)\s*\((.*?)\)\s*VALUES\s*\((.*?)\)\s*ON\s+CONFLICT\s*\((.*?)\)\s*DO\s+(NOTHING|UPDATE\s+SET\s+(.*?))\s*;?\s*$`)

func rewriteMSSQLConflict(query string) string {
	parts := conflictInsert.FindStringSubmatch(query)
	if parts == nil {
		return query
	}
	table := strings.TrimSpace(parts[1])
	columns, values, keys := splitSQLList(parts[2]), splitSQLList(parts[3]), splitSQLList(parts[4])
	if len(columns) == 0 || len(columns) != len(values) || len(keys) == 0 {
		return query
	}
	selectItems, insertColumns, sourceValues := make([]string, 0, len(columns)), make([]string, 0, len(columns)), make([]string, 0, len(columns))
	for index, column := range columns {
		column = strings.TrimSpace(column)
		selectItems = append(selectItems, strings.TrimSpace(values[index])+" AS "+column)
		insertColumns = append(insertColumns, column)
		sourceValues = append(sourceValues, "source."+column)
	}
	conditions := make([]string, 0, len(keys))
	for _, key := range keys {
		key = strings.TrimSpace(key)
		conditions = append(conditions, "target."+key+" = source."+key)
	}
	statement := fmt.Sprintf("MERGE %s WITH (HOLDLOCK) AS target USING (SELECT %s) AS source ON %s WHEN NOT MATCHED THEN INSERT (%s) VALUES (%s)", table, strings.Join(selectItems, ", "), strings.Join(conditions, " AND "), strings.Join(insertColumns, ", "), strings.Join(sourceValues, ", "))
	if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(parts[5])), "UPDATE") {
		updates := splitSQLList(parts[6])
		for index, update := range updates {
			pair := strings.SplitN(update, "=", 2)
			if len(pair) != 2 {
				return query
			}
			left := strings.TrimSpace(pair[0])
			right := regexp.MustCompile(`(?i)excluded\.([A-Za-z_][A-Za-z0-9_]*)`).ReplaceAllString(strings.TrimSpace(pair[1]), "source.$1")
			updates[index] = "target." + left + " = " + right
		}
		statement += " WHEN MATCHED THEN UPDATE SET " + strings.Join(updates, ", ")
	}
	return statement + ";"
}

func splitSQLList(value string) []string {
	parts := make([]string, 0)
	start, depth := 0, 0
	quote := byte(0)
	for index := 0; index < len(value); index++ {
		char := value[index]
		if quote != 0 {
			if char == quote {
				if index+1 < len(value) && value[index+1] == quote {
					index++
				} else {
					quote = 0
				}
			}
			continue
		}
		if char == '\'' || char == '"' || char == '`' {
			quote = char
			continue
		}
		if char == '(' {
			depth++
		} else if char == ')' {
			depth--
		} else if char == ',' && depth == 0 {
			parts = append(parts, strings.TrimSpace(value[start:index]))
			start = index + 1
		}
	}
	if strings.TrimSpace(value[start:]) != "" {
		parts = append(parts, strings.TrimSpace(value[start:]))
	}
	return parts
}

func (s *Store) bindParameters(query string) string {
	if s.driver != "pgx" && s.driver != "sqlserver" {
		return query
	}
	var bound strings.Builder
	parameter := 1
	quote := byte(0)
	for index := 0; index < len(query); index++ {
		char := query[index]
		if quote != 0 {
			bound.WriteByte(char)
			if char == quote {
				if index+1 < len(query) && query[index+1] == quote {
					bound.WriteByte(query[index+1])
					index++
				} else {
					quote = 0
				}
			}
			continue
		}
		if char == '\'' || char == '"' || char == '`' {
			quote = char
			bound.WriteByte(char)
			continue
		}
		if char == '-' && index+1 < len(query) && query[index+1] == '-' {
			for index < len(query) {
				current := query[index]
				bound.WriteByte(current)
				index++
				if current == '\n' {
					break
				}
			}
			index--
			continue
		}
		if char == '/' && index+1 < len(query) && query[index+1] == '*' {
			bound.WriteString("/*")
			index += 2
			for index < len(query) {
				if index+1 < len(query) && query[index] == '*' && query[index+1] == '/' {
					bound.WriteString("*/")
					index++
					break
				}
				bound.WriteByte(query[index])
				index++
			}
			continue
		}
		if char == '?' {
			if s.driver == "pgx" {
				bound.WriteByte('$')
			} else {
				bound.WriteString("@p")
			}
			bound.WriteString(strconv.Itoa(parameter))
			parameter++
			continue
		}
		bound.WriteByte(char)
	}
	return bound.String()
}

func (s *Store) rewriteTableNames(query string, combined bool) string {
	if s.driver == "pgx" || s.driver == "mysql" || s.driver == "sqlserver" || s.driver == "libsql" {
		return rewriteSQLIdentifiers(query, func(identifier string) string {
			if serverOwnedTable(identifier) {
				return "srv_" + identifier
			}
			if userOwnedTable(identifier) {
				return "usr_" + identifier
			}
			return identifier
		})
	}
	if combined {
		return rewriteSQLIdentifiers(query, func(identifier string) string {
			if userOwnedTable(identifier) {
				return "usersdb." + identifier
			}
			return identifier
		})
	}
	return query
}

type Group struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	Description          string         `json:"description"`
	Visibility           string         `json:"visibility"`
	MembershipModerated  bool           `json:"membership_moderated"`
	Moderated            bool           `json:"moderated"`
	Posting              string         `json:"posting_policy"`
	ReplyTo              string         `json:"reply_to"`
	RetentionDays        int            `json:"retention_days"`
	MaxMessageBytes      int64          `json:"max_message_bytes"`
	AllowedMIMETypes     []string       `json:"allowed_mime_types"`
	WelcomeTemplate      *string        `json:"welcome_template"`
	GoodbyeTemplate      *string        `json:"goodbye_template"`
	AutoresponseTemplate *string        `json:"autoresponse_template"`
	AnnouncementOnly     bool           `json:"announcement_only"`
	HeaderPrefix         string         `json:"header_prefix"`
	FooterText           string         `json:"footer_text"`
	NonMemberPolicy      string         `json:"non_member_policy"`
	EmergencyModeration  bool           `json:"-"`
	NotifyRejections     bool           `json:"notify_rejections"`
	NotifyRejectionsSet  bool           `json:"-"`
	HoldSenders          []string       `json:"-"`
	AcceptSenders        []string       `json:"-"`
	RejectSenders        []string       `json:"-"`
	DiscardSenders       []string       `json:"-"`
	DefaultDeliveryMode  string         `json:"default_delivery_mode"`
	Peering              bool           `json:"peering_enabled"`
	OrgID                string         `json:"org_id,omitempty"`
	CreatedAt            time.Time      `json:"created_at"`
	ArticleHigh          int64          `json:"article_high"`
	ArticleLow           int64          `json:"article_low"`
	Digest               DigestSettings `json:"digest_settings"`
}

type groupRowScanner interface {
	Scan(...any) error
}

const groupSelectColumns = `id, name, description, visibility, membership_moderated, moderated, posting_policy, non_member_policy, emergency_moderation, notify_rejections, org_id, peering_enabled, default_delivery_mode, reply_to, retention_days, max_message_bytes, allowed_mime_types, welcome_template, goodbye_template, autoresponse_template, announcement_only, header_prefix, footer_text, created_at, high_water, low_water`

func scanGroup(row groupRowScanner) (Group, error) {
	var group Group
	var membershipModerated, moderated, emergencyModeration, notifyRejections int
	var peeringEnabled, announcementOnly int
	var allowedMIMETypes string
	var welcomeTemplate, goodbyeTemplate, autoresponseTemplate sql.NullString
	err := row.Scan(
		&group.ID, &group.Name, &group.Description, &group.Visibility,
		&membershipModerated, &moderated, &group.Posting, &group.NonMemberPolicy,
		&emergencyModeration, &notifyRejections, &group.OrgID, &peeringEnabled,
		&group.DefaultDeliveryMode, &group.ReplyTo, &group.RetentionDays,
		&group.MaxMessageBytes, &allowedMIMETypes, &welcomeTemplate,
		&goodbyeTemplate, &autoresponseTemplate, &announcementOnly,
		&group.HeaderPrefix, &group.FooterText, &group.CreatedAt,
		&group.ArticleHigh, &group.ArticleLow,
	)
	if err != nil {
		return Group{}, err
	}
	if err := json.Unmarshal([]byte(allowedMIMETypes), &group.AllowedMIMETypes); err != nil {
		return Group{}, fmt.Errorf("decode group allowed MIME types: %w", err)
	}
	group.MembershipModerated = membershipModerated != 0
	group.Moderated = moderated != 0
	group.Peering = peeringEnabled != 0
	group.EmergencyModeration = emergencyModeration != 0
	group.NotifyRejections = notifyRejections != 0
	group.NotifyRejectionsSet = true
	group.AnnouncementOnly = announcementOnly != 0
	group.WelcomeTemplate = nullableGroupTemplate(welcomeTemplate)
	group.GoodbyeTemplate = nullableGroupTemplate(goodbyeTemplate)
	group.AutoresponseTemplate = nullableGroupTemplate(autoresponseTemplate)
	return group, nil
}

func nullableGroupTemplate(value sql.NullString) *string {
	if !value.Valid {
		return nil
	}
	result := value.String
	return &result
}

func encodeGroupMIMETypes(values []string) (string, error) {
	if values == nil {
		values = []string{}
	}
	encoded, err := json.Marshal(values)
	return string(encoded), err
}

func groupTemplateValue(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

type Article struct {
	MessageID string    `json:"message_id"`
	Subject   string    `json:"subject"`
	From      string    `json:"from"`
	Date      time.Time `json:"date"`
	Origin    string    `json:"origin"`
	State     string    `json:"state"`
	Number    int64     `json:"number"`
	Group     string    `json:"group"`
}

type Admin struct {
	ID                        string
	Username                  string
	Email                     string
	EmailVerified             bool
	NotificationEmail         string
	NotificationEmailVerified bool
	PasswordHash              string
	TOTPSecret                []byte
	Disabled                  bool
}

type UserCredential struct {
	PasswordHash string
	Verified     bool
	Suspended    bool
}

type Session struct {
	TokenHash          string
	AdminID            string
	AuthMethod         string
	CSRFHash           string
	ExpiresAt          time.Time
	CreatedAt          time.Time
	LastActive         time.Time
	IPAddress          string
	UserAgent          string
	MustChangePassword bool
}

type SchedulerTask struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	TaskType   string `json:"task_type"`
	Enabled    bool   `json:"enabled"`
	Schedule   string `json:"schedule"`
	LastRun    int64  `json:"last_run,omitempty"`
	NextRun    int64  `json:"next_run,omitempty"`
	LastStatus string `json:"last_status,omitempty"`
	LastError  string `json:"last_error,omitempty"`
	RunCount   int64  `json:"run_count"`
	FailCount  int64  `json:"fail_count"`
	LockedBy   string `json:"locked_by,omitempty"`
	LockedAt   int64  `json:"locked_at,omitempty"`
}

type SchedulerRun struct {
	ID         int64  `json:"id"`
	TaskID     string `json:"task_id"`
	StartedAt  int64  `json:"started_at"`
	FinishedAt int64  `json:"finished_at,omitempty"`
	Status     string `json:"status"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

var schema = []string{
	`CREATE TABLE IF NOT EXISTS compliance_reports (id TEXT PRIMARY KEY, standard TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, snapshot_json TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL, completed_at TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS compliance_breaches (id TEXT PRIMARY KEY, occurred_at TIMESTAMP NOT NULL, discovered_at TIMESTAMP NOT NULL, categories_json TEXT NOT NULL, affected_count BIGINT NOT NULL, description TEXT NOT NULL, containment TEXT NOT NULL, status TEXT NOT NULL, created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS security_breaches (id TEXT PRIMARY KEY, status TEXT NOT NULL, severity TEXT NOT NULL, data_json TEXT NOT NULL, detected_at TIMESTAMP NOT NULL, contained_at TIMESTAMP, notified_at TIMESTAMP, resolved_at TIMESTAMP, notify_deadline TIMESTAMP NOT NULL, created_at TIMESTAMP NOT NULL, updated_at TIMESTAMP NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS security_breach_events (id TEXT PRIMARY KEY, breach_id TEXT NOT NULL, event TEXT NOT NULL, actor TEXT NOT NULL, created_at TIMESTAMP NOT NULL, details_json TEXT NOT NULL DEFAULT '{}')`,
	`CREATE INDEX IF NOT EXISTS idx_security_breaches_status_time ON security_breaches(status, detected_at DESC)`,
	`CREATE INDEX IF NOT EXISTS idx_security_breach_events_breach_time ON security_breach_events(breach_id, created_at, id)`,
	`CREATE TABLE IF NOT EXISTS compliance_audit (id TEXT PRIMARY KEY, event TEXT NOT NULL, actor TEXT NOT NULL, created_at TIMESTAMP NOT NULL, source_ip TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '', details_json TEXT NOT NULL DEFAULT '{}')`,
	`CREATE TABLE IF NOT EXISTS captcha_challenges (id VARCHAR(32) PRIMARY KEY, answer_hash VARCHAR(64) NOT NULL, expires_at TIMESTAMP NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS idx_captcha_challenges_expires ON captcha_challenges(expires_at)`,
	`CREATE TABLE IF NOT EXISTS security_reports (tracking_id VARCHAR(32) PRIMARY KEY, id_window BIGINT NOT NULL, severity VARCHAR(16) NOT NULL, component VARCHAR(255) NOT NULL, status VARCHAR(16) NOT NULL DEFAULT 'received', body_enc BLOB NOT NULL, body_alg VARCHAR(16) NOT NULL, contact_enc BLOB, credit_pref VARCHAR(8) NOT NULL DEFAULT 'no', credit_name VARCHAR(100), researcher_comment TEXT NOT NULL DEFAULT '', disclosure_date DATE, cve_id VARCHAR(32), cve_requested BOOLEAN NOT NULL DEFAULT FALSE, token_hash VARCHAR(64) NOT NULL, token_last_used DATE, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, closed_at TIMESTAMP)`,
	`CREATE INDEX IF NOT EXISTS idx_security_reports_status ON security_reports(status, created_at)`,
	`CREATE TABLE IF NOT EXISTS security_thanks (tracking_id VARCHAR(32) PRIMARY KEY, credit VARCHAR(120) NOT NULL, handle VARCHAR(120), visible BOOLEAN NOT NULL DEFAULT TRUE, severity VARCHAR(16) NOT NULL, disclosed_on DATE NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS security_settings (name VARCHAR(64) PRIMARY KEY, value TEXT NOT NULL, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS dkim_signing_keys (id VARCHAR(64) PRIMARY KEY, algorithm VARCHAR(32) NOT NULL, public_key TEXT NOT NULL, private_key_ciphertext BLOB NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS dkim_domains (domain VARCHAR(253) PRIMARY KEY, current_key_id VARCHAR(64) NOT NULL, selector VARCHAR(63) NOT NULL, enabled BOOLEAN NOT NULL DEFAULT FALSE, previous_key_id VARCHAR(64), previous_selector VARCHAR(63), overlap_until TIMESTAMP, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS ip_blocks (ip TEXT PRIMARY KEY, cidr TEXT NOT NULL DEFAULT '', type TEXT NOT NULL, reason TEXT NOT NULL, blocked_at TEXT NOT NULL, expires_at TEXT, offense_count INTEGER NOT NULL DEFAULT 1, auto_blocked INTEGER NOT NULL DEFAULT 0, blocked_by TEXT NOT NULL DEFAULT '', released_at TEXT)`,
	`CREATE INDEX IF NOT EXISTS idx_ip_blocks_expiry ON ip_blocks(expires_at)`,
	`CREATE TABLE IF NOT EXISTS rate_limits (key TEXT PRIMARY KEY, count INTEGER NOT NULL DEFAULT 1, prev_count INTEGER NOT NULL DEFAULT 0, window_start INTEGER NOT NULL, updated_at INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start)`,
	`CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, email TEXT NOT NULL UNIQUE, email_verified INTEGER NOT NULL DEFAULT 1, notification_email TEXT NOT NULL DEFAULT '', notification_email_verified INTEGER NOT NULL DEFAULT 1, password_hash TEXT NOT NULL, totp_secret BLOB, is_primary INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, password_changed_at TIMESTAMP, temporary_password INTEGER NOT NULL DEFAULT 0, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS password_history (id INTEGER PRIMARY KEY AUTOINCREMENT, account_kind TEXT NOT NULL, account_id TEXT NOT NULL, hash TEXT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS admin_credential_recovery_steps (setup_token_hash TEXT PRIMARY KEY, admin_id TEXT NOT NULL, applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS admin_username_migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, admin_id TEXT NOT NULL, old_username TEXT NOT NULL, new_username TEXT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, logged INTEGER NOT NULL DEFAULT 0)`,
	`CREATE TABLE IF NOT EXISTS admin_preferences (id INTEGER PRIMARY KEY AUTOINCREMENT, admin_id INTEGER NOT NULL UNIQUE, theme TEXT NOT NULL DEFAULT 'dark', font_size TEXT NOT NULL DEFAULT 'medium', reduce_motion INTEGER NOT NULL DEFAULT 0, date_format TEXT NOT NULL DEFAULT 'YYYY-MM-DD', time_format TEXT NOT NULL DEFAULT '24h', notifications TEXT NOT NULL DEFAULT '{}', created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')))`,
	`CREATE TABLE IF NOT EXISTS admin_notifications (id VARCHAR(64) PRIMARY KEY, admin_id INTEGER NOT NULL, type VARCHAR(16) NOT NULL, title VARCHAR(255) NOT NULL, message TEXT NOT NULL, link VARCHAR(2048) NOT NULL DEFAULT '', is_read INTEGER NOT NULL DEFAULT 0, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE INDEX IF NOT EXISTS idx_admin_notifications_owner_created ON admin_notifications(admin_id, created_at)`,
	`CREATE TABLE IF NOT EXISTS admin_sessions (token_hash TEXT PRIMARY KEY, admin_id TEXT NOT NULL, csrf_hash TEXT NOT NULL, expires_at TIMESTAMP NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, last_active_at TIMESTAMP NULL, ip_address TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '', must_change_password INTEGER NOT NULL DEFAULT 0, auth_method TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token')))`,
	`CREATE TABLE IF NOT EXISTS partial_sessions (token_hash TEXT PRIMARY KEY, account_type TEXT NOT NULL, account_id TEXT NOT NULL, expires_at TIMESTAMP NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, auth_method TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token')))`,
	`CREATE INDEX IF NOT EXISTS idx_partial_sessions_expiry ON partial_sessions(expires_at)`,
	`CREATE TABLE IF NOT EXISTS admin_recovery_keys (id TEXT PRIMARY KEY, admin_id TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, used_at TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS user_recovery_keys (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, key_hash TEXT NOT NULL UNIQUE, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, used_at TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS user_totp_secrets (user_id TEXT PRIMARY KEY, secret BLOB NOT NULL, enabled INTEGER NOT NULL DEFAULT 0, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, last_used TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS totp_secrets (id INTEGER PRIMARY KEY AUTOINCREMENT, user_type TEXT NOT NULL, user_id INTEGER NOT NULL UNIQUE, secret TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0, backup_codes TEXT, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), last_used INTEGER)`,
	`CREATE TABLE IF NOT EXISTS passkeys (id TEXT PRIMARY KEY, user_type TEXT NOT NULL, user_id INTEGER NOT NULL, owner_id TEXT, name TEXT NOT NULL, public_key TEXT NOT NULL, credential_data TEXT, rp_id TEXT, sign_count INTEGER NOT NULL DEFAULT 0, transports TEXT, aaguid TEXT, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), last_used INTEGER)`,
	`CREATE TABLE IF NOT EXISTS trusted_devices (id TEXT PRIMARY KEY, user_type TEXT NOT NULL, user_id INTEGER NOT NULL, device_hash TEXT NOT NULL, name TEXT, created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), expires_at INTEGER NOT NULL, last_used INTEGER)`,
	`CREATE TABLE IF NOT EXISTS server_roles (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, permissions_json TEXT NOT NULL DEFAULT '[]', builtin INTEGER NOT NULL DEFAULT 0, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, email TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL DEFAULT '', bio TEXT NOT NULL DEFAULT '', location TEXT NOT NULL DEFAULT '', website TEXT NOT NULL DEFAULT '', notification_email TEXT NOT NULL DEFAULT '', notification_email_verified INTEGER NOT NULL DEFAULT 0, timezone TEXT NULL, role TEXT NOT NULL DEFAULT 'user', role_id INTEGER NOT NULL DEFAULT 3 REFERENCES server_roles(id), visibility TEXT NOT NULL DEFAULT 'public', org_visibility INTEGER NOT NULL DEFAULT 1, password_hash TEXT NOT NULL, password_changed_at TIMESTAMP, temporary_password INTEGER NOT NULL DEFAULT 0, api_token_hash TEXT NOT NULL DEFAULT '', verified INTEGER NOT NULL DEFAULT 0, suspended INTEGER NOT NULL DEFAULT 0, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, last_active_at TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS avatars (owner_type TEXT NOT NULL, owner_id TEXT NOT NULL, type TEXT NOT NULL DEFAULT 'gravatar', extension TEXT NOT NULL DEFAULT '', updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (owner_type, owner_id))`,
	`CREATE TABLE IF NOT EXISTS account_login_failures (kind TEXT NOT NULL, account_id TEXT NOT NULL, failed_at TIMESTAMP NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS account_login_locks (kind TEXT NOT NULL, account_id TEXT NOT NULL, locked_until TIMESTAMP, permanent INTEGER NOT NULL DEFAULT 0, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (kind, account_id))`,
	`CREATE TABLE IF NOT EXISTS user_preferences (user_id TEXT PRIMARY KEY, show_email INTEGER NOT NULL DEFAULT 0, show_activity INTEGER NOT NULL DEFAULT 1, show_orgs INTEGER NOT NULL DEFAULT 1, searchable INTEGER NOT NULL DEFAULT 1, email_security INTEGER NOT NULL DEFAULT 1, email_mentions INTEGER NOT NULL DEFAULT 1, email_updates INTEGER NOT NULL DEFAULT 1, email_digest TEXT NOT NULL DEFAULT 'weekly', push_enabled INTEGER NOT NULL DEFAULT 0, push_mentions INTEGER NOT NULL DEFAULT 1, theme TEXT NOT NULL DEFAULT 'dark', font_size TEXT NOT NULL DEFAULT 'medium', reduce_motion INTEGER NOT NULL DEFAULT 0, date_format TEXT NOT NULL DEFAULT 'auto', time_format TEXT NOT NULL DEFAULT 'auto', notifications VARCHAR(16384) NOT NULL DEFAULT '{}', updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS name_registry (name TEXT PRIMARY KEY, owner_type TEXT NOT NULL, owner_id TEXT NOT NULL, UNIQUE(owner_type, owner_id))`,
	`CREATE TABLE IF NOT EXISTS user_sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, csrf_hash TEXT NOT NULL, ip_address TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, expires_at TIMESTAMP NOT NULL, last_active_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, must_change_password INTEGER NOT NULL DEFAULT 0)`,
	`CREATE TABLE IF NOT EXISTS admin_invites (id TEXT NOT NULL DEFAULT '', token_hash TEXT PRIMARY KEY, username TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL, max_uses INTEGER NOT NULL DEFAULT 1, use_count INTEGER NOT NULL DEFAULT 0, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, expires_at TIMESTAMP, revoked_at TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS user_invites (id TEXT NOT NULL DEFAULT '', token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL DEFAULT '', username TEXT NOT NULL, email TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL, max_uses INTEGER NOT NULL DEFAULT 1, use_count INTEGER NOT NULL DEFAULT 0, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, expires_at TIMESTAMP NOT NULL, revoked_at TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS user_email_verifications (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, user_type TEXT NOT NULL DEFAULT 'user', email TEXT NOT NULL, email_type TEXT NOT NULL DEFAULT 'account', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, expires_at TIMESTAMP NOT NULL, verified_at TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS org_emails (org_id TEXT PRIMARY KEY, email TEXT NOT NULL DEFAULT '', verified_at TIMESTAMP, pending_email TEXT NOT NULL DEFAULT '', pending_token_hash TEXT NOT NULL DEFAULT '', pending_expires_at TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS user_password_resets (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, expires_at TIMESTAMP NOT NULL, used_at TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS push_subscriptions (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, endpoint TEXT NOT NULL UNIQUE, p256dh TEXT NOT NULL, auth TEXT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, last_used_at TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS tokens (id INTEGER PRIMARY KEY AUTOINCREMENT, owner_type TEXT NOT NULL, owner_id TEXT NOT NULL, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, token_prefix TEXT NOT NULL, token_last4 TEXT NOT NULL DEFAULT '', scope TEXT NOT NULL DEFAULT 'global', agent_id TEXT, expires_at TIMESTAMP, last_used_at TIMESTAMP, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(owner_type, owner_id, name))`,
	`CREATE TABLE IF NOT EXISTS organizations (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, display_name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', website TEXT NOT NULL DEFAULT '', location TEXT NOT NULL DEFAULT '', visibility TEXT NOT NULL DEFAULT 'public', owner_id TEXT NOT NULL DEFAULT '', default_member_role TEXT NOT NULL DEFAULT 'member', require_2fa INTEGER NOT NULL DEFAULT 0, custom_domain TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, created_by TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS org_members (org_id TEXT NOT NULL, user_id TEXT NOT NULL, role TEXT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (org_id, user_id))`,
	`CREATE TABLE IF NOT EXISTS org_preferences (org_id TEXT PRIMARY KEY, show_members INTEGER NOT NULL DEFAULT 1, show_activity INTEGER NOT NULL DEFAULT 1, notify_security INTEGER NOT NULL DEFAULT 1, notify_member_joined INTEGER NOT NULL DEFAULT 1, notify_member_left INTEGER NOT NULL DEFAULT 1, notify_role_changed INTEGER NOT NULL DEFAULT 1, notify_token_activity INTEGER NOT NULL DEFAULT 1, notify_activity_summary INTEGER NOT NULL DEFAULT 0, notify_billing INTEGER NOT NULL DEFAULT 1, use_owner_email INTEGER NOT NULL DEFAULT 1, notify_new_member INTEGER NOT NULL DEFAULT 1, notify_member_leave INTEGER NOT NULL DEFAULT 1, notify_role_change INTEGER NOT NULL DEFAULT 1, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS org_invites (id TEXT NOT NULL DEFAULT '', token_hash TEXT PRIMARY KEY, org_id TEXT NOT NULL, email TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT 'member', created_by TEXT NOT NULL, expires_at TIMESTAMP NOT NULL, accepted_at TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS org_creation_invites (token_hash TEXT PRIMARY KEY, created_by TEXT NOT NULL, expires_at TIMESTAMP NOT NULL, accepted_at TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS custom_domains (id TEXT PRIMARY KEY, owner_type TEXT NOT NULL, owner_id TEXT NOT NULL, domain TEXT NOT NULL UNIQUE, is_apex INTEGER NOT NULL DEFAULT 0, is_wildcard INTEGER NOT NULL DEFAULT 0, verification_status TEXT NOT NULL DEFAULT 'pending', verification_token TEXT NOT NULL, verified_at TIMESTAMP, last_check_at TIMESTAMP, check_count INTEGER NOT NULL DEFAULT 0, ssl_enabled INTEGER NOT NULL DEFAULT 0, ssl_status TEXT NOT NULL DEFAULT 'none', ssl_challenge TEXT, ssl_provider TEXT, ssl_credentials TEXT, ssl_cert_pem TEXT, ssl_key_pem TEXT, ssl_issued_at TIMESTAMP, ssl_expires_at TIMESTAMP, ssl_last_error TEXT, status TEXT NOT NULL DEFAULT 'pending', suspended_reason TEXT, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE INDEX IF NOT EXISTS idx_custom_domains_owner ON custom_domains(owner_type, owner_id)`,
	`CREATE INDEX IF NOT EXISTS idx_custom_domains_status ON custom_domains(status)`,
	`CREATE INDEX IF NOT EXISTS idx_custom_domains_ssl_expires ON custom_domains(ssl_expires_at)`,
	`CREATE TABLE IF NOT EXISTS custom_domain_audit (id TEXT PRIMARY KEY, domain_id TEXT REFERENCES custom_domains(id) ON DELETE SET NULL, domain_name TEXT NOT NULL, action TEXT NOT NULL, actor_type TEXT NOT NULL, actor_id TEXT, details TEXT, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE INDEX IF NOT EXISTS idx_domain_audit_domain ON custom_domain_audit(domain_id)`,
	`CREATE TABLE IF NOT EXISTS custom_domain_acme_cache (cache_key TEXT PRIMARY KEY, ciphertext BLOB NOT NULL, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	// v0.1.0 - Persist per-group emergency moderation and non-member sender overrides.
	`CREATE TABLE IF NOT EXISTS groups (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, description TEXT NOT NULL DEFAULT '', visibility TEXT NOT NULL DEFAULT 'public', membership_moderated INTEGER NOT NULL DEFAULT 0, moderated INTEGER NOT NULL DEFAULT 0, posting_policy TEXT NOT NULL DEFAULT 'open', non_member_policy TEXT NOT NULL DEFAULT 'hold', emergency_moderation INTEGER NOT NULL DEFAULT 0, notify_rejections INTEGER NOT NULL DEFAULT 1, org_id TEXT NOT NULL DEFAULT '', peering_enabled INTEGER NOT NULL DEFAULT 1, default_delivery_mode TEXT NOT NULL DEFAULT 'realtime', high_water INTEGER NOT NULL DEFAULT 0, low_water INTEGER NOT NULL DEFAULT 0, retention_days INTEGER NOT NULL DEFAULT 0, reply_to TEXT NOT NULL DEFAULT '', max_message_bytes BIGINT NOT NULL DEFAULT 0, allowed_mime_types TEXT NOT NULL DEFAULT '[]', welcome_template TEXT, goodbye_template TEXT, autoresponse_template TEXT, announcement_only INTEGER NOT NULL DEFAULT 0, header_prefix TEXT NOT NULL DEFAULT '', footer_text TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS group_sender_rules (id TEXT PRIMARY KEY, group_id TEXT NOT NULL, sender_pattern TEXT NOT NULL, action TEXT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE INDEX IF NOT EXISTS idx_group_sender_rules_group ON group_sender_rules(group_id, action)`,
	`CREATE TABLE IF NOT EXISTS group_digest_settings (group_id TEXT PRIMARY KEY, window TEXT NOT NULL DEFAULT 'daily', count_threshold INTEGER NOT NULL DEFAULT 0, size_threshold_bytes BIGINT NOT NULL DEFAULT 0)`,
	`CREATE TABLE IF NOT EXISTS subscriptions (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, group_id TEXT NOT NULL, delivery_mode TEXT NOT NULL DEFAULT 'realtime', tag_preferences TEXT NOT NULL DEFAULT '[]', confirmed INTEGER NOT NULL DEFAULT 0, request_comment TEXT NOT NULL DEFAULT '', membership_status TEXT NOT NULL DEFAULT 'active', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE (user_id, group_id))`,
	`CREATE TABLE IF NOT EXISTS subscription_confirmations (token_hash TEXT PRIMARY KEY, subscription_id TEXT NOT NULL UNIQUE, expires_at TIMESTAMP NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS email_command_confirmations (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, group_id TEXT NOT NULL, action TEXT NOT NULL, delivery_mode TEXT NOT NULL DEFAULT '', expires_at TIMESTAMP NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS outbound_deliveries (id TEXT PRIMARY KEY, message_id TEXT NOT NULL, group_id TEXT NOT NULL, user_id TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, last_error TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE (message_id, user_id))`,
	`CREATE TABLE IF NOT EXISTS digest_queue (id TEXT PRIMARY KEY, message_id TEXT NOT NULL, group_id TEXT NOT NULL, user_id TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, last_error TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE (message_id, group_id, user_id))`,
	`CREATE INDEX IF NOT EXISTS idx_digest_queue_due ON digest_queue(next_attempt_at, created_at, id)`,
	`CREATE TABLE IF NOT EXISTS article_delivery_fanout (message_id TEXT NOT NULL, group_id TEXT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, delivered_at TIMESTAMP, PRIMARY KEY (message_id, group_id))`,
	`CREATE INDEX IF NOT EXISTS idx_outbound_deliveries_due ON outbound_deliveries(next_attempt_at, created_at)`,
	`CREATE TABLE IF NOT EXISTS articles (message_id TEXT PRIMARY KEY, subject TEXT NOT NULL DEFAULT '', sender TEXT NOT NULL DEFAULT '', body_path TEXT NOT NULL, headers TEXT NOT NULL DEFAULT '', origin TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'active', expires_at TIMESTAMP, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, author_user_id TEXT NOT NULL DEFAULT '')`,
	`CREATE TABLE IF NOT EXISTS group_articles (group_id TEXT NOT NULL, message_id TEXT NOT NULL, article_number INTEGER NOT NULL, PRIMARY KEY (group_id, message_id), UNIQUE (group_id, article_number))`,
	`CREATE TABLE IF NOT EXISTS article_message_ids (message_id TEXT PRIMARY KEY, first_seen_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS moderators (user_id TEXT NOT NULL, group_id TEXT NOT NULL, granted_by TEXT NOT NULL, granted_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (user_id, group_id))`,
	`CREATE TABLE IF NOT EXISTS peers (id TEXT PRIMARY KEY, hostname TEXT NOT NULL, port INTEGER NOT NULL, tls INTEGER NOT NULL DEFAULT 1, direction TEXT NOT NULL, auth_user TEXT NOT NULL DEFAULT '', auth_pass_ciphertext BLOB, wildmat TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE (hostname, port))`,
	`CREATE TABLE IF NOT EXISTS peer_outbound_deliveries (id TEXT PRIMARY KEY, peer_id TEXT NOT NULL, message_id TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, last_error TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE (peer_id, message_id))`,
	`CREATE INDEX IF NOT EXISTS idx_peer_outbound_deliveries_due ON peer_outbound_deliveries(next_attempt_at, created_at)`,
	`CREATE TABLE IF NOT EXISTS peer_sync_state (peer_id TEXT PRIMARY KEY, last_pull_at TIMESTAMP NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS peer_control_messages (id TEXT PRIMARY KEY, message_id TEXT NOT NULL UNIQUE, peer_id TEXT NOT NULL, control_type TEXT NOT NULL, control_value TEXT NOT NULL DEFAULT '', article TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, reviewed_at TIMESTAMP, reviewed_by TEXT NOT NULL DEFAULT '')`,
	`CREATE INDEX IF NOT EXISTS idx_peer_control_messages_status ON peer_control_messages(status, created_at)`,
	`CREATE TABLE IF NOT EXISTS moderation_queue (id TEXT PRIMARY KEY, group_id TEXT NOT NULL, message_id TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', reason TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, reviewed_at TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS moderation_link_tokens (token_hash TEXT PRIMARY KEY, queue_id TEXT NOT NULL, group_id TEXT NOT NULL, user_id TEXT NOT NULL, decision TEXT NOT NULL, expires_at TIMESTAMP NOT NULL, consumed_at TIMESTAMP, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE INDEX IF NOT EXISTS idx_moderation_link_tokens_expiry ON moderation_link_tokens(expires_at)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_moderation_queue_group_message ON moderation_queue(group_id, message_id)`,
	`CREATE TABLE IF NOT EXISTS audit_logs (id TEXT PRIMARY KEY, actor_id TEXT NOT NULL DEFAULT '', event TEXT NOT NULL, resource_type TEXT NOT NULL, resource_id TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS config (key VARCHAR(255) PRIMARY KEY, value TEXT NOT NULL, revision BIGINT NOT NULL DEFAULT 1, updated_by VARCHAR(255) NOT NULL DEFAULT 'admin', updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS config_meta (id INTEGER PRIMARY KEY CHECK (id = 1), version BIGINT NOT NULL DEFAULT 0, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS secrets (key VARCHAR(512) PRIMARY KEY, value_enc TEXT NOT NULL, version BIGINT NOT NULL DEFAULT 1, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_by VARCHAR(63) NOT NULL DEFAULT '')`,
	`CREATE TABLE IF NOT EXISTS secrets_meta (id INTEGER PRIMARY KEY CHECK (id = 1), version BIGINT NOT NULL DEFAULT 0, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS app_secret_revocations (name TEXT NOT NULL, version INTEGER NOT NULL, node_id TEXT NOT NULL, revoked_at TEXT NOT NULL, PRIMARY KEY (name, version, node_id))`,
	`CREATE TABLE IF NOT EXISTS cluster_nodes (id VARCHAR(63) PRIMARY KEY, display_name VARCHAR(80) NOT NULL, hostname VARCHAR(255) NOT NULL, ip_address VARCHAR(128) NOT NULL DEFAULT '', public_url VARCHAR(2048) NOT NULL DEFAULT '', version VARCHAR(64) NOT NULL DEFAULT '', commit_hash VARCHAR(64) NOT NULL DEFAULT '', status VARCHAR(16) NOT NULL DEFAULT 'healthy', last_heartbeat TIMESTAMP NOT NULL, joined_at TIMESTAMP NOT NULL, system_info TEXT NOT NULL DEFAULT '{}', installation_secret_version INTEGER NOT NULL DEFAULT 0, server_security_encryption_key_version INTEGER NOT NULL DEFAULT 0, cookie_signing_key_version INTEGER NOT NULL DEFAULT 0, csrf_token_secret_version INTEGER NOT NULL DEFAULT 0, learned_origins_version TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS cluster_locks (lock_key VARCHAR(255) PRIMARY KEY, owner VARCHAR(63) NOT NULL, acquired_at TIMESTAMP NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS cluster_state (key VARCHAR(255) NOT NULL, node_id VARCHAR(255) NOT NULL DEFAULT '', value TEXT NOT NULL, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (key, node_id))`,
	`CREATE INDEX IF NOT EXISTS idx_cluster_nodes_heartbeat ON cluster_nodes(last_heartbeat)`,
	`CREATE TABLE IF NOT EXISTS cluster_join_tokens (id VARCHAR(36) PRIMARY KEY, token_hash VARCHAR(64) NOT NULL UNIQUE, created_by VARCHAR(63) NOT NULL, hostname VARCHAR(253) NOT NULL DEFAULT '', label VARCHAR(80) NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL, expires_at TIMESTAMP NOT NULL, used_at TIMESTAMP, used_by VARCHAR(63) NOT NULL DEFAULT '', lockout_until TIMESTAMP)`,
	`CREATE TABLE IF NOT EXISTS learned_origins (host TEXT PRIMARY KEY, scheme TEXT NOT NULL DEFAULT 'https' CHECK (scheme IN ('http', 'https')), first_seen INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), observed_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), source TEXT NOT NULL DEFAULT 'trusted_proxy')`,
	`CREATE INDEX IF NOT EXISTS idx_learned_origins_observed ON learned_origins(observed_at)`,
	`CREATE TABLE IF NOT EXISTS backups (id INTEGER PRIMARY KEY AUTOINCREMENT, filename TEXT NOT NULL UNIQUE, filepath TEXT NOT NULL, size_bytes INTEGER NOT NULL, type TEXT NOT NULL DEFAULT 'auto', created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), checksum TEXT, notes TEXT)`,
	`CREATE INDEX IF NOT EXISTS idx_backups_created ON backups(created_at)`,
	`CREATE TABLE IF NOT EXISTS webhooks (id TEXT PRIMARY KEY, endpoint_url TEXT NOT NULL, secret_ciphertext BLOB NOT NULL, events TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	// v0.1.2 - Persist webhook delivery retries and bounded administrator history.
	`CREATE TABLE IF NOT EXISTS webhook_deliveries (id TEXT PRIMARY KEY, webhook_id TEXT NOT NULL, event TEXT NOT NULL, payload TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, last_status INTEGER NOT NULL DEFAULT 0, last_error TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
	`CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_due ON webhook_deliveries(status, next_attempt_at, created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_history ON webhook_deliveries(webhook_id, created_at DESC)`,
	`CREATE TABLE IF NOT EXISTS scheduler_tasks (id TEXT PRIMARY KEY, name TEXT NOT NULL, task_type TEXT NOT NULL DEFAULT 'global', enabled INTEGER NOT NULL DEFAULT 1, schedule TEXT NOT NULL, last_run INTEGER, next_run INTEGER, last_status TEXT, last_error TEXT, run_count INTEGER NOT NULL DEFAULT 0, fail_count INTEGER NOT NULL DEFAULT 0, locked_by TEXT, locked_at INTEGER)`,
	`CREATE TABLE IF NOT EXISTS scheduler_history (id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL, started_at INTEGER NOT NULL, finished_at INTEGER, status TEXT NOT NULL, error TEXT, duration_ms INTEGER)`,
	`CREATE INDEX IF NOT EXISTS idx_scheduler_history_task_started ON scheduler_history(task_id, started_at DESC)`,
	`CREATE INDEX IF NOT EXISTS idx_scheduler_history_started ON scheduler_history(started_at)`,
	`CREATE TABLE IF NOT EXISTS update_check_state (id TEXT PRIMARY KEY, channel TEXT NOT NULL, current_version TEXT NOT NULL, latest_version TEXT NOT NULL, available INTEGER NOT NULL, checked_at INTEGER NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS idx_group_articles_number ON group_articles(group_id, article_number)`,
	`CREATE INDEX IF NOT EXISTS idx_articles_state_date ON articles(state, created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_subscriptions_group ON subscriptions(group_id, confirmed)`,
	`CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id)`,
	`CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions(expires_at)`,
	`CREATE INDEX IF NOT EXISTS idx_user_invites_expires ON user_invites(expires_at)`,
	`CREATE INDEX IF NOT EXISTS idx_user_email_verifications_expires ON user_email_verifications(expires_at)`,
	`CREATE INDEX IF NOT EXISTS idx_user_password_resets_expires ON user_password_resets(expires_at)`,
	`CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_type, user_id)`,
	`CREATE INDEX IF NOT EXISTS idx_trusted_devices_user ON trusted_devices(user_type, user_id)`,
	`CREATE INDEX IF NOT EXISTS idx_trusted_devices_expires ON trusted_devices(expires_at)`,
	`CREATE INDEX IF NOT EXISTS idx_tokens_hash ON tokens(token_hash)`,
	`CREATE INDEX IF NOT EXISTS idx_tokens_owner ON tokens(owner_type, owner_id)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON users(LOWER(username))`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON users(LOWER(email))`,
	`CREATE INDEX IF NOT EXISTS idx_account_login_failures_lookup ON account_login_failures(kind, account_id, failed_at)`,
}

var userOwnedTables = map[string]struct{}{
	"user_consents": {},
	"avatars":       {}, "password_history": {}, "server_roles": {},
	"admins": {}, "admin_preferences": {}, "admin_notifications": {}, "admin_username_migrations": {}, "admin_recovery_keys": {}, "admin_credential_recovery_steps": {}, "user_recovery_keys": {}, "user_totp_secrets": {}, "admin_invites": {},
	"users": {}, "user_preferences": {}, "user_notifications": {}, "name_registry": {}, "user_sessions": {}, "user_invites": {},
	"account_login_failures": {}, "account_login_locks": {},
	"user_email_verifications": {}, "user_password_resets": {}, "tokens": {}, "totp_secrets": {},
	"passkeys": {}, "trusted_devices": {}, "push_subscriptions": {}, "organizations": {}, "orgs": {}, "org_members": {},
	"external_identities": {},
	"org_preferences":     {}, "org_invites": {}, "org_creation_invites": {}, "org_emails": {}, "custom_domains": {},
	"custom_domain_audit": {}, "custom_domain_acme_cache": {}, "subscriptions": {},
	"subscription_confirmations": {}, "email_command_confirmations": {}, "outbound_deliveries": {}, "digest_queue": {}, "moderators": {},
}

var serverOwnedTables = map[string]struct{}{
	"captcha_challenges": {}, "compliance_audit": {}, "compliance_breaches": {}, "compliance_reports": {},
	"ip_blocks": {}, "partial_sessions": {}, "security_reports": {}, "security_settings": {}, "security_thanks": {}, "webhook_deliveries": {}, "dkim_signing_keys": {}, "dkim_domains": {},
	"rate_limits": {}, "admin_sessions": {}, "audit_log": {}, "audit_logs": {}, "learned_origins": {},
	"config": {}, "config_meta": {}, "secrets": {}, "secrets_meta": {},
	"scheduler_tasks": {}, "scheduler_history": {}, "update_check_state": {}, "backups": {}, "app_secrets": {},
	"app_secret_revocations": {}, "cluster_locks": {}, "cluster_nodes": {}, "cluster_join_tokens": {}, "cluster_state": {}, "groups": {}, "group_digest_settings": {}, "group_sender_rules": {}, "articles": {},
	"group_articles": {}, "article_message_ids": {}, "peers": {}, "peer_outbound_deliveries": {}, "peer_sync_state": {}, "peer_control_messages": {}, "moderation_queue": {}, "moderation_link_tokens": {},
	"webhooks": {}, "group_delete_jobs": {},
	"article_delivery_fanout": {},
	"security_breaches":       {}, "security_breach_events": {},
}

func userOwnedTable(name string) bool {
	_, ok := userOwnedTables[strings.ToLower(name)]
	return ok
}

func serverOwnedTable(name string) bool {
	_, ok := serverOwnedTables[strings.ToLower(name)]
	return ok
}

func rewriteSQLIdentifiers(query string, rewrite func(string) string) string {
	var output strings.Builder
	output.Grow(len(query))
	for index := 0; index < len(query); {
		if query[index] == '\'' || query[index] == '"' || query[index] == '`' {
			quote := query[index]
			output.WriteByte(query[index])
			index++
			for index < len(query) {
				character := query[index]
				output.WriteByte(character)
				index++
				if character == quote {
					if index < len(query) && query[index] == quote {
						output.WriteByte(query[index])
						index++
						continue
					}
					break
				}
			}
			continue
		}
		if query[index] == '-' && index+1 < len(query) && query[index+1] == '-' {
			for index < len(query) && query[index] != '\n' {
				output.WriteByte(query[index])
				index++
			}
			continue
		}
		if query[index] == '/' && index+1 < len(query) && query[index+1] == '*' {
			output.WriteString("/*")
			index += 2
			for index < len(query) {
				if index+1 < len(query) && query[index] == '*' && query[index+1] == '/' {
					output.WriteString("*/")
					index += 2
					break
				}
				output.WriteByte(query[index])
				index++
			}
			continue
		}
		if isSQLIdentifierStart(query[index]) {
			end := index + 1
			for end < len(query) && isSQLIdentifierPart(query[end]) {
				end++
			}
			output.WriteString(rewrite(query[index:end]))
			index = end
			continue
		}
		output.WriteByte(query[index])
		index++
	}
	return output.String()
}

func isSQLIdentifierStart(value byte) bool {
	return value == '_' || value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
}

func isSQLIdentifierPart(value byte) bool {
	return isSQLIdentifierStart(value) || value >= '0' && value <= '9'
}

func schemaTableName(statement string) string {
	fields := strings.Fields(strings.TrimSpace(statement))
	for index, field := range fields {
		if strings.EqualFold(field, "TABLE") {
			index++
			for index < len(fields) && (strings.EqualFold(fields[index], "IF") || strings.EqualFold(fields[index], "NOT") || strings.EqualFold(fields[index], "EXISTS")) {
				index++
			}
			if index < len(fields) {
				return strings.Trim(fields[index], "`\";(")
			}
		}
		if strings.EqualFold(field, "ON") && index+1 < len(fields) {
			name := strings.SplitN(fields[index+1], "(", 2)[0]
			return strings.Trim(name, "`\";,")
		}
	}
	return ""
}

func Open(ctx context.Context, driver, dsn, dataDir string) (*Store, error) {
	return openStore(ctx, driver, dsn, dataDir, nil)
}

func openStore(ctx context.Context, driver, dsn, dataDir string, databaseConnector sqldriver.Connector) (*Store, error) {
	driver = driverFromURL(driver, dsn)
	driver = normalizeDriver(driver)
	if driver == "mysql" && (strings.HasPrefix(strings.ToLower(dsn), "mysql://") || strings.HasPrefix(strings.ToLower(dsn), "mariadb://")) {
		var err error
		dsn, err = mysqlDSNFromURL(dsn)
		if err != nil {
			return nil, fmt.Errorf("parse MySQL database URL: %w", err)
		}
	}
	if driver == "sqlserver" && strings.HasPrefix(strings.ToLower(dsn), "mssql://") {
		dsn = "sqlserver://" + dsn[len("mssql://"):]
	}
	if driver == "sqlite" && dsn == "" {
		if err := ensureDir(dataDir); err != nil {
			return nil, err
		}
		dsn = filepath.Join(dataDir, "server.db")
	}
	if driver == "mongodb" {
		return nil, errors.New("MongoDB is project-specific only; the standard usenexus schema requires SQLite, libSQL, PostgreSQL, MySQL/MariaDB, or MSSQL")
	}
	if driver != "sqlite" && driver != "pgx" && driver != "mysql" && driver != "sqlserver" && driver != "libsql" {
		return nil, fmt.Errorf("unsupported database driver %q", driver)
	}
	databaseDir := dataDir
	if driver == "sqlite" && dsn != ":memory:" {
		databaseDir = filepath.Dir(sqlitePathFromDSN(dsn))
	}
	observer := &dbMetricObserver{}
	if driver == "sqlite" {
		if databaseDir == "" {
			return nil, errors.New("SQLite database directory is required")
		}
		if err := ensureDir(databaseDir); err != nil {
			return nil, err
		}
		serverPath := dsn
		if serverPath == "" || serverPath == ":memory:" {
			serverPath = filepath.Join(databaseDir, "server.db")
		}
		usersPath := filepath.Join(databaseDir, "users.db")
		serverDB, err := openDatabase(ctx, driver, sqliteDataSource(serverPath, true), observer)
		if err != nil {
			return nil, err
		}
		usersDB, err := openDatabase(ctx, driver, sqliteDataSource(usersPath, true), observer)
		if err != nil {
			_ = serverDB.Close()
			return nil, err
		}
		serverDB.SetMaxOpenConns(1)
		serverDB.SetMaxIdleConns(1)
		usersDB.SetMaxOpenConns(1)
		usersDB.SetMaxIdleConns(1)
		legacy, err := hasLegacyCombinedUserData(ctx, serverDB)
		if err != nil {
			_ = serverDB.Close()
			_ = usersDB.Close()
			return nil, err
		}
		if legacy {
			_ = serverDB.Close()
			_ = usersDB.Close()
			return nil, fmt.Errorf("the existing server.db contains user-owned tables; preserve it and run the one-time manual data adoption command before starting this version")
		}
		if err := ensureSchema(ctx, serverDB, driver, "server"); err != nil {
			_ = serverDB.Close()
			_ = usersDB.Close()
			return nil, err
		}
		if err := ensureSchema(ctx, usersDB, driver, "users"); err != nil {
			_ = serverDB.Close()
			_ = usersDB.Close()
			return nil, err
		}
		serverRead, err := openDatabase(ctx, driver, sqliteDataSource(serverPath, false), observer)
		if err != nil {
			_ = serverDB.Close()
			_ = usersDB.Close()
			return nil, err
		}
		usersRead, err := openDatabase(ctx, driver, sqliteDataSource(usersPath, false), observer)
		if err != nil {
			_ = serverDB.Close()
			_ = usersDB.Close()
			_ = serverRead.Close()
			return nil, err
		}
		if _, err := serverRead.ExecContext(ctx, `PRAGMA query_only = ON`); err != nil {
			_ = serverDB.Close()
			_ = usersDB.Close()
			_ = serverRead.Close()
			_ = usersRead.Close()
			return nil, fmt.Errorf("make server read handle query-only: %w", err)
		}
		if _, err := usersRead.ExecContext(ctx, `PRAGMA query_only = ON`); err != nil {
			_ = serverDB.Close()
			_ = usersDB.Close()
			_ = serverRead.Close()
			_ = usersRead.Close()
			return nil, fmt.Errorf("make users read handle query-only: %w", err)
		}
		combined, err := serverRead.Conn(ctx)
		if err != nil {
			_ = serverDB.Close()
			_ = usersDB.Close()
			_ = serverRead.Close()
			_ = usersRead.Close()
			return nil, err
		}
		if _, err := combined.ExecContext(ctx, `ATTACH DATABASE ? AS usersdb`, usersPath); err != nil {
			_ = combined.Close()
			_ = serverDB.Close()
			_ = usersDB.Close()
			_ = serverRead.Close()
			_ = usersRead.Close()
			return nil, fmt.Errorf("attach users database for combined reads: %w", err)
		}
		if _, err := combined.ExecContext(ctx, `PRAGMA query_only = ON`); err != nil {
			_ = combined.Close()
			_ = serverDB.Close()
			_ = usersDB.Close()
			_ = serverRead.Close()
			_ = usersRead.Close()
			return nil, err
		}
		store := &Store{serverWriteDB: serverDB, usersWriteDB: usersDB, serverReadDB: serverRead, usersReadDB: usersRead, combinedRead: combined, driver: driver, metrics: observer, dataDir: databaseDir, serverPath: sqlitePathFromDSN(serverPath), usersPath: usersPath, defaultUserRole: "user"}
		if err := store.initializeRateLimits(ctx); err != nil {
			_ = store.Close()
			return nil, err
		}
		return store, nil
	}
	db, err := openDatabaseWithConnector(ctx, driver, dsn, observer, databaseConnector)
	if err != nil {
		return nil, err
	}
	if err := ensureSchema(ctx, db, driver, "shared"); err != nil {
		_ = db.Close()
		return nil, err
	}
	store := &Store{serverWriteDB: db, usersWriteDB: db, serverReadDB: db, usersReadDB: db, driver: driver, postgresAdvisoryLocks: driver == "pgx", metrics: observer, dataDir: databaseDir, defaultUserRole: "user"}
	if err := store.initializeRateLimits(ctx); err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}

// OpenConfigured opens the configured SQL database, applying remote credentials from config.
func OpenConfigured(ctx context.Context, cfg config.Config, configDir, dataDir string) (*Store, error) {
	driver, dsn, err := DatabaseConnection(ctx, cfg.Database, configDir, dataDir)
	if err != nil {
		return nil, errorForDatabaseSettings(err)
	}
	var connector sqldriver.Connector
	if driver == "sqlserver" && strings.TrimSpace(cfg.Database.URL) == "" && strings.TrimSpace(cfg.Database.DSN) == "" && cfg.Database.SSLCert != "" {
		connector, err = sqlServerClientCertificateConnector(dsn, cfg.Database, configDir)
		if err != nil {
			return nil, errorForDatabaseSettings(err)
		}
	}
	path := strings.TrimSpace(cfg.Database.Cache.Path)
	if path == "" {
		path = filepath.Join(dataDir, "db", "cache.db")
	}
	path = strings.ReplaceAll(path, "{data_dir}", dataDir)
	path = strings.ReplaceAll(path, "${DATA_DIR}", dataDir)
	if !filepath.IsAbs(path) {
		path = filepath.Join(configDir, path)
	}
	syncEvery := 30 * time.Second
	if value := strings.TrimSpace(cfg.Database.Cache.SyncInterval); value != "" {
		syncEvery, err = time.ParseDuration(value)
		if err != nil || syncEvery <= 0 {
			return nil, errors.New("db.cache.sync_interval must be a positive duration")
		}
	}
	maxAge := time.Hour
	if value := strings.TrimSpace(cfg.Database.Cache.MaxAge); value != "" {
		maxAge, err = time.ParseDuration(value)
		if err != nil || maxAge <= 0 {
			return nil, errors.New("db.cache.max_age must be a positive duration")
		}
	}
	opened, err := openStore(ctx, driver, dsn, dataDir, connector)
	if err != nil {
		if normalizeDriver(driver) != "sqlite" && isDatabaseConnectionError(err) {
			return openDegradedStore(ctx, driver, dsn, dataDir, path, syncEvery, maxAge, connector)
		}
		return nil, err
	}
	if opened.driver == "sqlite" {
		return opened, nil
	}
	if err := opened.configureMirror(ctx, path, syncEvery, maxAge); err != nil {
		_ = opened.Close()
		return nil, err
	}
	return opened, nil
}

func openDegradedStore(ctx context.Context, driver, dsn, dataDir, mirrorPath string, syncEvery, maxAge time.Duration, connector sqldriver.Connector) (*Store, error) {
	driver = normalizeDriver(driverFromURL(driver, dsn))
	if driver == "mysql" && (strings.HasPrefix(strings.ToLower(dsn), "mysql://") || strings.HasPrefix(strings.ToLower(dsn), "mariadb://")) {
		var err error
		dsn, err = mysqlDSNFromURL(dsn)
		if err != nil {
			return nil, err
		}
	}
	if driver == "sqlserver" && strings.HasPrefix(strings.ToLower(dsn), "mssql://") {
		dsn = "sqlserver://" + dsn[len("mssql://"):]
	}
	observer := &dbMetricObserver{}
	remote, err := openDatabaseWithoutPing(ctx, driver, dsn, observer, connector)
	if err != nil {
		return nil, fmt.Errorf("open remote database handle after connection failure: %w", err)
	}
	store := &Store{serverWriteDB: remote, usersWriteDB: remote, serverReadDB: remote, usersReadDB: remote, driver: driver, metrics: observer, dataDir: dataDir, defaultUserRole: "user", degraded: true}
	if err := store.openExistingMirror(ctx, mirrorPath, syncEvery, maxAge); err != nil {
		_ = remote.Close()
		return nil, fmt.Errorf("remote database is unavailable and the local mirror cannot serve: %w", err)
	}
	return store, nil
}

func sqlServerClientCertificateConnector(dsn string, database config.DatabaseConfig, configDir string) (sqldriver.Connector, error) {
	certPath, err := resolveDatabaseTLSFile(configDir, database.SSLCert, "db.ssl_cert")
	if err != nil {
		return nil, err
	}
	keyPath, err := resolveDatabaseTLSFile(configDir, database.SSLKey, "db.ssl_key")
	if err != nil {
		return nil, err
	}
	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, errors.New("db.ssl_cert and db.ssl_key are invalid")
	}
	parsed, err := msdsn.Parse(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse SQL Server TLS settings: %w", err)
	}
	if parsed.TLSConfig == nil {
		return nil, errors.New("SQL Server client certificates require TLS to be enabled")
	}
	parsed.TLSConfig.Certificates = []tls.Certificate{certificate}
	return mssql.NewConnectorConfig(parsed), nil
}

func driverFromURL(driver, dsn string) string {
	parsed, err := url.Parse(dsn)
	if err != nil {
		return driver
	}
	switch strings.ToLower(parsed.Scheme) {
	case "file":
		return "sqlite"
	case "libsql", "https", "http":
		return "libsql"
	case "postgres", "postgresql":
		return "pgx"
	case "mysql", "mariadb":
		return "mysql"
	case "sqlserver", "mssql":
		return "sqlserver"
	case "mongodb", "mongo", "mongodb+srv":
		return "mongodb"
	default:
		return driver
	}
}

func mysqlDSNFromURL(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	configuration := mysql.NewConfig()
	if parsed.User != nil {
		configuration.User = parsed.User.Username()
		configuration.Passwd, _ = parsed.User.Password()
	}
	configuration.Net = "tcp"
	configuration.Addr = parsed.Host
	if parsed.Port() == "" {
		configuration.Addr = net.JoinHostPort(parsed.Hostname(), "3306")
	}
	configuration.DBName = strings.TrimPrefix(parsed.Path, "/")
	if parsed.Hostname() == "" || configuration.DBName == "" {
		return "", errors.New("MySQL URL requires a host and database name")
	}
	configuration.ParseTime = true
	configuration.Params = make(map[string]string)
	query := parsed.Query()
	tlsMode := ""
	if value := query.Get("tls"); value != "" {
		switch strings.ToLower(value) {
		case "false":
			tlsMode = "disable"
		case "preferred":
			tlsMode = "prefer"
		case "skip-verify":
			tlsMode = "require"
		case "true":
			tlsMode = "verify-full"
		default:
			return "", errors.New("invalid MySQL TLS URL option")
		}
		query.Del("tls")
	} else if value := query.Get("sslmode"); value != "" {
		tlsMode = value
		query.Del("sslmode")
	} else if value := query.Get("ssl"); value != "" {
		switch strings.ToLower(value) {
		case "false", "disabled":
			tlsMode = "disable"
		case "optional", "preferred":
			tlsMode = "prefer"
		case "true", "required":
			tlsMode = "require"
		case "verify-full", "verify-ca":
			tlsMode = value
		default:
			return "", errors.New("invalid MySQL SSL URL option")
		}
		query.Del("ssl")
	}
	if tlsMode != "" {
		configuration.TLSConfig, err = mysqlTLSConfig(tlsMode)
		if err != nil {
			return "", err
		}
	}
	if databaseName := query.Get("database"); databaseName != "" {
		configuration.DBName = databaseName
		query.Del("database")
	}
	if parseTime := query.Get("parseTime"); parseTime != "" {
		configuration.ParseTime, err = config.ParseBool(parseTime, true)
		if err != nil {
			return "", fmt.Errorf("invalid MySQL parseTime URL value: %w", err)
		}
		query.Del("parseTime")
	}
	for key, values := range query {
		if len(values) != 0 {
			configuration.Params[key] = values[len(values)-1]
		}
	}
	if _, exists := configuration.Params["charset"]; !exists {
		configuration.Params["charset"] = "utf8mb4"
	}
	if _, exists := configuration.Params["collation"]; !exists {
		configuration.Params["collation"] = "utf8mb4_unicode_ci"
	}
	return configuration.FormatDSN(), nil
}

func sqliteDataSource(path string, write bool) string {
	var parsed *url.URL
	if strings.HasPrefix(path, "file:") {
		parsed, _ = url.Parse(path)
	} else if path == ":memory:" {
		parsed = &url.URL{Path: path}
	} else {
		parsed = &url.URL{Scheme: "file", Path: path}
	}
	if parsed == nil {
		parsed = &url.URL{Scheme: "file", Path: path}
	}
	query := parsed.Query()
	query.Add("_pragma", "busy_timeout(10000)")
	query.Add("_pragma", "foreign_keys(1)")
	query.Add("_pragma", "journal_mode(WAL)")
	query.Add("_pragma", "synchronous(NORMAL)")
	if write {
		query.Set("_txlock", "immediate")
	}
	parsed.RawQuery = query.Encode()
	if path == ":memory:" {
		return ":memory:"
	}
	return parsed.String()
}

func sqlitePathFromDSN(dsn string) string {
	if strings.HasPrefix(dsn, "file:") {
		if parsed, err := url.Parse(dsn); err == nil && parsed.Path != "" {
			return parsed.Path
		}
	}
	return dsn
}

func openDatabase(ctx context.Context, driver, dsn string, observer *dbMetricObserver) (*sql.DB, error) {
	return openDatabaseWithConnector(ctx, driver, dsn, observer, nil)
}

func openDatabaseWithoutPing(ctx context.Context, driver, dsn string, observer *dbMetricObserver, connector sqldriver.Connector) (*sql.DB, error) {
	return openDatabaseWithConnectorMode(ctx, driver, dsn, observer, connector, false)
}

func openDatabaseWithConnector(ctx context.Context, driver, dsn string, observer *dbMetricObserver, configuredConnector sqldriver.Connector) (*sql.DB, error) {
	return openDatabaseWithConnectorMode(ctx, driver, dsn, observer, configuredConnector, true)
}

func openDatabaseWithConnectorMode(ctx context.Context, driver, dsn string, observer *dbMetricObserver, configuredConnector sqldriver.Connector, ping bool) (*sql.DB, error) {
	connector := configuredConnector
	var err error
	if connector == nil {
		switch driver {
		case "sqlite":
			connector, err = sqlite.NewConnector(dsn)
		case "pgx":
			baseDriver := stdlib.GetDefaultDriver()
			driverContext, ok := baseDriver.(sqldriver.DriverContext)
			if !ok {
				return nil, errors.New("PostgreSQL driver does not support connectors")
			}
			connector, err = driverContext.OpenConnector(dsn)
		default:
			base, openErr := sql.Open(driver, dsn)
			if openErr != nil {
				return nil, fmt.Errorf("create database connector: %w", openErr)
			}
			baseDriver := base.Driver()
			_ = base.Close()
			if driverContext, ok := baseDriver.(sqldriver.DriverContext); ok {
				connector, err = driverContext.OpenConnector(dsn)
			} else {
				connector = directConnector{driver: baseDriver, dsn: dsn}
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("create database connector: %w", err)
	}
	db := sql.OpenDB(metricsConnector{Connector: connector, observer: observer})
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(30 * time.Minute)
	if !ping {
		return db, nil
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("connect to database: %w", err)
	}
	if driver == "sqlite" {
		if _, err := db.ExecContext(pingCtx, `PRAGMA journal_mode = WAL`); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("enable SQLite WAL: %w", err)
		}
		if _, err := db.ExecContext(pingCtx, `PRAGMA synchronous = NORMAL`); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("configure SQLite synchronous mode: %w", err)
		}
		if _, err := db.ExecContext(pingCtx, `PRAGMA busy_timeout = 10000`); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("configure SQLite busy timeout: %w", err)
		}
		if _, err := db.ExecContext(pingCtx, `PRAGMA foreign_keys = ON`); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("enable SQLite foreign keys: %w", err)
		}
	}
	return db, nil
}

func normalizeDriver(driver string) string {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "sqlite", "sqlite2", "sqlite3":
		return "sqlite"
	case "libsql", "turso":
		return "libsql"
	case "pgx", "postgres", "pgsql", "postgresql":
		return "pgx"
	case "mysql", "mariadb":
		return "mysql"
	case "sqlserver", "mssql":
		return "sqlserver"
	case "mongodb", "mongo", "mongodb+srv":
		return "mongodb"
	default:
		return strings.ToLower(strings.TrimSpace(driver))
	}
}

func hasLegacyCombinedUserData(ctx context.Context, db *sql.DB) (bool, error) {
	for table := range userOwnedTables {
		var found int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&found); err != nil {
			return false, err
		}
		if found == 0 {
			continue
		}
		var rows int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM `+table).Scan(&rows); err != nil {
			return false, err
		}
		if rows > 0 {
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() { s.closeErr = s.close() })
	return s.closeErr
}

func (s *Store) close() error {
	s.stopMirrorSync()
	flushErr := s.stopRateLimitFlusher()
	if s.combinedRead != nil {
		_ = s.combinedRead.Close()
	}
	for _, db := range []*sql.DB{s.serverReadDB, s.usersReadDB, s.serverWriteDB, s.usersWriteDB} {
		if db == nil || db == s.serverWriteDB || db == s.usersWriteDB {
			continue
		}
		_ = db.Close()
	}
	if s.usersWriteDB != nil && s.usersWriteDB != s.serverWriteDB {
		_ = s.usersWriteDB.Close()
	}
	if s.serverWriteDB != nil {
		if err := s.serverWriteDB.Close(); err != nil {
			return err
		}
	}
	if s.mirrorDB != nil {
		if err := s.mirrorDB.Close(); err != nil {
			return err
		}
	}
	return flushErr
}

func (s *Store) DataDirectory() string {
	if s == nil {
		return ""
	}
	return s.dataDir
}

func (s *Store) Dialect() string {
	if s == nil {
		return ""
	}
	return s.driver
}

func (s *Store) serverRead() *sql.DB {
	if s != nil && s.mirrorReadable() {
		return s.mirrorDB
	}
	if s == nil || s.serverReadDB == nil {
		return s.serverWriteDB
	}
	return s.serverReadDB
}

func (s *Store) usersRead() *sql.DB {
	if s != nil && s.mirrorReadable() {
		return s.mirrorDB
	}
	if s == nil || s.usersReadDB == nil {
		return s.usersWriteDB
	}
	return s.usersReadDB
}

func (s *Store) HasCombinedRead() bool { return s != nil && s.combinedRead != nil }

func (s *Store) SetDBMetricObserver(observer DBMetricObserver) {
	if s != nil && s.metrics != nil {
		s.metrics.set(observer)
	}
}

func ensureDir(path string) error {
	if path == "" {
		return fmt.Errorf("data directory is required for SQLite")
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	return nil
}

func ensureSchema(ctx context.Context, db *sql.DB, driver, target string) error {
	executeSchemaStatement := func(i int, statement string) error {
		if driver == "sqlite" && (strings.EqualFold(schemaTableName(statement), "config") || strings.EqualFold(schemaTableName(statement), "config_meta")) {
			return nil
		}
		table := schemaTableName(statement)
		if target == "server" && userOwnedTable(table) || target == "users" && serverOwnedTable(table) {
			return nil
		}
		if driver != "sqlite" {
			if driver == "mysql" || driver == "sqlserver" {
				statement = constrainIndexedTextColumns(statement, table, driver)
			}
			statement = rewriteSQLIdentifiers(statement, func(identifier string) string {
				if serverOwnedTable(identifier) {
					return "srv_" + identifier
				}
				if userOwnedTable(identifier) {
					return "usr_" + identifier
				}
				return identifier
			})
			statement = dialectSchema(statement, driver)
		}
		queryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, err := db.ExecContext(queryCtx, statement)
		cancel()
		if err != nil && (driver != "mysql" || !isDuplicateIndexError(err)) {
			return fmt.Errorf("initialize database schema statement %d: %w", i+1, err)
		}
		return nil
	}
	for i, statement := range schema {
		if schemaStatementIsIndex(statement) {
			continue
		}
		if err := executeSchemaStatement(i, statement); err != nil {
			return err
		}
	}
	if target != "users" {
		if err := ensureCanonicalColumnRenames(ctx, db, driver); err != nil {
			return err
		}
	}
	if target != "users" {
		if err := ensureLearnedOriginSchemeColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureSecurityReportCVEColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureIPBlockReleaseColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureClusterJoinTokenHostnameColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureAdminSessionActivityColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureAdminSessionMetadataColumns(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureAdminSessionAuthMethodColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensurePartialSessionAuthMethodColumn(ctx, db, driver); err != nil {
			return err
		}
	}
	if target == "users" || target == "shared" {
		if err := ensureTokenLast4Column(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureAdminPasswordColumns(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureAdminProfileColumns(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureEmailVerificationUserTypeColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureExternalIdentitySchema(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureAdminInviteColumns(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureUserInviteColumns(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureUserColumns(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureUserSessionPasswordColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureUserRoleIDs(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureUserConsentsTable(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureUserNotificationsTable(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureSubscriptionColumns(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureUserPreferenceColumns(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureOrganizationColumns(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureOrganizationNotificationPreferenceColumns(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureOrganizationInviteIDColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureNameRegistry(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureAdminUsernameRouteConflicts(ctx, db, driver); err != nil {
			return err
		}
		if err := ensurePrimaryAdminColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureAdminDisabledColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensurePasskeyCredentialDataColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensurePasskeyRPIDColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensurePasskeyOwnerIDColumn(ctx, db, driver); err != nil {
			return err
		}
		adminTable := databaseTable(driver, "admins")
		updatePrimary := `UPDATE ` + adminTable + ` SET is_primary = 1 WHERE id = (SELECT id FROM ` + adminTable + ` ORDER BY created_at LIMIT 1) AND NOT EXISTS (SELECT 1 FROM ` + adminTable + ` WHERE is_primary = 1)`
		if driver == "sqlserver" {
			updatePrimary = `UPDATE ` + adminTable + ` SET is_primary = 1 WHERE id = (SELECT TOP 1 id FROM ` + adminTable + ` ORDER BY created_at) AND NOT EXISTS (SELECT 1 FROM ` + adminTable + ` WHERE is_primary = 1)`
		}
		if _, err := db.ExecContext(ctx, updatePrimary); err != nil {
			return fmt.Errorf("mark existing primary administrator: %w", err)
		}
		indexQuery := `CREATE UNIQUE INDEX IF NOT EXISTS idx_single_primary_admin ON ` + adminTable + `(is_primary) WHERE is_primary = 1`
		if driver == "mysql" {
			indexQuery = ""
		}
		if driver == "sqlserver" {
			indexQuery = `IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name=N'idx_single_primary_admin') CREATE UNIQUE INDEX idx_single_primary_admin ON ` + adminTable + `(is_primary) WHERE is_primary = 1`
		}
		if driver == "mysql" {
			if err := ensureMySQLPrimaryAdminGuard(ctx, db, adminTable); err != nil {
				return err
			}
		}
		if indexQuery != "" {
			if _, err := db.ExecContext(ctx, indexQuery); err != nil {
				return fmt.Errorf("create primary administrator constraint: %w", err)
			}
		}
	}
	if target == "server" || target == "shared" {
		if err := ensureGroupMembershipModeratedColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureGroupPeeringColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureGroupDefaultDeliveryModeColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureGroupEmergencyModerationColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureGroupNotifyRejectionsColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureGroupNonMemberPolicyColumn(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureGroupMailingListSettingsColumns(ctx, db, driver); err != nil {
			return err
		}
		if err := ensureArticleAuthorUserIDColumn(ctx, db, driver); err != nil {
			return err
		}
	}
	for i, statement := range schema {
		if !schemaStatementIsIndex(statement) {
			continue
		}
		if err := executeSchemaStatement(i, statement); err != nil {
			return err
		}
	}
	return nil
}

func schemaStatementIsIndex(statement string) bool {
	upper := strings.ToUpper(strings.TrimSpace(statement))
	return strings.HasPrefix(upper, "CREATE INDEX ") || strings.HasPrefix(upper, "CREATE UNIQUE INDEX ") || strings.HasPrefix(upper, "CREATE VIEW ") || strings.HasPrefix(upper, "CREATE TRIGGER ")
}

func ensureLearnedOriginSchemeColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "learned_origins", "scheme")
	if err != nil {
		return fmt.Errorf("inspect learned origin scheme: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "learned_origins", "scheme", `VARCHAR(5) NOT NULL DEFAULT 'https' CHECK (scheme IN ('http', 'https'))`)); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add learned origin scheme: %w", err)
	}
	return nil
}

func ensureOrganizationNotificationPreferenceColumns(ctx context.Context, db *sql.DB, driver string) error {
	columns := []struct {
		name, definition, legacy string
	}{
		{"use_owner_email", "INTEGER NOT NULL DEFAULT 1", ""},
		{"notify_new_member", "INTEGER NOT NULL DEFAULT 1", "notify_member_joined"},
		{"notify_member_leave", "INTEGER NOT NULL DEFAULT 1", "notify_member_left"},
		{"notify_role_change", "INTEGER NOT NULL DEFAULT 1", "notify_role_changed"},
	}
	for _, column := range columns {
		exists, err := tableColumnExists(ctx, db, driver, "org_preferences", column.name)
		if err != nil {
			return fmt.Errorf("inspect org_preferences.%s: %w", column.name, err)
		}
		if exists {
			continue
		}
		if _, err := db.ExecContext(ctx, addColumnSQL(driver, "org_preferences", column.name, column.definition)); err != nil && !isDuplicateColumnError(err) {
			return fmt.Errorf("add org_preferences.%s: %w", column.name, err)
		}
		if column.legacy != "" {
			legacyExists, err := tableColumnExists(ctx, db, driver, "org_preferences", column.legacy)
			if err != nil {
				return fmt.Errorf("inspect org_preferences.%s: %w", column.legacy, err)
			}
			if legacyExists {
				query := fmt.Sprintf("UPDATE org_preferences SET %s = %s", column.name, column.legacy)
				if _, err := db.ExecContext(ctx, query); err != nil {
					return fmt.Errorf("copy org_preferences.%s into %s: %w", column.legacy, column.name, err)
				}
			}
		}
	}
	return nil
}

func ensureIPBlockReleaseColumn(ctx context.Context, db *sql.DB, driver string) error {
	table := "ip_blocks"
	exists, err := tableColumnExists(ctx, db, driver, table, "released_at")
	if err != nil {
		return fmt.Errorf("inspect IP block release history: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, table, "released_at", `TEXT NULL`)); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add IP block release history: %w", err)
	}
	return nil
}

func ensureClusterJoinTokenHostnameColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "cluster_join_tokens", "hostname")
	if err != nil {
		return fmt.Errorf("inspect cluster join token hostname: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "cluster_join_tokens", "hostname", `VARCHAR(253) NOT NULL DEFAULT ''`)); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add cluster join token hostname: %w", err)
	}
	return nil
}

// ensureAdminUsernameRouteConflicts renames legacy admins that collide with fixed admin sections.
func ensureAdminUsernameRouteConflicts(ctx context.Context, db *sql.DB, driver string) error {
	rows, err := db.QueryContext(ctx, `SELECT id, username FROM admins ORDER BY username, id`)
	if err != nil {
		return fmt.Errorf("list administrator usernames: %w", err)
	}
	type adminName struct{ id, username string }
	var admins []adminName
	for rows.Next() {
		var item adminName
		if err := rows.Scan(&item.id, &item.username); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read administrator username: %w", err)
		}
		admins = append(admins, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(admins) == 0 {
		return nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin administrator route-conflict migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	binder := &Store{driver: driver}
	used := make(map[string]struct{}, len(admins))
	for _, item := range admins {
		used[strings.ToLower(item.username)] = struct{}{}
	}
	for _, item := range admins {
		if !adminroute.IsReservedUsername(item.username) {
			continue
		}
		base := strings.ToLower(item.username)
		candidate := ""
		for suffix := 2; suffix < 1000000; suffix++ {
			name := fmt.Sprintf("%s%d", base, suffix)
			if !nameutil.ValidSlug(name) || adminroute.IsReservedUsername(name) {
				continue
			}
			if _, exists := used[name]; exists {
				continue
			}
			var other int
			if err := tx.QueryRowContext(ctx, binder.Bind(`SELECT COUNT(*) FROM name_registry WHERE LOWER(name) = ? AND NOT (owner_type = 'admin' AND owner_id = ?)`), name, item.id).Scan(&other); err != nil {
				return fmt.Errorf("check migrated administrator username: %w", err)
			}
			if other == 0 {
				candidate = name
				break
			}
		}
		if candidate == "" {
			return fmt.Errorf("could not choose a free username for administrator %s", item.id)
		}
		if _, err := tx.ExecContext(ctx, binder.Bind(`UPDATE admins SET username = ? WHERE id = ?`), candidate, item.id); err != nil {
			return fmt.Errorf("rename conflicting administrator username: %w", err)
		}
		result, err := tx.ExecContext(ctx, binder.Bind(`UPDATE name_registry SET name = ? WHERE owner_type = 'admin' AND owner_id = ?`), candidate, item.id)
		if err != nil {
			return fmt.Errorf("update administrator name registry: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed == 0 {
			if _, err := tx.ExecContext(ctx, binder.Bind(`INSERT INTO name_registry (name, owner_type, owner_id) VALUES (?, 'admin', ?)`), candidate, item.id); err != nil {
				return fmt.Errorf("register migrated administrator username: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, binder.Bind(`INSERT INTO admin_username_migrations (admin_id, old_username, new_username) VALUES (?, ?, ?)`), item.id, item.username, candidate); err != nil {
			return fmt.Errorf("record administrator username migration: %w", err)
		}
		delete(used, strings.ToLower(item.username))
		used[candidate] = struct{}{}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit administrator route-conflict migration: %w", err)
	}
	return nil
}

// ensurePasskeyCredentialDataColumn persists the full verified WebAuthn credential record.
func ensurePasskeyCredentialDataColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "passkeys", "credential_data")
	if err != nil {
		return fmt.Errorf("inspect passkeys.credential_data: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "passkeys", "credential_data", "TEXT")); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add passkeys.credential_data: %w", err)
	}
	return nil
}

func ensurePasskeyRPIDColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "passkeys", "rp_id")
	if err != nil {
		return fmt.Errorf("inspect passkeys.rp_id: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "passkeys", "rp_id", "TEXT")); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add passkeys.rp_id: %w", err)
	}
	return nil
}

// ensurePasskeyOwnerIDColumn adds a text owner mapping while preserving the legacy integer user_id column.
func ensurePasskeyOwnerIDColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "passkeys", "owner_id")
	if err != nil {
		return fmt.Errorf("inspect passkeys.owner_id: %w", err)
	}
	if !exists {
		if _, err := db.ExecContext(ctx, addColumnSQL(driver, "passkeys", "owner_id", "TEXT")); err != nil && !isDuplicateColumnError(err) {
			return fmt.Errorf("add passkeys.owner_id: %w", err)
		}
	}
	if _, err := db.ExecContext(ctx, `UPDATE passkeys SET owner_id = CAST(user_id AS TEXT) WHERE owner_id IS NULL OR owner_id = ''`); err != nil {
		return fmt.Errorf("backfill passkeys.owner_id: %w", err)
	}
	return nil
}

// v0.1.1 adds the default-held non-member policy to existing groups.
func ensureGroupNonMemberPolicyColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "groups", "non_member_policy")
	if err != nil {
		return fmt.Errorf("inspect groups.non_member_policy: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "groups", "non_member_policy", `TEXT NOT NULL DEFAULT 'hold'`)); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add groups.non_member_policy: %w", err)
	}
	return nil
}

// v0.1.0 - Add canonical list behavior settings needed for Mailman imports.
func ensureGroupMailingListSettingsColumns(ctx context.Context, db *sql.DB, driver string) error {
	columns := []struct{ name, definition string }{
		{"moderated", `INTEGER NOT NULL DEFAULT 0`},
		{"retention_days", `INTEGER NOT NULL DEFAULT 0`},
		{"reply_to", `TEXT NOT NULL DEFAULT ''`},
		{"max_message_bytes", `BIGINT NOT NULL DEFAULT 0`},
		{"allowed_mime_types", `TEXT NOT NULL DEFAULT '[]'`},
		{"welcome_template", `TEXT`},
		{"goodbye_template", `TEXT`},
		{"autoresponse_template", `TEXT`},
		{"announcement_only", `INTEGER NOT NULL DEFAULT 0`},
		{"header_prefix", `TEXT NOT NULL DEFAULT ''`},
		{"footer_text", `TEXT NOT NULL DEFAULT ''`},
	}
	for _, column := range columns {
		exists, err := tableColumnExists(ctx, db, driver, "groups", column.name)
		if err != nil {
			return fmt.Errorf("inspect groups.%s: %w", column.name, err)
		}
		if exists {
			continue
		}
		if _, err := db.ExecContext(ctx, addColumnSQL(driver, "groups", column.name, column.definition)); err != nil && !isDuplicateColumnError(err) {
			return fmt.Errorf("add groups.%s: %w", column.name, err)
		}
	}
	return nil
}

func ensureGroupMembershipModeratedColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "groups", "membership_moderated")
	if err != nil {
		return fmt.Errorf("inspect groups.membership_moderated: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "groups", "membership_moderated", `INTEGER NOT NULL DEFAULT 0`)); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add groups.membership_moderated: %w", err)
	}
	return nil
}

// ensureGroupEmergencyModerationColumn adds the emergency review toggle to existing databases.
func ensureGroupEmergencyModerationColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "groups", "emergency_moderation")
	if err != nil {
		return fmt.Errorf("inspect groups.emergency_moderation: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "groups", "emergency_moderation", `INTEGER NOT NULL DEFAULT 0`)); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add groups.emergency_moderation: %w", err)
	}
	return nil
}

func ensureGroupNotifyRejectionsColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "groups", "notify_rejections")
	if err != nil {
		return fmt.Errorf("inspect groups.notify_rejections: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "groups", "notify_rejections", `INTEGER NOT NULL DEFAULT 1`)); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add groups.notify_rejections: %w", err)
	}
	return nil
}

func ensureAdminSessionActivityColumn(ctx context.Context, db *sql.DB, driver string) error {
	table := databaseTable(driver, "admin_sessions")
	var exists bool
	if driver == "pgx" || driver == "mysql" || driver == "sqlserver" {
		query := `SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = ? AND column_name = ?)`
		if driver == "pgx" {
			query = `SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2)`
		}
		if driver == "sqlserver" {
			query = `SELECT CASE WHEN EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = SCHEMA_NAME() AND table_name = @p1 AND column_name = @p2) THEN 1 ELSE 0 END`
		}
		if err := db.QueryRowContext(ctx, query, table, "last_active_at").Scan(&exists); err != nil {
			return fmt.Errorf("inspect administrator session activity field: %w", err)
		}
	} else {
		rows, err := db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
		if err != nil {
			return fmt.Errorf("inspect administrator session activity field: %w", err)
		}
		for rows.Next() {
			var index, notNull, primary int
			var name, fieldType string
			var defaultValue any
			if err := rows.Scan(&index, &name, &fieldType, &notNull, &defaultValue, &primary); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read administrator session activity field: %w", err)
			}
			if name == "last_active_at" {
				exists = true
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read administrator session activity field: %w", err)
		}
		_ = rows.Close()
	}
	if !exists {
		columnType := "TIMESTAMP NULL"
		if driver == "sqlserver" {
			columnType = "DATETIME2 NULL"
		}
		if _, err := db.ExecContext(ctx, `ALTER TABLE `+table+` ADD COLUMN last_active_at `+columnType); err != nil {
			return fmt.Errorf("add administrator session activity field: %w", err)
		}
	}
	query := `UPDATE ` + table + ` SET last_active_at = created_at WHERE last_active_at IS NULL`
	if _, err := db.ExecContext(ctx, query); err != nil {
		return fmt.Errorf("initialize administrator session activity: %w", err)
	}
	return nil
}

func ensureAdminSessionMetadataColumns(ctx context.Context, db *sql.DB, driver string) error {
	for _, column := range []struct{ name, definition string }{{"ip_address", `TEXT NOT NULL DEFAULT ''`}, {"user_agent", `TEXT NOT NULL DEFAULT ''`}, {"must_change_password", `INTEGER NOT NULL DEFAULT 0`}} {
		exists, err := tableColumnExists(ctx, db, driver, "admin_sessions", column.name)
		if err != nil {
			return fmt.Errorf("inspect admin_sessions.%s: %w", column.name, err)
		}
		if !exists {
			if _, err := db.ExecContext(ctx, addColumnSQL(driver, "admin_sessions", column.name, column.definition)); err != nil && !isDuplicateColumnError(err) {
				return fmt.Errorf("add admin_sessions.%s: %w", column.name, err)
			}
		}
	}
	return nil
}

func ensureAdminSessionAuthMethodColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "admin_sessions", "auth_method")
	if err != nil {
		return fmt.Errorf("inspect admin_sessions.auth_method: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "admin_sessions", "auth_method", `TEXT NOT NULL DEFAULT 'password'`)); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add admin_sessions.auth_method: %w", err)
	}
	return nil
}

func ensurePartialSessionAuthMethodColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "partial_sessions", "auth_method")
	if err != nil {
		return fmt.Errorf("inspect partial_sessions.auth_method: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "partial_sessions", "auth_method", `TEXT NOT NULL DEFAULT 'password'`)); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add partial_sessions.auth_method: %w", err)
	}
	return nil
}

func ensureAdminPasswordColumns(ctx context.Context, db *sql.DB, driver string) error {
	for _, column := range []struct{ name, definition string }{{"password_changed_at", `TIMESTAMP NULL`}, {"temporary_password", `INTEGER NOT NULL DEFAULT 0`}} {
		exists, err := tableColumnExists(ctx, db, driver, "admins", column.name)
		if err != nil {
			return fmt.Errorf("inspect admins.%s: %w", column.name, err)
		}
		if !exists {
			if _, err := db.ExecContext(ctx, addColumnSQL(driver, "admins", column.name, column.definition)); err != nil && !isDuplicateColumnError(err) {
				return fmt.Errorf("add admins.%s: %w", column.name, err)
			}
		}
	}
	return nil
}

func ensureAdminProfileColumns(ctx context.Context, db *sql.DB, driver string) error {
	for _, column := range []struct{ name, definition string }{{"email_verified", `INTEGER NOT NULL DEFAULT 1`}, {"notification_email", `TEXT NOT NULL DEFAULT ''`}, {"notification_email_verified", `INTEGER NOT NULL DEFAULT 1`}} {
		exists, err := tableColumnExists(ctx, db, driver, "admins", column.name)
		if err != nil {
			return fmt.Errorf("inspect admins.%s: %w", column.name, err)
		}
		if !exists {
			if _, err := db.ExecContext(ctx, addColumnSQL(driver, "admins", column.name, column.definition)); err != nil && !isDuplicateColumnError(err) {
				return fmt.Errorf("add admins.%s: %w", column.name, err)
			}
		}
	}
	_, err := db.ExecContext(ctx, `UPDATE admins SET email_verified = COALESCE(email_verified, 1), notification_email = COALESCE(notification_email, email), notification_email_verified = COALESCE(notification_email_verified, email_verified, 1) WHERE email_verified IS NULL OR notification_email IS NULL OR notification_email_verified IS NULL`)
	if err != nil {
		return fmt.Errorf("normalize admin profile columns: %w", err)
	}
	return nil
}

func ensureEmailVerificationUserTypeColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "user_email_verifications", "user_type")
	if err != nil {
		return fmt.Errorf("inspect user_email_verifications.user_type: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "user_email_verifications", "user_type", `TEXT NOT NULL DEFAULT 'user'`)); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add user_email_verifications.user_type: %w", err)
	}
	return nil
}

func ensureUserSessionPasswordColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "user_sessions", "must_change_password")
	if err != nil {
		return fmt.Errorf("inspect user_sessions.must_change_password: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "user_sessions", "must_change_password", `INTEGER NOT NULL DEFAULT 0`)); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add user_sessions.must_change_password: %w", err)
	}
	return nil
}

func ensureCanonicalColumnRenames(ctx context.Context, db *sql.DB, driver string) error {
	renamedColumns := []struct{ table, oldName, newName string }{
		{"scheduler_tasks", "task_id", "id"},
		{"scheduler_tasks", "task_name", "name"},
		{"scheduler_history", "ran_at", "started_at"},
	}
	for _, item := range renamedColumns {
		oldExists, err := tableColumnExists(ctx, db, driver, item.table, item.oldName)
		if err != nil {
			return fmt.Errorf("inspect legacy %s.%s column: %w", item.table, item.oldName, err)
		}
		if !oldExists {
			continue
		}
		newExists, err := tableColumnExists(ctx, db, driver, item.table, item.newName)
		if err != nil {
			return fmt.Errorf("inspect canonical %s.%s column: %w", item.table, item.newName, err)
		}
		if newExists {
			continue
		}
		table := databaseTable(driver, item.table)
		query := `ALTER TABLE ` + table + ` RENAME COLUMN ` + item.oldName + ` TO ` + item.newName
		if driver == "sqlserver" {
			query = `EXEC sp_rename N'` + table + `.` + item.oldName + `', N'` + item.newName + `', 'COLUMN'`
		}
		if _, err := db.ExecContext(ctx, query); err != nil {
			return fmt.Errorf("rename canonical column %s.%s to %s: %w", item.table, item.oldName, item.newName, err)
		}
	}
	if exists, err := tableColumnExists(ctx, db, driver, "scheduler_history", "finished_at"); err != nil {
		return err
	} else if !exists {
		if _, err := db.ExecContext(ctx, addColumnSQL(driver, "scheduler_history", "finished_at", "INTEGER")); err != nil && !isDuplicateColumnError(err) {
			return fmt.Errorf("add scheduler_history.finished_at: %w", err)
		}
	}
	return nil
}

func constrainIndexedTextColumns(statement, table, driver string) string {
	indexed := make(map[string]struct{})
	for _, indexStatement := range schema {
		if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(indexStatement)), "CREATE ") || !strings.Contains(strings.ToUpper(indexStatement), " INDEX ") || !strings.EqualFold(schemaTableName(indexStatement), table) {
			continue
		}
		upper := strings.ToUpper(indexStatement)
		on := strings.Index(upper, " ON ")
		if on < 0 {
			continue
		}
		open := strings.Index(indexStatement[on+4:], "(")
		if open < 0 {
			continue
		}
		start := on + 4 + open + 1
		depth := 1
		end := start
		for end < len(indexStatement) && depth > 0 {
			switch indexStatement[end] {
			case '(':
				depth++
			case ')':
				depth--
			}
			end++
		}
		if depth != 0 {
			continue
		}
		for _, match := range regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`).FindAllString(indexStatement[start:end-1], -1) {
			indexed[strings.ToLower(match)] = struct{}{}
		}
	}
	for _, match := range regexp.MustCompile(`(?i)(?:PRIMARY\s+KEY|UNIQUE)\s*\(([^)]*)\)`).FindAllStringSubmatch(statement, -1) {
		for _, column := range splitSQLList(match[1]) {
			column = strings.Trim(strings.TrimSpace(column), `"`)
			if column != "" {
				indexed[strings.ToLower(column)] = struct{}{}
			}
		}
	}
	columnType := "VARCHAR(191)"
	if driver == "sqlserver" {
		columnType = "NVARCHAR(256)"
	}
	for column := range indexed {
		pattern := regexp.MustCompile(`(?i)(\b` + regexp.QuoteMeta(column) + `\s+)TEXT\b`)
		statement = pattern.ReplaceAllString(statement, "${1}"+columnType)
	}
	return statement
}

func dialectSchema(statement, driver string) string {
	switch driver {
	case "pgx":
		statement = strings.ReplaceAll(statement, "BLOB", "BYTEA")
		statement = strings.ReplaceAll(statement, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
		statement = strings.ReplaceAll(statement, "strftime('%s', 'now')", "EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::bigint")
	case "mysql":
		statement = strings.ReplaceAll(statement, " key VARCHAR(255)", " `key` VARCHAR(255)")
		statement = strings.ReplaceAll(statement, "BLOB", "LONGBLOB")
		statement = strings.ReplaceAll(statement, "TEXT PRIMARY KEY", "VARCHAR(512) PRIMARY KEY")
		statement = strings.ReplaceAll(statement, "TEXT NOT NULL UNIQUE", "VARCHAR(191) NOT NULL UNIQUE")
		statement = strings.ReplaceAll(statement, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY")
		statement = strings.ReplaceAll(statement, "strftime('%s', 'now')", "UNIX_TIMESTAMP()")
		statement = strings.ReplaceAll(statement, "is_primary INTEGER NOT NULL DEFAULT 0", "is_primary INTEGER NOT NULL DEFAULT 0, primary_admin_guard TINYINT GENERATED ALWAYS AS (CASE WHEN is_primary = 1 THEN 1 ELSE NULL END) STORED")
		statement = strings.ReplaceAll(statement, "LOWER(username)", "username")
		statement = strings.ReplaceAll(statement, "LOWER(email)", "email")
		statement = strings.ReplaceAll(statement, "CREATE INDEX IF NOT EXISTS", "CREATE INDEX")
		statement = strings.ReplaceAll(statement, "CREATE UNIQUE INDEX IF NOT EXISTS", "CREATE UNIQUE INDEX")
		statement = strings.ReplaceAll(statement, ") WHERE is_primary = 1", ")")
	case "libsql":
		// libSQL uses SQLite DDL and timestamp expressions.
	case "sqlserver":
		statement = strings.ReplaceAll(statement, " key VARCHAR(255)", " [key] VARCHAR(255)")
		statement = strings.ReplaceAll(statement, "BLOB", "VARBINARY(MAX)")
		statement = strings.ReplaceAll(statement, " TIMESTAMP ", " DATETIME2 ")
		statement = strings.ReplaceAll(statement, "INTEGER PRIMARY KEY AUTOINCREMENT", "BIGINT IDENTITY(1,1) PRIMARY KEY")
		statement = strings.ReplaceAll(statement, "TEXT PRIMARY KEY", "NVARCHAR(450) PRIMARY KEY")
		statement = strings.ReplaceAll(statement, "TEXT NOT NULL UNIQUE", "NVARCHAR(450) NOT NULL UNIQUE")
		statement = strings.ReplaceAll(statement, "TEXT", "NVARCHAR(MAX)")
		statement = strings.ReplaceAll(statement, "strftime('%s', 'now')", "DATEDIFF_BIG(SECOND, '1970-01-01', SYSUTCDATETIME())")
		statement = strings.ReplaceAll(statement, "LOWER(username)", "username")
		statement = strings.ReplaceAll(statement, "LOWER(email)", "email")
		if strings.HasPrefix(statement, "CREATE TABLE IF NOT EXISTS ") {
			rest := strings.TrimPrefix(statement, "CREATE TABLE IF NOT EXISTS ")
			nameEnd := strings.IndexAny(rest, " (")
			if nameEnd > 0 {
				name := rest[:nameEnd]
				statement = fmt.Sprintf("IF OBJECT_ID(N'%s', N'U') IS NULL %s", name, "CREATE TABLE "+rest)
			}
		}
		if strings.HasPrefix(statement, "CREATE ") && strings.Contains(statement, "INDEX IF NOT EXISTS ") {
			statement = strings.Replace(statement, "INDEX IF NOT EXISTS ", "INDEX ", 1)
			kind := "INDEX"
			if strings.HasPrefix(statement, "CREATE UNIQUE INDEX ") {
				kind = "UNIQUE INDEX"
			}
			start := strings.Index(statement, kind) + len(kind) + 1
			end := strings.Index(statement[start:], " ")
			if end > 0 {
				name := statement[start : start+end]
				statement = fmt.Sprintf("IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'%s') %s", name, statement)
			}
		}
	}
	return statement
}

func ensureSubscriptionColumns(ctx context.Context, db *sql.DB, driver string) error {
	columns := []struct {
		name       string
		definition string
	}{
		{name: "tag_preferences", definition: `TEXT NOT NULL DEFAULT '[]'`},
		{name: "request_comment", definition: `TEXT NOT NULL DEFAULT ''`},
	}
	for _, column := range columns {
		exists, err := tableColumnExists(ctx, db, driver, "subscriptions", column.name)
		if err != nil {
			return fmt.Errorf("inspect subscriptions.%s: %w", column.name, err)
		}
		if exists {
			continue
		}
		if _, err := db.ExecContext(ctx, addColumnSQL(driver, "subscriptions", column.name, column.definition)); err != nil && !isDuplicateColumnError(err) {
			return fmt.Errorf("add subscriptions.%s: %w", column.name, err)
		}
	}

	statusExists, err := tableColumnExists(ctx, db, driver, "subscriptions", "membership_status")
	if err != nil {
		return fmt.Errorf("inspect subscriptions.membership_status: %w", err)
	}
	if !statusExists {
		if _, err := db.ExecContext(ctx, addColumnSQL(driver, "subscriptions", "membership_status", `TEXT NOT NULL DEFAULT 'active'`)); err != nil && !isDuplicateColumnError(err) {
			return fmt.Errorf("add subscriptions.membership_status: %w", err)
		}
		if _, err := db.ExecContext(ctx, `UPDATE subscriptions SET membership_status = CASE WHEN confirmed = 1 THEN 'active' ELSE 'pending_confirmation' END`); err != nil {
			return fmt.Errorf("backfill subscriptions.membership_status: %w", err)
		}
	}
	return nil
}

func ensureGroupPeeringColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "groups", "peering_enabled")
	if err != nil {
		return fmt.Errorf("inspect groups.peering_enabled: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "groups", "peering_enabled", `INTEGER NOT NULL DEFAULT 1`)); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add groups.peering_enabled: %w", err)
	}
	return nil
}

func ensureGroupDefaultDeliveryModeColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "groups", "default_delivery_mode")
	if err != nil {
		return fmt.Errorf("inspect groups.default_delivery_mode: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "groups", "default_delivery_mode", `TEXT NOT NULL DEFAULT 'realtime'`)); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add groups.default_delivery_mode: %w", err)
	}
	return nil
}

func ensureArticleAuthorUserIDColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "articles", "author_user_id")
	if err != nil {
		return fmt.Errorf("inspect articles.author_user_id: %w", err)
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "articles", "author_user_id", `TEXT NOT NULL DEFAULT ''`)); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add articles.author_user_id: %w", err)
	}
	return nil
}

func ensureNameRegistry(ctx context.Context, db *sql.DB, driver string) error {
	binder := &Store{driver: driver}
	rows, err := db.QueryContext(ctx, binder.Bind(`SELECT username, 'user', CAST(id AS VARCHAR(128)) FROM users UNION ALL SELECT username, 'admin', CAST(id AS VARCHAR(128)) FROM admins UNION ALL SELECT name, 'org', CAST(id AS VARCHAR(128)) FROM organizations`))
	if err != nil {
		return fmt.Errorf("read names for shared namespace migration: %w", err)
	}
	type entry struct{ name, ownerType, ownerID string }
	entries := make([]entry, 0)
	for rows.Next() {
		var item entry
		if err := rows.Scan(&item.name, &item.ownerType, &item.ownerID); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read shared namespace entry: %w", err)
		}
		entries = append(entries, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate shared namespace entries: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close shared namespace entries: %w", err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin shared namespace migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	query := binder.Bind(`INSERT INTO name_registry (name, owner_type, owner_id) VALUES (?, ?, ?) ON CONFLICT (name) DO NOTHING`)
	for _, item := range entries {
		normalized := nameutil.Normalize(item.name)
		var ownerType, ownerID string
		err := tx.QueryRowContext(ctx, binder.Bind(`SELECT owner_type, owner_id FROM name_registry WHERE name = ?`), normalized).Scan(&ownerType, &ownerID)
		if err == nil {
			if ownerType != item.ownerType || ownerID != item.ownerID {
				return fmt.Errorf("existing user, administrator, or organization names collide after normalization")
			}
			continue
		}
		if err != sql.ErrNoRows {
			return fmt.Errorf("check shared namespace registry: %w", err)
		}
		result, err := tx.ExecContext(ctx, query, normalized, item.ownerType, item.ownerID)
		if err != nil {
			return fmt.Errorf("register existing shared namespace name: %w", err)
		}
		if err := requireOneRow(result); err != nil {
			return fmt.Errorf("existing user, administrator, or organization names collide after normalization")
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit shared namespace migration: %w", err)
	}
	return nil
}

func ensurePrimaryAdminColumn(ctx context.Context, db *sql.DB, driver string) error {
	var exists bool
	if driver == "pgx" || driver == "mysql" || driver == "sqlserver" {
		table := databaseTable(driver, "admins")
		query := `SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = ? AND column_name = ?)`
		if driver == "pgx" {
			query = `SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2)`
		}
		if driver == "sqlserver" {
			query = `SELECT CASE WHEN EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = SCHEMA_NAME() AND table_name = @p1 AND column_name = @p2) THEN 1 ELSE 0 END`
		}
		if driver == "pgx" {
			if err := db.QueryRowContext(ctx, query, table, "is_primary").Scan(&exists); err != nil {
				return fmt.Errorf("inspect primary administrator field: %w", err)
			}
		} else if err := db.QueryRowContext(ctx, query, table, "is_primary").Scan(&exists); err != nil {
			return fmt.Errorf("inspect primary administrator field: %w", err)
		}
	} else {
		rows, err := db.QueryContext(ctx, `PRAGMA table_info(`+databaseTable(driver, "admins")+`)`)
		if err != nil {
			return fmt.Errorf("inspect primary administrator field: %w", err)
		}
		for rows.Next() {
			var index, notNull, primary int
			var name, fieldType string
			var defaultValue any
			if err := rows.Scan(&index, &name, &fieldType, &notNull, &defaultValue, &primary); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read primary administrator field: %w", err)
			}
			if name == "is_primary" {
				exists = true
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate primary administrator fields: %w", err)
		}
		_ = rows.Close()
	}
	if exists {
		return nil
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "admins", "is_primary", `INTEGER NOT NULL DEFAULT 0`)); err != nil {
		if !isDuplicateColumnError(err) {
			return fmt.Errorf("add primary administrator field: %w", err)
		}
	}
	return nil
}

func ensureAdminDisabledColumn(ctx context.Context, db *sql.DB, driver string) error {
	exists, err := tableColumnExists(ctx, db, driver, "admins", "disabled")
	if err != nil || exists {
		return err
	}
	if _, err := db.ExecContext(ctx, addColumnSQL(driver, "admins", "disabled", `INTEGER NOT NULL DEFAULT 0`)); err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add administrator disabled state: %w", err)
	}
	return nil
}

func databaseTable(driver, name string) string {
	if driver == "pgx" || driver == "mysql" || driver == "sqlserver" || driver == "libsql" {
		if strings.HasPrefix(strings.ToLower(name), "org_audit_") {
			return "srv_" + name
		}
		if userOwnedTable(name) {
			return "usr_" + name
		}
		if serverOwnedTable(name) {
			return "srv_" + name
		}
	}
	return name
}

func addColumnSQL(driver, table, column, definition string) string {
	verb := " ADD COLUMN "
	if driver == "sqlserver" {
		verb = " ADD "
	}
	return "ALTER TABLE " + databaseTable(driver, table) + verb + column + " " + definition
}

func isDuplicateIndexError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "duplicate key name") || strings.Contains(message, "error 1061")
}

func isDuplicateColumnError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "duplicate column") || strings.Contains(message, "duplicate column name") || strings.Contains(message, "already exists") || strings.Contains(message, "error 1060") || strings.Contains(message, "error 2705")
}

func ensureMySQLPrimaryAdminGuard(ctx context.Context, db *sql.DB, table string) error {
	_, err := db.ExecContext(ctx, "ALTER TABLE "+table+" ADD COLUMN primary_admin_guard TINYINT GENERATED ALWAYS AS (CASE WHEN is_primary = 1 THEN 1 ELSE NULL END) STORED")
	if err != nil && !isDuplicateColumnError(err) {
		return fmt.Errorf("add primary administrator guard: %w", err)
	}
	_, err = db.ExecContext(ctx, "CREATE UNIQUE INDEX idx_single_primary_admin ON "+table+"(primary_admin_guard)")
	if err != nil && !isDuplicateIndexError(err) {
		return fmt.Errorf("create primary administrator constraint: %w", err)
	}
	return nil
}

func (s *Store) ListGroups(ctx context.Context) ([]Group, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := s.serverRead().QueryContext(queryCtx, s.Bind("SELECT "+groupSelectColumns+" FROM groups ORDER BY name"))
	if err != nil {
		return nil, fmt.Errorf("list groups: %w", err)
	}
	defer func() { _ = rows.Close() }()
	groups := make([]Group, 0)
	for rows.Next() {
		group, err := scanGroup(rows)
		if err != nil {
			return nil, fmt.Errorf("read group: %w", err)
		}
		groups = append(groups, group)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate groups: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close group list: %w", err)
	}
	for index := range groups {
		if err := s.loadGroupSenderRules(queryCtx, &groups[index]); err != nil {
			return nil, err
		}
		settings, err := s.GroupDigestSettings(queryCtx, groups[index].ID)
		if err != nil {
			return nil, err
		}
		groups[index].Digest = settings
	}
	return groups, nil
}

// PublicGroup returns a group only when it is publicly readable.
func (s *Store) PublicGroup(ctx context.Context, name string) (Group, error) {
	query := s.Bind("SELECT " + groupSelectColumns + " FROM groups WHERE name = ? AND visibility = 'public'")
	group, err := scanGroup(s.serverRead().QueryRowContext(ctx, query, name))
	if err != nil {
		return Group{}, err
	}
	if err := s.loadGroupSenderRules(ctx, &group); err != nil {
		return Group{}, err
	}
	return group, nil
}

func (s *Store) GroupByName(ctx context.Context, name string) (Group, error) {
	query := s.Bind("SELECT " + groupSelectColumns + " FROM groups WHERE name = ?")
	group, err := scanGroup(s.serverRead().QueryRowContext(ctx, query, name))
	if err != nil {
		return Group{}, err
	}
	if err := s.loadGroupSenderRules(ctx, &group); err != nil {
		return Group{}, err
	}
	return group, nil
}

func (s *Store) GroupByID(ctx context.Context, id string) (Group, error) {
	query := s.Bind("SELECT " + groupSelectColumns + " FROM groups WHERE id = ?")
	group, err := scanGroup(s.serverRead().QueryRowContext(ctx, query, id))
	if err != nil {
		return Group{}, err
	}
	if err := s.loadGroupSenderRules(ctx, &group); err != nil {
		return Group{}, err
	}
	return group, nil
}

// UserCredentialByUsername returns only authentication fields for a regular user.
func (s *Store) UserCredentialByUsername(ctx context.Context, username string) (UserCredential, error) {
	query := s.Bind(`SELECT password_hash, verified, suspended FROM users WHERE username = ?`)
	var credential UserCredential
	var verified, suspended int
	if err := s.usersRead().QueryRowContext(ctx, query, username).Scan(&credential.PasswordHash, &verified, &suspended); err != nil {
		return UserCredential{}, err
	}
	credential.Verified = verified != 0
	credential.Suspended = suspended != 0
	return credential, nil
}

func (s *Store) ListArticles(ctx context.Context, groupName string, limit int) ([]Article, error) {
	return s.listArticles(ctx, groupName, limit, false)
}

func (s *Store) ListVisibleGroupArticles(ctx context.Context, groupName string, limit int) ([]Article, error) {
	return s.listArticles(ctx, groupName, limit, true)
}

func (s *Store) listArticles(ctx context.Context, groupName string, limit int, includePrivate bool) ([]Article, error) {
	all := limit == -1
	if limit < 1 && !all || limit > 100 {
		limit = 50
	}
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	query := `SELECT a.message_id, a.subject, a.sender, a.created_at, a.origin, a.state, ga.article_number FROM articles a JOIN group_articles ga ON ga.message_id = a.message_id JOIN groups g ON g.id = ga.group_id WHERE g.name = ? AND a.state = 'active'`
	if !includePrivate {
		query += ` AND g.visibility = 'public'`
	}
	query += ` ORDER BY ga.article_number DESC`
	args := []any{groupName}
	if !all {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.serverRead().QueryContext(queryCtx, s.Bind(query), args...)
	if err != nil {
		return nil, fmt.Errorf("list articles for %q: %w", groupName, err)
	}
	defer func() { _ = rows.Close() }()
	articles := make([]Article, 0)
	for rows.Next() {
		var article Article
		if err := rows.Scan(&article.MessageID, &article.Subject, &article.From, &article.Date, &article.Origin, &article.State, &article.Number); err != nil {
			return nil, fmt.Errorf("read article: %w", err)
		}
		articles = append(articles, article)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate articles: %w", err)
	}
	return articles, nil
}

func (s *Store) PublicArticle(ctx context.Context, messageID string) (Article, []byte, error) {
	return s.articleByMessageID(ctx, messageID, false)
}

func (s *Store) VisibleArticle(ctx context.Context, messageID string) (Article, []byte, error) {
	return s.articleByMessageID(ctx, messageID, true)
}

func (s *Store) articleByMessageID(ctx context.Context, messageID string, includePrivate bool) (Article, []byte, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	query := `SELECT a.message_id, a.subject, a.sender, a.created_at, a.origin, a.state, ga.article_number, g.name, a.body_path FROM articles a JOIN group_articles ga ON ga.message_id = a.message_id JOIN groups g ON g.id = ga.group_id WHERE a.message_id = ? AND a.state = 'active'`
	if !includePrivate {
		query += ` AND g.visibility = 'public'`
	}
	query = s.Bind(query + ` ORDER BY (g.visibility = 'public') DESC, g.name LIMIT 1`)
	var article Article
	var bodyPath string
	if err := s.serverRead().QueryRowContext(queryCtx, query, messageID).Scan(&article.MessageID, &article.Subject, &article.From, &article.Date, &article.Origin, &article.State, &article.Number, &article.Group, &bodyPath); err != nil {
		return Article{}, nil, err
	}
	body, err := os.ReadFile(bodyPath)
	if err != nil {
		return Article{}, nil, fmt.Errorf("read article body: %w", err)
	}
	return article, body, nil
}

// ArticleByNumber returns an active article visible in a public group.
func (s *Store) ArticleByNumber(ctx context.Context, groupName string, number int64) (Article, []byte, error) {
	query := s.Bind(`SELECT a.message_id, a.subject, a.sender, a.created_at, a.origin, a.state, ga.article_number, g.name, a.body_path FROM articles a JOIN group_articles ga ON ga.message_id = a.message_id JOIN groups g ON g.id = ga.group_id WHERE g.name = ? AND ga.article_number = ? AND g.visibility = 'public' AND a.state = 'active'`)
	var article Article
	var bodyPath string
	if err := s.serverRead().QueryRowContext(ctx, query, groupName, number).Scan(&article.MessageID, &article.Subject, &article.From, &article.Date, &article.Origin, &article.State, &article.Number, &article.Group, &bodyPath); err != nil {
		return Article{}, nil, err
	}
	body, err := os.ReadFile(bodyPath)
	if err != nil {
		return Article{}, nil, fmt.Errorf("read article body: %w", err)
	}
	return article, body, nil
}

// ArticleByMessageID locates an active article and its first public group.
func (s *Store) ArticleByMessageID(ctx context.Context, messageID string) (Article, error) {
	query := s.Bind(`SELECT a.message_id, a.subject, a.sender, a.created_at, a.origin, a.state, ga.article_number, g.name FROM articles a JOIN group_articles ga ON ga.message_id = a.message_id JOIN groups g ON g.id = ga.group_id WHERE a.message_id = ? AND g.visibility = 'public' AND a.state = 'active' ORDER BY g.name LIMIT 1`)
	var article Article
	if err := s.serverRead().QueryRowContext(ctx, query, messageID).Scan(&article.MessageID, &article.Subject, &article.From, &article.Date, &article.Origin, &article.State, &article.Number, &article.Group); err != nil {
		return Article{}, err
	}
	return article, nil
}

func (s *Store) CreateGroup(ctx context.Context, group Group) error {
	if group.ID == "" {
		var err error
		group.ID, err = newID()
		if err != nil {
			return err
		}
	}
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if group.DefaultDeliveryMode == "" {
		group.DefaultDeliveryMode = "realtime"
	}
	if group.NonMemberPolicy == "" {
		group.NonMemberPolicy = "hold"
	}
	if !group.NotifyRejectionsSet {
		group.NotifyRejections = true
	}
	if !ValidNonMemberPolicy(group.NonMemberPolicy) {
		return errors.New("create group: non-member policy is invalid")
	}
	if !validDeliveryMode(group.DefaultDeliveryMode) {
		return errors.New("create group: default delivery mode is invalid")
	}
	allowedMIMETypes, err := encodeGroupMIMETypes(group.AllowedMIMETypes)
	if err != nil {
		return fmt.Errorf("encode group allowed MIME types: %w", err)
	}
	query := s.Bind(`INSERT INTO groups (id, name, description, visibility, membership_moderated, moderated, posting_policy, non_member_policy, emergency_moderation, notify_rejections, org_id, peering_enabled, default_delivery_mode, reply_to, retention_days, max_message_bytes, allowed_mime_types, welcome_template, goodbye_template, autoresponse_template, announcement_only, header_prefix, footer_text) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	_, err = s.execWriteServer(queryCtx, query,
		group.ID, group.Name, group.Description, group.Visibility, group.MembershipModerated,
		group.Moderated, group.Posting, group.NonMemberPolicy, group.EmergencyModeration,
		group.NotifyRejections, group.OrgID, group.Peering, group.DefaultDeliveryMode,
		group.ReplyTo, group.RetentionDays, group.MaxMessageBytes, allowedMIMETypes,
		groupTemplateValue(group.WelcomeTemplate), groupTemplateValue(group.GoodbyeTemplate),
		groupTemplateValue(group.AutoresponseTemplate), group.AnnouncementOnly,
		group.HeaderPrefix, group.FooterText,
	)
	if err != nil {
		return fmt.Errorf("create group: %w", err)
	}
	return s.SaveGroupSenderRules(queryCtx, group.ID, group)
}

func (s *Store) UpdateGroup(ctx context.Context, group Group) error {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if group.DefaultDeliveryMode == "" {
		group.DefaultDeliveryMode = "realtime"
	}
	if group.NonMemberPolicy == "" {
		group.NonMemberPolicy = "hold"
	}
	if !ValidNonMemberPolicy(group.NonMemberPolicy) {
		return errors.New("update group: non-member policy is invalid")
	}
	if !validDeliveryMode(group.DefaultDeliveryMode) {
		return errors.New("update group: default delivery mode is invalid")
	}
	allowedMIMETypes, err := encodeGroupMIMETypes(group.AllowedMIMETypes)
	if err != nil {
		return fmt.Errorf("encode group allowed MIME types: %w", err)
	}
	fields := `description = ?, visibility = ?, membership_moderated = ?, moderated = ?, posting_policy = ?, non_member_policy = ?, emergency_moderation = ?, notify_rejections = ?, peering_enabled = ?, default_delivery_mode = ?, reply_to = ?, retention_days = ?, max_message_bytes = ?, allowed_mime_types = ?, welcome_template = ?, goodbye_template = ?, autoresponse_template = ?, announcement_only = ?, header_prefix = ?, footer_text = ?, updated_at = CURRENT_TIMESTAMP`
	args := []any{
		group.Description, group.Visibility, group.MembershipModerated, group.Moderated,
		group.Posting, group.NonMemberPolicy, group.EmergencyModeration, group.NotifyRejections,
		group.Peering, group.DefaultDeliveryMode, group.ReplyTo, group.RetentionDays,
		group.MaxMessageBytes, allowedMIMETypes, groupTemplateValue(group.WelcomeTemplate),
		groupTemplateValue(group.GoodbyeTemplate), groupTemplateValue(group.AutoresponseTemplate),
		group.AnnouncementOnly, group.HeaderPrefix, group.FooterText,
	}
	query := `UPDATE groups SET ` + fields + ` WHERE name = ?`
	args = append(args, group.Name)
	if group.ID != "" {
		query = `UPDATE groups SET name = ?, ` + fields + ` WHERE id = ?`
		args = append([]any{group.Name}, args[:len(args)-1]...)
		args = append(args, group.ID)
	}
	result, err := s.execWriteServer(queryCtx, s.Bind(query), args...)
	if err != nil {
		return fmt.Errorf("update group: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check updated group: %w", err)
	}
	if changed == 0 {
		return sql.ErrNoRows
	}
	groupID := group.ID
	if groupID == "" {
		updated, err := s.GroupByName(queryCtx, group.Name)
		if err != nil {
			return fmt.Errorf("reload updated group: %w", err)
		}
		groupID = updated.ID
	}
	return s.SaveGroupSenderRules(queryCtx, groupID, group)
}

func (s *Store) DeleteGroup(ctx context.Context, name string) error {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var groupID string
	if err := s.serverRead().QueryRowContext(queryCtx, s.Bind(`SELECT id FROM groups WHERE name = ?`), name).Scan(&groupID); err != nil {
		return err
	}
	if err := s.Write(queryCtx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		if err := s.rehomeOutboundDeliveries(ctx, tx, groupID, ""); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM subscription_confirmations WHERE subscription_id IN (SELECT id FROM subscriptions WHERE group_id = ?)`), groupID); err != nil {
			return fmt.Errorf("remove group subscription confirmations: %w", err)
		}
		for _, table := range []string{"subscriptions", "moderators", "outbound_deliveries", "digest_queue", "email_command_confirmations"} {
			if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM `+table+` WHERE group_id = ?`), groupID); err != nil {
				return fmt.Errorf("remove group %s records: %w", table, err)
			}
		}
		return nil
	}); err != nil {
		return fmt.Errorf("remove group user records: %w", err)
	}
	return s.Write(queryCtx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM article_delivery_fanout WHERE group_id = ?`), groupID); err != nil {
			return fmt.Errorf("remove pending subscriber fanout: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM moderation_link_tokens WHERE group_id = ?`), groupID); err != nil {
			return fmt.Errorf("remove group moderation links: %w", err)
		}
		for _, table := range []string{"group_articles", "moderation_queue", "group_digest_settings", "group_sender_rules"} {
			if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM `+table+` WHERE group_id = ?`), groupID); err != nil {
				return fmt.Errorf("remove group %s records: %w", table, err)
			}
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM groups WHERE id = ?`), groupID); err != nil {
			return fmt.Errorf("delete group: %w", err)
		}
		return nil
	})
}

func (s *Store) HasAdmin(ctx context.Context) (bool, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var count int
	if err := s.usersRead().QueryRowContext(queryCtx, s.Bind(`SELECT COUNT(*) FROM admins`)).Scan(&count); err != nil {
		return false, fmt.Errorf("count administrator accounts: %w", err)
	}
	return count > 0, nil
}

func (s *Store) CreateAdmin(ctx context.Context, admin Admin) error {
	admin.Username = nameutil.Normalize(admin.Username)
	if !nameutil.ValidSlugSyntax(admin.Username) || adminroute.IsReservedUsername(admin.Username) {
		return errors.New("administrator username is unavailable")
	}
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.beginWrite(queryCtx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin administrator creation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	query := `INSERT INTO admins (username, email, password_hash, totp_secret, is_primary) VALUES (?, ?, ?, ?, 0)`
	id, err := insertAdminID(queryCtx, tx, s, query, admin.Username, admin.Email, admin.PasswordHash, admin.TOTPSecret)
	if err != nil {
		return fmt.Errorf("create administrator account: %w", err)
	}
	admin.ID = id
	if _, err := tx.ExecContext(queryCtx, s.Bind(`INSERT INTO name_registry (name, owner_type, owner_id) VALUES (?, 'admin', ?)`), admin.Username, admin.ID); err != nil {
		return errors.New("administrator username is unavailable")
	}
	return tx.Commit()
}

func (s *Store) CreatePrimaryAdmin(ctx context.Context, admin Admin) error {
	admin.Username = nameutil.Normalize(admin.Username)
	if !nameutil.ValidSlugSyntax(admin.Username) || adminroute.IsReservedUsername(admin.Username) {
		return errors.New("administrator username is unavailable")
	}
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.beginWrite(queryCtx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin primary administrator creation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	query := `INSERT INTO admins (username, email, password_hash, totp_secret, is_primary) VALUES (?, ?, ?, ?, 1)`
	id, err := insertAdminID(queryCtx, tx, s, query, admin.Username, admin.Email, admin.PasswordHash, admin.TOTPSecret)
	if err != nil {
		return fmt.Errorf("create primary administrator account: %w", err)
	}
	admin.ID = id
	if _, err := tx.ExecContext(queryCtx, s.Bind(`INSERT INTO name_registry (name, owner_type, owner_id) VALUES (?, 'admin', ?)`), admin.Username, admin.ID); err != nil {
		return errors.New("administrator username is unavailable")
	}
	return tx.Commit()
}

func insertAdminID(ctx context.Context, tx managedWriteTx, database *Store, query string, args ...any) (string, error) {
	idType, err := administratorIDType(ctx, tx, database.driver)
	if err != nil {
		return "", err
	}
	isInteger := strings.Contains(strings.ToLower(idType), "int")
	if !isInteger {
		id, err := newID()
		if err != nil {
			return "", err
		}
		query = strings.Replace(query, "INSERT INTO admins (", "INSERT INTO admins (id, ", 1)
		query = strings.Replace(query, " VALUES (", " VALUES (?, ", 1)
		args = append([]any{id}, args...)
	}
	query = database.Bind(query)
	if database.driver == "mysql" {
		result, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			return "", err
		}
		if !isInteger {
			return args[0].(string), nil
		}
		generated, err := result.LastInsertId()
		return strconv.FormatInt(generated, 10), err
	}
	if database.driver == "sqlserver" {
		valuesAt := strings.Index(strings.ToUpper(query), " VALUES")
		if valuesAt < 0 {
			return "", errors.New("administrator insert has no VALUES clause")
		}
		query = query[:valuesAt] + " OUTPUT INSERTED.id" + query[valuesAt:]
	} else {
		query += ` RETURNING id`
	}
	var id any
	err = tx.QueryRowContext(ctx, query, args...).Scan(&id)
	if err != nil {
		return "", err
	}
	switch value := id.(type) {
	case []byte:
		return string(value), nil
	case string:
		return value, nil
	default:
		return fmt.Sprint(value), nil
	}
}

func administratorIDType(ctx context.Context, tx managedWriteTx, driver string) (string, error) {
	table := databaseTable(driver, "admins")
	if driver == "sqlite" || driver == "libsql" {
		rows, err := tx.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
		if err != nil {
			return "", err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var index, notNull, primary int
			var name, fieldType string
			var defaultValue any
			if err := rows.Scan(&index, &name, &fieldType, &notNull, &defaultValue, &primary); err != nil {
				return "", err
			}
			if strings.EqualFold(name, "id") {
				return fieldType, nil
			}
		}
		if err := rows.Err(); err != nil {
			return "", err
		}
		return "", errors.New("administrator id column is missing")
	}
	var query string
	args := []any{table, "id"}
	switch driver {
	case "pgx":
		query = `SELECT data_type FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2`
	case "mysql":
		query = `SELECT data_type FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?`
	case "sqlserver":
		query = `SELECT data_type FROM information_schema.columns WHERE table_schema = SCHEMA_NAME() AND table_name = @p1 AND column_name = @p2`
	default:
		return "", fmt.Errorf("unsupported administrator key inspection for %q", driver)
	}
	var fieldType string
	if err := tx.QueryRowContext(ctx, query, args...).Scan(&fieldType); err != nil {
		return "", fmt.Errorf("inspect administrator id type: %w", err)
	}
	return fieldType, nil
}

func (s *Store) AdminByUsername(ctx context.Context, username string) (Admin, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	query := s.Bind(`SELECT id, username, email, email_verified, notification_email, notification_email_verified, password_hash, totp_secret, disabled FROM admins WHERE username = ?`)
	var admin Admin
	var emailVerified, notificationEmailVerified bool
	if err := s.usersRead().QueryRowContext(queryCtx, query, nameutil.Normalize(username)).Scan(&admin.ID, &admin.Username, &admin.Email, &emailVerified, &admin.NotificationEmail, &notificationEmailVerified, &admin.PasswordHash, &admin.TOTPSecret, &admin.Disabled); err != nil {
		return Admin{}, err
	}
	admin.EmailVerified, admin.NotificationEmailVerified = emailVerified, notificationEmailVerified
	return admin, nil
}

// AdminByIdentifier resolves an administrator by normalized username or case-insensitive email.
func (s *Store) AdminByIdentifier(ctx context.Context, identifier string) (Admin, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	value := strings.TrimSpace(identifier)
	query := s.Bind(`SELECT id, username, email, email_verified, notification_email, notification_email_verified, password_hash, totp_secret, disabled FROM admins WHERE username = ? OR LOWER(email) = ?`)
	rows, err := s.usersRead().QueryContext(queryCtx, query, nameutil.Normalize(value), strings.ToLower(value))
	if err != nil {
		return Admin{}, err
	}
	defer func() { _ = rows.Close() }()
	var admin Admin
	if !rows.Next() {
		return Admin{}, sql.ErrNoRows
	}
	var emailVerified, notificationEmailVerified bool
	if err := rows.Scan(&admin.ID, &admin.Username, &admin.Email, &emailVerified, &admin.NotificationEmail, &notificationEmailVerified, &admin.PasswordHash, &admin.TOTPSecret, &admin.Disabled); err != nil {
		return Admin{}, err
	}
	admin.EmailVerified, admin.NotificationEmailVerified = emailVerified, notificationEmailVerified
	if rows.Next() {
		return Admin{}, sql.ErrNoRows
	}
	return admin, rows.Err()
}

func (s *Store) AdminByID(ctx context.Context, id string) (Admin, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	query := s.Bind(`SELECT id, username, email, email_verified, notification_email, notification_email_verified, password_hash, totp_secret, disabled FROM admins WHERE id = ?`)
	var admin Admin
	var emailVerified, notificationEmailVerified bool
	if err := s.usersRead().QueryRowContext(queryCtx, query, id).Scan(&admin.ID, &admin.Username, &admin.Email, &emailVerified, &admin.NotificationEmail, &notificationEmailVerified, &admin.PasswordHash, &admin.TOTPSecret, &admin.Disabled); err != nil {
		return Admin{}, err
	}
	admin.EmailVerified, admin.NotificationEmailVerified = emailVerified, notificationEmailVerified
	return admin, nil
}

func (s *Store) PrimaryAdmin(ctx context.Context) (Admin, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	query := s.Bind(`SELECT id, username, email, email_verified, notification_email, notification_email_verified, password_hash, totp_secret, disabled FROM admins WHERE is_primary = 1`)
	var admin Admin
	var emailVerified, notificationEmailVerified bool
	if err := s.usersRead().QueryRowContext(queryCtx, query).Scan(&admin.ID, &admin.Username, &admin.Email, &emailVerified, &admin.NotificationEmail, &notificationEmailVerified, &admin.PasswordHash, &admin.TOTPSecret, &admin.Disabled); err != nil {
		return Admin{}, err
	}
	admin.EmailVerified, admin.NotificationEmailVerified = emailVerified, notificationEmailVerified
	return admin, nil
}

func (s *Store) SetAdminTOTP(ctx context.Context, id string, encryptedSecret []byte) error {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	query := s.Bind(`UPDATE admins SET totp_secret = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`)
	result, err := s.execWriteUsers(queryCtx, query, encryptedSecret, id)
	if err != nil {
		return fmt.Errorf("save administrator authenticator: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check administrator authenticator update: %w", err)
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) EnableAdminTOTP(ctx context.Context, id string, encryptedSecret []byte, hashes []string) error {
	queryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.beginWrite(queryCtx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin administrator MFA update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	setQuery := s.Bind(`UPDATE admins SET totp_secret = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`)
	result, err := tx.ExecContext(queryCtx, setQuery, encryptedSecret, id)
	if err != nil {
		return fmt.Errorf("save administrator authenticator: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("check administrator authenticator update: %w", err)
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	deleteQuery := s.Bind(`DELETE FROM admin_recovery_keys WHERE admin_id = ?`)
	if _, err := tx.ExecContext(queryCtx, deleteQuery, id); err != nil {
		return fmt.Errorf("remove old administrator recovery keys: %w", err)
	}
	insertQuery := s.Bind(`INSERT INTO admin_recovery_keys (id, admin_id, key_hash) VALUES (?, ?, ?)`)
	for _, hash := range hashes {
		keyID, err := newID()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(queryCtx, insertQuery, keyID, id, hash); err != nil {
			return fmt.Errorf("save administrator recovery key: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit administrator MFA update: %w", err)
	}
	return nil
}

func (s *Store) ReplaceRecoveryKeys(ctx context.Context, adminID string, hashes []string) error {
	queryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.beginWrite(queryCtx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin recovery key update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	deleteQuery := s.Bind(`DELETE FROM admin_recovery_keys WHERE admin_id = ?`)
	if _, err := tx.ExecContext(queryCtx, deleteQuery, adminID); err != nil {
		return fmt.Errorf("remove old recovery keys: %w", err)
	}
	insertQuery := s.Bind(`INSERT INTO admin_recovery_keys (id, admin_id, key_hash) VALUES (?, ?, ?)`)
	for _, hash := range hashes {
		id, err := newID()
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(queryCtx, insertQuery, id, adminID, hash); err != nil {
			return fmt.Errorf("save recovery key: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit recovery keys: %w", err)
	}
	return nil
}

func (s *Store) ConsumeRecoveryKey(ctx context.Context, adminID, hash string) (bool, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	query := s.Bind(`DELETE FROM admin_recovery_keys WHERE admin_id = ? AND key_hash = ?`)
	result, err := s.execWriteUsers(queryCtx, query, adminID, hash)
	if err != nil {
		return false, fmt.Errorf("consume recovery key: %w", err)
	}
	changed, err := result.RowsAffected()
	return changed == 1, err
}

func (s *Store) CreateSession(ctx context.Context, session Session) error {
	if session.AuthMethod == "" {
		session.AuthMethod = "password"
	}
	if session.AuthMethod != "password" && session.AuthMethod != "server_token" {
		return errors.New("invalid administrator session authentication method")
	}
	if session.CreatedAt.IsZero() {
		session.CreatedAt = time.Now()
	}
	if session.LastActive.IsZero() {
		session.LastActive = time.Now()
	}
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	query := s.Bind(`INSERT INTO admin_sessions (token_hash, admin_id, csrf_hash, expires_at, created_at, last_active_at, ip_address, user_agent, must_change_password, auth_method) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if _, err := s.execWriteServer(queryCtx, query, session.TokenHash, session.AdminID, session.CSRFHash, session.ExpiresAt, session.CreatedAt, session.LastActive, session.IPAddress, session.UserAgent, session.MustChangePassword, session.AuthMethod); err != nil {
		return fmt.Errorf("create admin session: %w", err)
	}
	return nil
}

func (s *Store) SessionByToken(ctx context.Context, tokenHash string) (Session, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	query := s.Bind(`SELECT token_hash, admin_id, csrf_hash, expires_at, created_at, last_active_at, ip_address, user_agent, must_change_password, auth_method FROM admin_sessions WHERE token_hash = ?`)
	var session Session
	if err := s.serverRead().QueryRowContext(queryCtx, query, tokenHash).Scan(&session.TokenHash, &session.AdminID, &session.CSRFHash, &session.ExpiresAt, &session.CreatedAt, &session.LastActive, &session.IPAddress, &session.UserAgent, &session.MustChangePassword, &session.AuthMethod); err != nil {
		return Session{}, err
	}
	return session, nil
}

func (s *Store) TouchSession(ctx context.Context, tokenHash string, now time.Time) error {
	result, err := s.execWriteServer(ctx, s.Bind(`UPDATE admin_sessions SET last_active_at = ? WHERE token_hash = ? AND expires_at > ?`), now, tokenHash, now)
	if err != nil {
		return fmt.Errorf("update administrator session activity: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) UpdateSessionCSRF(ctx context.Context, tokenHash, csrfHash string, now time.Time) error {
	if tokenHash == "" || csrfHash == "" {
		return errors.New("administrator session and CSRF hashes are required")
	}
	result, err := s.execWriteServer(ctx, s.Bind(`UPDATE admin_sessions SET csrf_hash = ? WHERE token_hash = ? AND expires_at > ?`), csrfHash, tokenHash, now)
	if err != nil {
		return fmt.Errorf("refresh administrator session CSRF token: %w", err)
	}
	return requireOneRow(result)
}

func (s *Store) RotateSession(ctx context.Context, previousHash string, session Session, now time.Time) error {
	if session.AuthMethod == "" {
		session.AuthMethod = "password"
	}
	if session.AuthMethod != "password" && session.AuthMethod != "server_token" {
		return errors.New("invalid administrator session authentication method")
	}
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		result, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM admin_sessions WHERE token_hash = ?`), previousHash)
		if err != nil {
			return err
		}
		if err := requireOneRow(result); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.Bind(`INSERT INTO admin_sessions (token_hash, admin_id, csrf_hash, expires_at, created_at, last_active_at, ip_address, user_agent, must_change_password, auth_method) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`), session.TokenHash, session.AdminID, session.CSRFHash, session.ExpiresAt, session.CreatedAt, session.LastActive, session.IPAddress, session.UserAgent, session.MustChangePassword, session.AuthMethod)
		return err
	})
}

func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	query := s.Bind(`DELETE FROM admin_sessions WHERE token_hash = ?`)
	if _, err := s.execWriteServer(queryCtx, query, tokenHash); err != nil {
		return fmt.Errorf("delete admin session: %w", err)
	}
	return nil
}

func (s *Store) DeleteSessionsByAuthMethod(ctx context.Context, authMethod string) error {
	if authMethod == "" {
		return errors.New("administrator session authentication method is required")
	}
	if _, err := s.execWriteServer(ctx, s.Bind(`DELETE FROM admin_sessions WHERE auth_method = ?`), authMethod); err != nil {
		return fmt.Errorf("revoke administrator sessions by authentication method: %w", err)
	}
	return nil
}

func (s *Store) AdminSessionsForAdmin(ctx context.Context, adminID string, now time.Time) ([]Session, error) {
	rows, err := s.serverRead().QueryContext(ctx, s.Bind(`SELECT token_hash, admin_id, csrf_hash, expires_at, created_at, last_active_at, ip_address, user_agent FROM admin_sessions WHERE admin_id = ? AND expires_at > ? ORDER BY last_active_at DESC`), adminID, now)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	sessions := make([]Session, 0)
	for rows.Next() {
		var session Session
		if err := rows.Scan(&session.TokenHash, &session.AdminID, &session.CSRFHash, &session.ExpiresAt, &session.CreatedAt, &session.LastActive, &session.IPAddress, &session.UserAgent); err != nil {
			return nil, err
		}
		sessions = append(sessions, session)
	}
	return sessions, rows.Err()
}

func (s *Store) RevokeAdminSession(ctx context.Context, adminID, sessionID, currentTokenHash string, now time.Time) error {
	if len(sessionID) != 16 {
		return sql.ErrNoRows
	}
	for _, char := range sessionID {
		if (char < '0' || char > '9') && (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && char != '-' && char != '_' {
			return sql.ErrNoRows
		}
	}
	tx, err := s.beginWrite(ctx, ServerOwner)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, s.Bind(`SELECT token_hash FROM admin_sessions WHERE admin_id = ? AND substr(token_hash, 1, 16) = ? AND expires_at > ?`), adminID, sessionID, now)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var tokenHash string
	if !rows.Next() {
		return sql.ErrNoRows
	}
	if err := rows.Scan(&tokenHash); err != nil {
		return err
	}
	if rows.Next() {
		return errors.New("administrator session identifier is ambiguous")
	}
	if tokenHash == currentTokenHash {
		return errors.New("current administrator session cannot be revoked")
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM admin_sessions WHERE token_hash = ? AND admin_id = ?`), tokenHash, adminID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SaveSchedulerTask(ctx context.Context, task SchedulerTask) error {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	query := s.Bind(`INSERT INTO scheduler_tasks (id, name, task_type, enabled, schedule, next_run) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name, task_type = excluded.task_type, enabled = excluded.enabled, schedule = excluded.schedule, next_run = excluded.next_run`)
	enabled := 0
	if task.Enabled {
		enabled = 1
	}
	if _, err := s.execWriteServer(queryCtx, query, task.ID, task.Name, task.TaskType, enabled, task.Schedule, task.NextRun); err != nil {
		return fmt.Errorf("save scheduled task %q: %w", task.ID, err)
	}
	return nil
}

func (s *Store) SchedulerTasks(ctx context.Context) ([]SchedulerTask, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	query := `SELECT id, name, task_type, enabled, schedule, last_run, next_run, last_status, last_error, run_count, fail_count, locked_by, locked_at FROM scheduler_tasks ORDER BY id`
	rows, err := s.serverRead().QueryContext(queryCtx, s.Bind(query))
	if err != nil {
		return nil, fmt.Errorf("list scheduled tasks: %w", err)
	}
	defer func() { _ = rows.Close() }()
	tasks := make([]SchedulerTask, 0)
	for rows.Next() {
		var task SchedulerTask
		var enabled int
		var lastRun, nextRun, lockedAt sql.NullInt64
		var lastStatus, lastError, lockedBy sql.NullString
		if err := rows.Scan(&task.ID, &task.Name, &task.TaskType, &enabled, &task.Schedule, &lastRun, &nextRun, &lastStatus, &lastError, &task.RunCount, &task.FailCount, &lockedBy, &lockedAt); err != nil {
			return nil, fmt.Errorf("read scheduled task: %w", err)
		}
		task.Enabled = enabled != 0
		if lastRun.Valid {
			task.LastRun = lastRun.Int64
		}
		if nextRun.Valid {
			task.NextRun = nextRun.Int64
		}
		if lastStatus.Valid {
			task.LastStatus = lastStatus.String
		}
		if lastError.Valid {
			task.LastError = lastError.String
		}
		if lockedBy.Valid {
			task.LockedBy = lockedBy.String
		}
		if lockedAt.Valid {
			task.LockedAt = lockedAt.Int64
		}
		tasks = append(tasks, task)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate scheduled tasks: %w", err)
	}
	return tasks, nil
}

func (s *Store) StartSchedulerRun(ctx context.Context, taskID, nodeID string, startedAt, staleBefore int64) (int64, bool, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.beginWrite(queryCtx, ServerOwner)
	if err != nil {
		return 0, false, fmt.Errorf("begin scheduled task run: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	update := s.Bind(`UPDATE scheduler_tasks SET locked_by = ?, locked_at = ?, last_status = 'running', last_error = NULL WHERE id = ? AND enabled = 1 AND (task_type = 'local' OR locked_by IS NULL OR locked_by = '' OR locked_by = ? OR locked_at < ?)`)
	result, err := tx.ExecContext(queryCtx, update, nodeID, startedAt, taskID, nodeID, staleBefore)
	if err != nil {
		return 0, false, fmt.Errorf("acquire scheduled task lock: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return 0, false, fmt.Errorf("check scheduled task lock: %w", err)
	}
	if changed != 1 {
		return 0, false, nil
	}
	insert := s.Bind(`INSERT INTO scheduler_history (task_id, started_at, status) VALUES (?, ?, 'running')`)
	result, err = tx.ExecContext(queryCtx, insert, taskID, startedAt)
	if err != nil {
		return 0, false, fmt.Errorf("record scheduled task start: %w", err)
	}
	runID, err := result.LastInsertId()
	if err != nil {
		return 0, false, fmt.Errorf("read scheduled task run ID: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, false, fmt.Errorf("commit scheduled task start: %w", err)
	}
	return runID, true, nil
}

func (s *Store) FinishSchedulerRun(ctx context.Context, runID int64, taskID, nodeID, status, message string, startedAt, finishedAt int64) error {
	queryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.beginWrite(queryCtx, ServerOwner)
	if err != nil {
		return fmt.Errorf("begin scheduled task completion: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	updateHistory := s.Bind(`UPDATE scheduler_history SET finished_at = ?, status = ?, error = ?, duration_ms = ? WHERE id = ? AND status = 'running'`)
	if _, err := tx.ExecContext(queryCtx, updateHistory, finishedAt, status, nullableString(message), maxInt64(0, (finishedAt-startedAt)*1000), runID); err != nil {
		return fmt.Errorf("record scheduled task result: %w", err)
	}
	if status == "success" {
		query := s.Bind(`UPDATE scheduler_tasks SET last_run = ?, last_status = ?, last_error = NULL, run_count = run_count + 1, locked_by = NULL, locked_at = NULL WHERE id = ? AND locked_by = ?`)
		if _, err := tx.ExecContext(queryCtx, query, finishedAt, status, taskID, nodeID); err != nil {
			return fmt.Errorf("update successful scheduled task: %w", err)
		}
	} else {
		query := s.Bind(`UPDATE scheduler_tasks SET last_run = ?, last_status = ?, last_error = ?, fail_count = fail_count + 1, locked_by = NULL, locked_at = NULL WHERE id = ? AND locked_by = ?`)
		if _, err := tx.ExecContext(queryCtx, query, finishedAt, status, nullableString(message), taskID, nodeID); err != nil {
			return fmt.Errorf("update failed scheduled task: %w", err)
		}
	}
	trim := s.Bind(`DELETE FROM scheduler_history WHERE task_id = ? AND id NOT IN (SELECT id FROM scheduler_history WHERE task_id = ? ORDER BY started_at DESC, id DESC LIMIT 100)`)
	if _, err := tx.ExecContext(queryCtx, trim, taskID, taskID); err != nil {
		return fmt.Errorf("trim scheduled task history: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit scheduled task completion: %w", err)
	}
	return nil
}

func (s *Store) InterruptSchedulerRuns(ctx context.Context, nodeID string, finishedAt int64, reason string) error {
	queryCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := s.beginWrite(queryCtx, ServerOwner)
	if err != nil {
		return fmt.Errorf("begin scheduler interruption: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	history := s.Bind(`UPDATE scheduler_history SET finished_at = ?, status = 'interrupted', error = ?, duration_ms = (? - started_at) * 1000 WHERE status = 'running' AND task_id IN (SELECT id FROM scheduler_tasks WHERE locked_by = ? AND last_status = 'running')`)
	if _, err := tx.ExecContext(queryCtx, history, finishedAt, reason, finishedAt, nodeID); err != nil {
		return fmt.Errorf("mark scheduler history interrupted: %w", err)
	}
	tasks := s.Bind(`UPDATE scheduler_tasks SET last_run = ?, last_status = 'interrupted', last_error = ?, locked_by = NULL, locked_at = NULL WHERE locked_by = ? AND last_status = 'running'`)
	if _, err := tx.ExecContext(queryCtx, tasks, finishedAt, reason, nodeID); err != nil {
		return fmt.Errorf("mark scheduler tasks interrupted: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit scheduler interruption: %w", err)
	}
	return nil
}

func (s *Store) SchedulerHistory(ctx context.Context, taskID string) ([]SchedulerRun, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	query := s.Bind(`SELECT id, task_id, started_at, finished_at, status, error, duration_ms FROM scheduler_history WHERE task_id = ? ORDER BY started_at DESC, id DESC LIMIT 100`)
	rows, err := s.serverRead().QueryContext(queryCtx, query, taskID)
	if err != nil {
		return nil, fmt.Errorf("list scheduled task history: %w", err)
	}
	defer func() { _ = rows.Close() }()
	runs := make([]SchedulerRun, 0)
	for rows.Next() {
		var run SchedulerRun
		var finishedAt, duration sql.NullInt64
		var message sql.NullString
		if err := rows.Scan(&run.ID, &run.TaskID, &run.StartedAt, &finishedAt, &run.Status, &message, &duration); err != nil {
			return nil, fmt.Errorf("read scheduled task history: %w", err)
		}
		if finishedAt.Valid {
			run.FinishedAt = finishedAt.Int64
		}
		if message.Valid {
			run.Error = message.String
		}
		if duration.Valid {
			run.DurationMS = duration.Int64
		}
		runs = append(runs, run)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate scheduled task history: %w", err)
	}
	return runs, nil
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func maxInt64(left, right int64) int64 {
	if left > right {
		return left
	}
	return right
}

func newID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate ID: %w", err)
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(raw[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}

func DatabaseURL(host, database, username, password string) string {
	parsed := url.URL{Scheme: "postgres", Host: host, Path: database}
	if username != "" {
		parsed.User = url.UserPassword(username, password)
	}
	return parsed.String()
}
