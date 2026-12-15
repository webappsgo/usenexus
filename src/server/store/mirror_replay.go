package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"
)

type mirrorJournalEntry struct {
	seq           int64
	table         string
	rowKey        string
	operation     string
	rowData       string
	baseUpdatedAt sql.NullString
	baseRow       sql.NullString
}

type mirrorColumn struct {
	name       string
	kind       string
	primaryKey int
}

type remoteMirrorRow struct {
	values map[string]any
	found  bool
	count  int
}

func (s *Store) replayMirrorJournal(ctx context.Context) (int64, error) {
	var conflicts int64
	var lastSeq int64
	for {
		var entry mirrorJournalEntry
		err := s.mirrorDB.QueryRowContext(ctx, `SELECT seq, table_name, row_key, op, row_data, base_updated_at, base_row FROM mirror_journal WHERE seq>? ORDER BY seq LIMIT 1`, lastSeq).
			Scan(&entry.seq, &entry.table, &entry.rowKey, &entry.operation, &entry.rowData, &entry.baseUpdatedAt, &entry.baseRow)
		if errors.Is(err, sql.ErrNoRows) {
			break
		}
		if err != nil {
			return conflicts, fmt.Errorf("read mirror journal: %w", err)
		}
		lastSeq = entry.seq
		conflict, err := s.replayMirrorEntry(ctx, entry)
		if err != nil {
			return conflicts, err
		}
		if conflict {
			conflicts++
		}
		if _, err := s.mirrorDB.ExecContext(ctx, `DELETE FROM mirror_journal WHERE seq=?`, entry.seq); err != nil {
			return conflicts, fmt.Errorf("remove committed mirror journal entry %d: %w", entry.seq, err)
		}
	}
	if conflicts > 0 {
		s.mirrorStateMu.Lock()
		s.mirrorConflicts += conflicts
		s.mirrorStateMu.Unlock()
	}
	return conflicts, nil
}

func mirrorValueString(value any) string {
	if value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

func (s *Store) replayMirrorEntry(ctx context.Context, entry mirrorJournalEntry) (bool, error) {
	columns, err := readMirrorColumns(ctx, s.mirrorDB, entry.table)
	if err != nil {
		return false, err
	}
	key, err := decodeMirrorJSONMap(entry.rowKey)
	if err != nil {
		return false, fmt.Errorf("decode mirror row key for %s: %w", entry.table, err)
	}
	localRow, err := decodeMirrorJSONMap(entry.rowData)
	if err != nil {
		return false, fmt.Errorf("decode mirror row data for %s: %w", entry.table, err)
	}
	var base map[string]any
	if entry.baseRow.Valid {
		base, err = decodeMirrorJSONMap(entry.baseRow.String)
		if err != nil {
			return false, fmt.Errorf("decode mirror baseline for %s: %w", entry.table, err)
		}
	}
	decodeMirrorBlobs(localRow, columns)
	decodeMirrorBlobs(base, columns)
	decodeMirrorBlobs(key, columns)
	remote, err := s.lookupMirrorRemoteRow(ctx, entry.table, columns, key, base, localRow)
	if err != nil {
		return false, err
	}
	if mirrorEntryAlreadyApplied(entry.operation, remote, localRow) {
		return false, nil
	}
	if !mirrorBaselineMatches(entry, columns, remote, base) {
		s.reportMirrorEvent(MirrorEvent{
			Type: "database.sync_conflict", Table: entry.table, RowKey: entry.rowKey,
			LocalUpdatedAt: mirrorValueString(localRow["updated_at"]), RemoteUpdatedAt: mirrorValueString(remote.values["updated_at"]),
		})
		return true, nil
	}
	tx, err := s.serverWriteDB.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin remote mirror replay transaction: %w", err)
	}
	if err := applyMirrorJournalEntry(ctx, tx, s, entry, columns, key, localRow, base, remote); err != nil {
		_ = tx.Rollback()
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit remote mirror replay transaction: %w", err)
	}
	return false, nil
}

func readMirrorColumns(ctx context.Context, db *sql.DB, table string) ([]mirrorColumn, error) {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info("`+quoteMirrorIdentifier(table)+`")`)
	if err != nil {
		return nil, fmt.Errorf("inspect mirror table %s: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	columns := make([]mirrorColumn, 0)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, kind string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultValue, &primaryKey); err != nil {
			return nil, err
		}
		columns = append(columns, mirrorColumn{name: name, kind: kind, primaryKey: primaryKey})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return columns, nil
}

func (s *Store) lookupMirrorRemoteRow(ctx context.Context, table string, columns []mirrorColumn, key, base, local map[string]any) (remoteMirrorRow, error) {
	primary := make([]mirrorColumn, 0)
	for _, column := range columns {
		if column.primaryKey > 0 {
			primary = append(primary, column)
		}
	}
	sort.Slice(primary, func(i, j int) bool { return primary[i].primaryKey < primary[j].primaryKey })
	if len(primary) > 0 {
		clauses := make([]string, 0, len(primary))
		args := make([]any, 0, len(primary))
		for _, column := range primary {
			value, ok := key[column.name]
			if !ok {
				return remoteMirrorRow{}, fmt.Errorf("mirror row key for %s is missing %s", table, column.name)
			}
			clauses = append(clauses, `"`+quoteMirrorIdentifier(column.name)+`" = ?`)
			args = append(args, value)
		}
		query := `SELECT * FROM "` + quoteMirrorIdentifier(table) + `" WHERE ` + strings.Join(clauses, ` AND `)
		return readOneRemoteMirrorRow(ctx, s.serverWriteDB, s.Bind(query), columns, args...)
	}
	query := `SELECT * FROM "` + quoteMirrorIdentifier(table) + `"`
	rows, err := s.serverWriteDB.QueryContext(ctx, query)
	if err != nil {
		return remoteMirrorRow{}, fmt.Errorf("read unkeyed remote table %s: %w", table, err)
	}
	defer func() { _ = rows.Close() }()
	result := remoteMirrorRow{}
	for rows.Next() {
		values, err := scanMirrorRow(rows, columns)
		if err != nil {
			return result, err
		}
		if mirrorRowsEqual(values, base) || mirrorRowsEqual(values, local) {
			result.values = values
			result.found = true
			result.count++
		}
	}
	if err := rows.Err(); err != nil {
		return result, fmt.Errorf("iterate unkeyed remote table %s: %w", table, err)
	}
	return result, nil
}

func readOneRemoteMirrorRow(ctx context.Context, db *sql.DB, query string, columns []mirrorColumn, args ...any) (remoteMirrorRow, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return remoteMirrorRow{}, fmt.Errorf("read remote mirror row: %w", err)
	}
	defer func() { _ = rows.Close() }()
	result := remoteMirrorRow{}
	for rows.Next() {
		values, err := scanMirrorRow(rows, columns)
		if err != nil {
			return result, err
		}
		result.values = values
		result.found = true
		result.count++
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	return result, nil
}

func scanMirrorRow(rows *sql.Rows, columns []mirrorColumn) (map[string]any, error) {
	values := make([]any, len(columns))
	pointers := make([]any, len(columns))
	for index := range values {
		pointers[index] = &values[index]
	}
	if err := rows.Scan(pointers...); err != nil {
		return nil, err
	}
	row := make(map[string]any, len(columns))
	for index, column := range columns {
		row[column.name] = normalizeMirrorValue(values[index], column.kind)
	}
	return row, nil
}

func normalizeMirrorValue(value any, kind string) any {
	switch value := value.(type) {
	case nil:
		return nil
	case []byte:
		if strings.Contains(strings.ToUpper(kind), "BLOB") || strings.Contains(strings.ToUpper(kind), "BINARY") || strings.Contains(strings.ToUpper(kind), "BYTEA") {
			return "hex:" + hex.EncodeToString(value)
		}
		return string(value)
	case time.Time:
		return value.UTC().Format(time.RFC3339Nano)
	default:
		return fmt.Sprint(value)
	}
}

func decodeMirrorJSONMap(value string) (map[string]any, error) {
	result := make(map[string]any)
	if err := json.Unmarshal([]byte(value), &result); err != nil {
		return nil, err
	}
	return result, nil
}

func decodeMirrorBlobs(values map[string]any, columns []mirrorColumn) {
	for _, column := range columns {
		if !strings.Contains(strings.ToUpper(column.kind), "BLOB") && !strings.Contains(strings.ToUpper(column.kind), "BINARY") && !strings.Contains(strings.ToUpper(column.kind), "BYTEA") {
			continue
		}
		text, ok := values[column.name].(string)
		if !ok || !strings.HasPrefix(text, "hex:") {
			continue
		}
		decoded, err := hex.DecodeString(strings.TrimPrefix(text, "hex:"))
		if err == nil {
			values[column.name] = decoded
		}
	}
}

func mirrorEntryAlreadyApplied(operation string, remote remoteMirrorRow, local map[string]any) bool {
	if operation == "delete" {
		return !remote.found
	}
	return remote.found && mirrorRowsEqual(remote.values, local)
}

func mirrorBaselineMatches(entry mirrorJournalEntry, columns []mirrorColumn, remote remoteMirrorRow, base map[string]any) bool {
	if entry.operation == "insert" {
		return !remote.found
	}
	if !remote.found || remote.count != 1 {
		return false
	}
	for _, column := range columns {
		if strings.EqualFold(column.name, "updated_at") {
			if entry.baseUpdatedAt.Valid {
				return mirrorValuesEqual(remote.values[column.name], entry.baseUpdatedAt.String)
			}
			return remote.values[column.name] == nil
		}
	}
	return mirrorRowsEqual(remote.values, base)
}

func mirrorRowsEqual(left, right map[string]any) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		if other, ok := right[key]; !ok || !mirrorValuesEqual(value, other) {
			return false
		}
	}
	return true
}

func mirrorValuesEqual(left, right any) bool {
	if reflect.DeepEqual(left, right) {
		return true
	}
	if left == nil || right == nil {
		return false
	}
	return fmt.Sprint(left) == fmt.Sprint(right)
}

func applyMirrorJournalEntry(ctx context.Context, tx *sql.Tx, s *Store, entry mirrorJournalEntry, columns []mirrorColumn, key, local, base map[string]any, remote remoteMirrorRow) error {
	primary := make([]mirrorColumn, 0)
	for _, column := range columns {
		if column.primaryKey > 0 {
			primary = append(primary, column)
		}
	}
	sort.Slice(primary, func(i, j int) bool { return primary[i].primaryKey < primary[j].primaryKey })
	if entry.operation == "delete" {
		where, args := mirrorWhere(primary, key, columns, base)
		if len(args) == 0 {
			return fmt.Errorf("mirror delete %s has no safe row identity", entry.table)
		}
		_, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM "`+quoteMirrorIdentifier(entry.table)+`" WHERE `+where), args...)
		if err != nil {
			return fmt.Errorf("replay mirror delete from %s: %w", entry.table, err)
		}
		return nil
	}
	if entry.operation == "insert" || !remote.found {
		query, args := mirrorInsertQuery(entry.table, local)
		if _, err := tx.ExecContext(ctx, s.Bind(query), args...); err != nil {
			return fmt.Errorf("replay mirror insert into %s: %w", entry.table, err)
		}
		return nil
	}
	sets := make([]string, 0, len(local))
	args := make([]any, 0, len(local)+len(primary))
	for _, column := range columns {
		if _, isKey := key[column.name]; isKey {
			continue
		}
		value, ok := local[column.name]
		if !ok {
			continue
		}
		sets = append(sets, `"`+quoteMirrorIdentifier(column.name)+`"=?`)
		args = append(args, value)
	}
	where, whereArgs := mirrorWhere(primary, key, columns, base)
	if where == "" {
		return fmt.Errorf("mirror update %s has no safe row identity", entry.table)
	}
	args = append(args, whereArgs...)
	query := `UPDATE "` + quoteMirrorIdentifier(entry.table) + `" SET ` + strings.Join(sets, ",") + ` WHERE ` + where
	if _, err := tx.ExecContext(ctx, s.Bind(query), args...); err != nil {
		return fmt.Errorf("replay mirror update to %s: %w", entry.table, err)
	}
	return nil
}

func mirrorWhere(primary []mirrorColumn, key map[string]any, columns []mirrorColumn, baseline map[string]any) (string, []any) {
	clauses := make([]string, 0)
	args := make([]any, 0)
	if len(primary) > 0 {
		for _, column := range primary {
			value, ok := key[column.name]
			if !ok {
				return "", nil
			}
			clauses = append(clauses, `"`+quoteMirrorIdentifier(column.name)+`"=?`)
			args = append(args, value)
		}
		return strings.Join(clauses, ` AND `), args
	}
	for _, column := range columns {
		value, ok := baseline[column.name]
		if !ok {
			return "", nil
		}
		clauses = append(clauses, `("`+quoteMirrorIdentifier(column.name)+`"=? OR ("`+quoteMirrorIdentifier(column.name)+`" IS NULL AND ? IS NULL))`)
		args = append(args, value, value)
	}
	return strings.Join(clauses, ` AND `), args
}

func mirrorInsertQuery(table string, row map[string]any) (string, []any) {
	columns := make([]string, 0, len(row))
	for column := range row {
		columns = append(columns, column)
	}
	sort.Strings(columns)
	quoted := make([]string, len(columns))
	placeholders := make([]string, len(columns))
	args := make([]any, len(columns))
	for index, column := range columns {
		quoted[index] = `"` + quoteMirrorIdentifier(column) + `"`
		placeholders[index] = "?"
		args[index] = row[column]
	}
	return `INSERT INTO "` + quoteMirrorIdentifier(table) + `" (` + strings.Join(quoted, ",") + `) VALUES (` + strings.Join(placeholders, ",") + `)`, args
}

func quoteMirrorIdentifier(value string) string { return strings.ReplaceAll(value, `"`, `""`) }
