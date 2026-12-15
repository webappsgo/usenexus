package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const defaultOrganizationAuditRetentionDays = 730

type OrganizationAuditEvent struct {
	ID        string          `json:"id"`
	Event     string          `json:"event"`
	Category  string          `json:"category,omitempty"`
	Severity  string          `json:"severity,omitempty"`
	ActorType string          `json:"actor_type,omitempty"`
	Actor     string          `json:"actor,omitempty"`
	Target    json.RawMessage `json:"target,omitempty"`
	Details   json.RawMessage `json:"details,omitempty"`
	Result    string          `json:"result,omitempty"`
	NodeID    string          `json:"node_id,omitempty"`
	Reason    string          `json:"reason,omitempty"`
	Source    string          `json:"source,omitempty"`
	SourceIP  string          `json:"source_ip,omitempty"`
	UserAgent string          `json:"user_agent,omitempty"`
	CreatedAt time.Time       `json:"time"`
}

type OrganizationAuditFilter struct {
	Event  string
	Actor  string
	Target string
	Search string
	From   time.Time
	To     time.Time
	Limit  int
	Offset int
}

type OrganizationAuditExport struct {
	ID        string
	Format    string
	Payload   []byte
	CreatedAt time.Time
	ExpiresAt time.Time
}

func organizationAuditTable(orgID, suffix string) (string, error) {
	if strings.TrimSpace(orgID) == "" {
		return "", errors.New("organization ID is required")
	}
	digest := sha256.Sum256([]byte(orgID))
	return "org_audit_" + hex.EncodeToString(digest[:16]) + "_" + suffix, nil
}

func (s *Store) withOrganizationAuditTables(ctx context.Context, orgID string, fn func(context.Context, WriteTx, string, string, string) error) error {
	events, err := organizationAuditTable(orgID, "events")
	if err != nil {
		return err
	}
	settings, err := organizationAuditTable(orgID, "settings")
	if err != nil {
		return err
	}
	exports, err := organizationAuditTable(orgID, "exports")
	if err != nil {
		return err
	}
	events = databaseTable(s.driver, events)
	settings = databaseTable(s.driver, settings)
	exports = databaseTable(s.driver, exports)
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		for _, statement := range []string{
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id VARCHAR(128) PRIMARY KEY, event VARCHAR(255) NOT NULL, category VARCHAR(64) NOT NULL DEFAULT '', severity VARCHAR(16) NOT NULL DEFAULT '', actor_type VARCHAR(32) NOT NULL DEFAULT '', actor VARCHAR(255) NOT NULL DEFAULT '', target TEXT NOT NULL, details TEXT NOT NULL, result VARCHAR(16) NOT NULL DEFAULT '', node_id VARCHAR(255) NOT NULL DEFAULT '', reason TEXT NOT NULL, source VARCHAR(32) NOT NULL DEFAULT '', source_ip VARCHAR(128) NOT NULL DEFAULT '', user_agent TEXT NOT NULL, created_at TIMESTAMP NOT NULL)`, events),
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (name VARCHAR(64) PRIMARY KEY, value TEXT NOT NULL, updated_at TIMESTAMP NOT NULL)`, settings),
			fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id VARCHAR(128) PRIMARY KEY, format VARCHAR(16) NOT NULL, payload TEXT NOT NULL, created_at TIMESTAMP NOT NULL, expires_at TIMESTAMP NOT NULL)`, exports),
		} {
			if s.driver != "sqlite" {
				statement = dialectSchema(statement, s.driver)
			}
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("create organization audit storage: %w", err)
			}
		}
		return fn(ctx, tx, events, settings, exports)
	})
}

func (s *Store) AppendOrganizationAudit(ctx context.Context, orgID string, item OrganizationAuditEvent) error {
	if item.ID == "" || len(item.ID) > 128 || item.Event == "" || len(item.Event) > 255 || len(item.Category) > 64 || len(item.Severity) > 16 || len(item.ActorType) > 32 || len(item.Actor) > 255 || len(item.Result) > 16 || len(item.NodeID) > 255 || len(item.Reason) > 16*1024 || len(item.Source) > 32 || len(item.SourceIP) > 128 || len(item.UserAgent) > 2048 || item.CreatedAt.IsZero() {
		return errors.New("organization audit event ID, event name, and timestamp are required")
	}
	if len(item.Target) == 0 {
		item.Target = json.RawMessage(`{}`)
	}
	if len(item.Details) == 0 {
		item.Details = json.RawMessage(`{}`)
	}
	if len(item.Target) > 16*1024 || len(item.Details) > 16*1024 || !json.Valid(item.Target) || !json.Valid(item.Details) {
		return errors.New("organization audit event target and details must be valid JSON no larger than 16 KiB each")
	}
	if err := s.withOrganizationAuditTables(ctx, orgID, func(ctx context.Context, tx WriteTx, events, _, _ string) error {
		_, err := tx.ExecContext(ctx, s.Bind(fmt.Sprintf(`INSERT INTO %s (id, event, category, severity, actor_type, actor, target, details, result, node_id, reason, source, source_ip, user_agent, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, events)), item.ID, item.Event, item.Category, item.Severity, item.ActorType, item.Actor, string(item.Target), string(item.Details), item.Result, item.NodeID, item.Reason, item.Source, item.SourceIP, item.UserAgent, item.CreatedAt.UTC())
		return err
	}); err != nil {
		return err
	}
	return s.PruneOrganizationAudit(ctx, orgID, time.Now().UTC())
}

func (s *Store) OrganizationAuditRetention(ctx context.Context, orgID string) (int, error) {
	retention := defaultOrganizationAuditRetentionDays
	err := s.withOrganizationAuditTables(ctx, orgID, func(ctx context.Context, tx WriteTx, _, settings, _ string) error {
		err := tx.QueryRowContext(ctx, s.Bind(fmt.Sprintf(`SELECT value FROM %s WHERE name = ?`, settings)), "retention_days").Scan(&retention)
		if errors.Is(err, sql.ErrNoRows) {
			retention = defaultOrganizationAuditRetentionDays
			return nil
		}
		return err
	})
	return retention, err
}

func (s *Store) SetOrganizationAuditRetention(ctx context.Context, orgID string, days int) error {
	if days < 90 || int64(days) > int64((1<<63-1)/(24*time.Hour)) {
		return errors.New("organization audit retention must be at least 90 days and fit in a time duration")
	}
	if err := s.withOrganizationAuditTables(ctx, orgID, func(ctx context.Context, tx WriteTx, _, settings, _ string) error {
		updated := time.Now().UTC()
		result, err := tx.ExecContext(ctx, s.Bind(fmt.Sprintf(`UPDATE %s SET value = ?, updated_at = ? WHERE name = ?`, settings)), fmt.Sprintf("%d", days), updated, "retention_days")
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count > 0 {
			return err
		}
		var exists int
		if err := tx.QueryRowContext(ctx, s.Bind(fmt.Sprintf(`SELECT 1 FROM %s WHERE name = ?`, settings)), "retention_days").Scan(&exists); err == nil {
			return nil
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = tx.ExecContext(ctx, s.Bind(fmt.Sprintf(`INSERT INTO %s (name, value, updated_at) VALUES (?, ?, ?)`, settings)), "retention_days", fmt.Sprintf("%d", days), updated)
		return err
	}); err != nil {
		return err
	}
	return s.PruneOrganizationAudit(ctx, orgID, time.Now().UTC())
}

func (s *Store) ListOrganizationAudit(ctx context.Context, orgID string, filter OrganizationAuditFilter) ([]OrganizationAuditEvent, int, error) {
	if filter.Limit < 1 || filter.Limit > 100 || filter.Offset < 0 {
		return nil, 0, errors.New("invalid organization audit pagination")
	}
	var items []OrganizationAuditEvent
	total := 0
	err := s.withOrganizationAuditTables(ctx, orgID, func(ctx context.Context, tx WriteTx, events, _, _ string) error {
		where, args := organizationAuditWhere(filter)
		if err := tx.QueryRowContext(ctx, s.Bind(fmt.Sprintf(`SELECT COUNT(*) FROM %s%s`, events, where)), args...).Scan(&total); err != nil {
			return err
		}
		query := fmt.Sprintf(`SELECT id, event, category, severity, actor_type, actor, target, details, result, node_id, reason, source, source_ip, user_agent, created_at FROM %s%s ORDER BY created_at DESC, id DESC`, events, where)
		if s.driver == "sqlserver" {
			query += ` OFFSET ? ROWS FETCH NEXT ? ROWS ONLY`
			args = append(args, filter.Offset, filter.Limit)
		} else {
			query += ` LIMIT ? OFFSET ?`
			args = append(args, filter.Limit, filter.Offset)
		}
		rows, err := tx.QueryContext(ctx, s.Bind(query), args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var item OrganizationAuditEvent
			var target, details string
			if err := rows.Scan(&item.ID, &item.Event, &item.Category, &item.Severity, &item.ActorType, &item.Actor, &target, &details, &item.Result, &item.NodeID, &item.Reason, &item.Source, &item.SourceIP, &item.UserAgent, &item.CreatedAt); err != nil {
				return err
			}
			item.Target = json.RawMessage(target)
			item.Details = json.RawMessage(details)
			items = append(items, item)
		}
		return rows.Err()
	})
	return items, total, err
}

func organizationAuditWhere(filter OrganizationAuditFilter) (string, []any) {
	clauses := make([]string, 0, 6)
	args := make([]any, 0, 6)
	if filter.Event != "" {
		clauses = append(clauses, "event = ?")
		args = append(args, filter.Event)
	}
	if filter.Actor != "" {
		clauses = append(clauses, "actor = ?")
		args = append(args, filter.Actor)
	}
	if filter.Target != "" {
		clauses = append(clauses, "target LIKE ?")
		args = append(args, "%"+filter.Target+"%")
	}
	if !filter.From.IsZero() {
		clauses = append(clauses, "created_at >= ?")
		args = append(args, filter.From.UTC())
	}
	if !filter.To.IsZero() {
		clauses = append(clauses, "created_at <= ?")
		args = append(args, filter.To.UTC())
	}
	if filter.Search != "" {
		needle := "%" + filter.Search + "%"
		clauses = append(clauses, "(event LIKE ? OR actor LIKE ? OR target LIKE ? OR details LIKE ?)")
		args = append(args, needle, needle, needle, needle)
	}
	if len(clauses) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

func (s *Store) CreateOrganizationAuditExport(ctx context.Context, orgID string, item OrganizationAuditExport) error {
	if item.ID == "" || item.ExpiresAt.Before(item.CreatedAt) || len(item.Payload) > 16<<20 {
		return errors.New("invalid or oversized organization audit export")
	}
	return s.withOrganizationAuditTables(ctx, orgID, func(ctx context.Context, tx WriteTx, _, _, exports string) error {
		_, err := tx.ExecContext(ctx, s.Bind(fmt.Sprintf(`INSERT INTO %s (id, format, payload, created_at, expires_at) VALUES (?, ?, ?, ?, ?)`, exports)), item.ID, item.Format, string(item.Payload), item.CreatedAt.UTC(), item.ExpiresAt.UTC())
		return err
	})
}

func (s *Store) OrganizationAuditExport(ctx context.Context, orgID, id string) (item OrganizationAuditExport, err error) {
	err = s.withOrganizationAuditTables(ctx, orgID, func(ctx context.Context, tx WriteTx, _, _, exports string) error {
		var payload string
		err := tx.QueryRowContext(ctx, s.Bind(fmt.Sprintf(`SELECT id, format, payload, created_at, expires_at FROM %s WHERE id = ?`, exports)), id).Scan(&item.ID, &item.Format, &payload, &item.CreatedAt, &item.ExpiresAt)
		if err != nil {
			return err
		}
		if !item.ExpiresAt.After(time.Now().UTC()) {
			_, _ = tx.ExecContext(ctx, s.Bind(fmt.Sprintf(`DELETE FROM %s WHERE id = ?`, exports)), id)
			return sql.ErrNoRows
		}
		item.Payload = []byte(payload)
		return nil
	})
	return
}

func (s *Store) PruneOrganizationAudit(ctx context.Context, orgID string, now time.Time) error {
	return s.withOrganizationAuditTables(ctx, orgID, func(ctx context.Context, tx WriteTx, events, settings, exports string) error {
		retention := defaultOrganizationAuditRetentionDays
		err := tx.QueryRowContext(ctx, s.Bind(fmt.Sprintf(`SELECT value FROM %s WHERE name = ?`, settings)), "retention_days").Scan(&retention)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if errors.Is(err, sql.ErrNoRows) {
			retention = defaultOrganizationAuditRetentionDays
		}
		cutoff := now.UTC().Add(-time.Duration(retention) * 24 * time.Hour)
		if _, err := tx.ExecContext(ctx, s.Bind(fmt.Sprintf(`DELETE FROM %s WHERE created_at < ?`, events)), cutoff); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.Bind(fmt.Sprintf(`DELETE FROM %s WHERE expires_at <= ?`, exports)), now.UTC())
		return err
	})
}
