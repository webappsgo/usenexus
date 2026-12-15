package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

type ComplianceReport struct {
	ID          string       `json:"id"`
	Standard    string       `json:"standard,omitempty"`
	Status      string       `json:"status"`
	Snapshot    string       `json:"-"`
	CreatedAt   time.Time    `json:"created_at"`
	CompletedAt sql.NullTime `json:"-"`
}
type ComplianceBreach struct {
	ID            string    `json:"id"`
	OccurredAt    time.Time `json:"occurred_at"`
	DiscoveredAt  time.Time `json:"discovered_at"`
	Categories    []string  `json:"categories"`
	AffectedCount int64     `json:"affected_count"`
	Description   string    `json:"description"`
	Containment   string    `json:"containment"`
	Status        string    `json:"status"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type SecurityBreach struct {
	ID              string        `json:"id"`
	Status          string        `json:"status"`
	Severity        string        `json:"severity"`
	Type            string        `json:"type"`
	Summary         string        `json:"summary"`
	Description     string        `json:"description"`
	Containment     string        `json:"containment,omitempty"`
	OccurredAt      time.Time     `json:"occurred_at"`
	DiscoveredAt    time.Time     `json:"discovered_at"`
	DetectedAt      time.Time     `json:"detected_at"`
	DetectedBy      string        `json:"detected_by"`
	DetectionMethod string        `json:"detection_method"`
	AffectedData    []string      `json:"affected_data"`
	AffectedCount   int           `json:"affected_count"`
	AffectedUsers   int           `json:"-"`
	ContainedAt     *time.Time    `json:"contained_at,omitempty"`
	NotifiedAt      *time.Time    `json:"notified_at,omitempty"`
	ResolvedAt      *time.Time    `json:"resolved_at,omitempty"`
	RootCause       string        `json:"root_cause,omitempty"`
	Remediation     string        `json:"remediation,omitempty"`
	Timeline        []BreachEvent `json:"timeline"`
	Compliance      []string      `json:"compliance"`
	NotifyDeadline  time.Time     `json:"notify_deadline"`
}

func (item *SecurityBreach) UnmarshalJSON(data []byte) error {
	type securityBreachAlias SecurityBreach
	decoded := struct {
		*securityBreachAlias
		LegacyAffectedUsers int `json:"affected_users"`
	}{securityBreachAlias: (*securityBreachAlias)(item)}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	if item.AffectedCount == 0 && decoded.LegacyAffectedUsers > 0 {
		item.AffectedCount = decoded.LegacyAffectedUsers
	}
	item.AffectedUsers = item.AffectedCount
	return nil
}

type BreachEvent struct {
	ID          string         `json:"id"`
	Type        string         `json:"type"`
	Description string         `json:"description"`
	Actor       string         `json:"actor"`
	CreatedAt   time.Time      `json:"created_at"`
	Details     map[string]any `json:"details,omitempty"`
}

type ComplianceAudit struct {
	ID        string    `json:"id"`
	Event     string    `json:"event"`
	Actor     string    `json:"actor"`
	CreatedAt time.Time `json:"timestamp"`
	SourceIP  string    `json:"source_ip"`
	UserAgent string    `json:"user_agent"`
	Details   string    `json:"details"`
}

func (s *Store) CreateSecurityBreach(ctx context.Context, item SecurityBreach, event BreachEvent) error {
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO security_breaches (id, status, severity, data_json, detected_at, notify_deadline, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`), item.ID, item.Status, item.Severity, string(data), item.DetectedAt, item.NotifyDeadline, item.DetectedAt, item.DetectedAt); err != nil {
			return err
		}
		return insertBreachEvent(ctx, tx, s, item.ID, event)
	})
}

func (s *Store) ListSecurityBreaches(ctx context.Context) ([]SecurityBreach, error) {
	rows, err := s.serverRead().QueryContext(ctx, s.Bind(`SELECT data_json, status, severity, detected_at, contained_at, notified_at, resolved_at, notify_deadline FROM security_breaches ORDER BY detected_at DESC, id DESC`))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := make([]SecurityBreach, 0)
	for rows.Next() {
		item, err := scanSecurityBreach(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) SecurityBreachByID(ctx context.Context, id string) (SecurityBreach, error) {
	item, err := scanSecurityBreach(s.serverRead().QueryRowContext(ctx, s.Bind(`SELECT data_json, status, severity, detected_at, contained_at, notified_at, resolved_at, notify_deadline FROM security_breaches WHERE id = ?`), id))
	if err != nil {
		return SecurityBreach{}, err
	}
	item.Timeline, err = s.ListSecurityBreachEvents(ctx, id)
	return item, err
}

func (s *Store) UpdateSecurityBreach(ctx context.Context, item SecurityBreach, event BreachEvent) error {
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		result, err := tx.ExecContext(ctx, s.Bind(`UPDATE security_breaches SET status = ?, severity = ?, data_json = ?, detected_at = ?, contained_at = ?, notified_at = ?, resolved_at = ?, notify_deadline = ?, updated_at = ? WHERE id = ?`), item.Status, item.Severity, string(data), item.DetectedAt, item.ContainedAt, item.NotifiedAt, item.ResolvedAt, item.NotifyDeadline, event.CreatedAt, item.ID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count == 0 {
			if err != nil {
				return err
			}
			return sql.ErrNoRows
		}
		return insertBreachEvent(ctx, tx, s, item.ID, event)
	})
}

func (s *Store) ListSecurityBreachEvents(ctx context.Context, breachID string) ([]BreachEvent, error) {
	rows, err := s.serverRead().QueryContext(ctx, s.Bind(`SELECT id, event, actor, created_at, details_json FROM security_breach_events WHERE breach_id = ? ORDER BY created_at, id`), breachID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := make([]BreachEvent, 0)
	for rows.Next() {
		var item BreachEvent
		var details string
		if err := rows.Scan(&item.ID, &item.Type, &item.Actor, &item.CreatedAt, &details); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(details), &item.Details); err != nil {
			return nil, err
		}
		item.Description, _ = item.Details["description"].(string)
		items = append(items, item)
	}
	return items, rows.Err()
}

func scanSecurityBreach(row interface{ Scan(...any) error }) (SecurityBreach, error) {
	var item SecurityBreach
	var data string
	var containedAt, notifiedAt, resolvedAt sql.NullTime
	if err := row.Scan(&data, &item.Status, &item.Severity, &item.DetectedAt, &containedAt, &notifiedAt, &resolvedAt, &item.NotifyDeadline); err != nil {
		return SecurityBreach{}, err
	}
	if err := json.Unmarshal([]byte(data), &item); err != nil {
		return SecurityBreach{}, err
	}
	item.ContainedAt = nullableTimePointer(containedAt)
	item.NotifiedAt = nullableTimePointer(notifiedAt)
	item.ResolvedAt = nullableTimePointer(resolvedAt)
	item.Timeline = nil
	return item, nil
}

func nullableTimePointer(value sql.NullTime) *time.Time {
	if !value.Valid {
		return nil
	}
	result := value.Time.UTC()
	return &result
}

func insertBreachEvent(ctx context.Context, tx WriteTx, s *Store, breachID string, event BreachEvent) error {
	details := event.Details
	if details == nil {
		details = map[string]any{}
	}
	if event.Description != "" {
		details["description"] = event.Description
	}
	encoded, err := json.Marshal(details)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, s.Bind(`INSERT INTO security_breach_events (id, breach_id, event, actor, created_at, details_json) VALUES (?, ?, ?, ?, ?, ?)`), event.ID, breachID, event.Type, event.Actor, event.CreatedAt, string(encoded))
	return err
}

func (s *Store) CreateComplianceReport(ctx context.Context, item ComplianceReport) error {
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO compliance_reports (id, standard, status, snapshot_json, created_at) VALUES (?, ?, ?, '', ?)`), item.ID, item.Standard, item.Status, item.CreatedAt)
		return err
	})
}

func (s *Store) ComplianceReportByID(ctx context.Context, id string) (item ComplianceReport, err error) {
	err = s.Read(ctx, ServerOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, s.Bind(`SELECT id, standard, status, snapshot_json, created_at, completed_at FROM compliance_reports WHERE id = ?`), id).Scan(&item.ID, &item.Standard, &item.Status, &item.Snapshot, &item.CreatedAt, &item.CompletedAt)
	})
	return
}

func (s *Store) CompleteComplianceReport(ctx context.Context, id, snapshot string, completed time.Time) error {
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		result, err := tx.ExecContext(ctx, s.Bind(`UPDATE compliance_reports SET status = 'ready', snapshot_json = ?, completed_at = ? WHERE id = ? AND status = 'queued'`), snapshot, completed, id)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err == nil && count == 0 {
			return sql.ErrNoRows
		}
		return err
	})
}

func (s *Store) CreateComplianceBreach(ctx context.Context, item ComplianceBreach) error {
	categories, err := json.Marshal(item.Categories)
	if err != nil {
		return err
	}
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO compliance_breaches (id, occurred_at, discovered_at, categories_json, affected_count, description, containment, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`), item.ID, item.OccurredAt, item.DiscoveredAt, string(categories), item.AffectedCount, item.Description, item.Containment, item.Status, item.CreatedAt, item.UpdatedAt)
		return err
	})
}

func (s *Store) CreateComplianceBreachWithAudit(ctx context.Context, item ComplianceBreach, entry ComplianceAudit) error {
	categories, err := json.Marshal(item.Categories)
	if err != nil {
		return err
	}
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO compliance_breaches (id, occurred_at, discovered_at, categories_json, affected_count, description, containment, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`), item.ID, item.OccurredAt, item.DiscoveredAt, string(categories), item.AffectedCount, item.Description, item.Containment, item.Status, item.CreatedAt, item.UpdatedAt); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO compliance_audit (id, event, actor, created_at, source_ip, user_agent, details_json) VALUES (?, ?, ?, ?, ?, ?, ?)`), entry.ID, entry.Event, entry.Actor, entry.CreatedAt, entry.SourceIP, entry.UserAgent, entry.Details)
		return err
	})
}

func (s *Store) ComplianceBreachByID(ctx context.Context, id string) (item ComplianceBreach, err error) {
	err = s.Read(ctx, ServerOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		var categories string
		if err := db.QueryRowContext(ctx, s.Bind(`SELECT id, occurred_at, discovered_at, categories_json, affected_count, description, containment, status, created_at, updated_at FROM compliance_breaches WHERE id = ?`), id).Scan(&item.ID, &item.OccurredAt, &item.DiscoveredAt, &categories, &item.AffectedCount, &item.Description, &item.Containment, &item.Status, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return err
		}
		return json.Unmarshal([]byte(categories), &item.Categories)
	})
	return
}

func (s *Store) UpdateComplianceBreach(ctx context.Context, id, status, containment string, updated time.Time) (oldStatus string, err error) {
	err = s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT status FROM compliance_breaches WHERE id = ?`), id).Scan(&oldStatus); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, s.Bind(`UPDATE compliance_breaches SET status = ?, containment = ?, updated_at = ? WHERE id = ?`), status, containment, updated, id)
		return err
	})
	return
}

func (s *Store) UpdateComplianceBreachWithAudit(ctx context.Context, id, status, containment string, updated time.Time, entry ComplianceAudit) (oldStatus string, err error) {
	err = s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT status FROM compliance_breaches WHERE id = ?`), id).Scan(&oldStatus); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE compliance_breaches SET status = ?, containment = ?, updated_at = ? WHERE id = ?`), status, containment, updated, id); err != nil {
			return err
		}
		var values map[string]any
		if err := json.Unmarshal([]byte(entry.Details), &values); err != nil {
			return err
		}
		values["old_status"], values["new_status"] = oldStatus, status
		encoded, err := json.Marshal(values)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, s.Bind(`INSERT INTO compliance_audit (id, event, actor, created_at, source_ip, user_agent, details_json) VALUES (?, ?, ?, ?, ?, ?, ?)`), entry.ID, entry.Event, entry.Actor, entry.CreatedAt, entry.SourceIP, entry.UserAgent, string(encoded))
		return err
	})
	return
}

func (s *Store) AppendComplianceAudit(ctx context.Context, item ComplianceAudit) error {
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO compliance_audit (id, event, actor, created_at, source_ip, user_agent, details_json) VALUES (?, ?, ?, ?, ?, ?, ?)`), item.ID, item.Event, item.Actor, item.CreatedAt, item.SourceIP, item.UserAgent, item.Details)
		return err
	})
}

func (s *Store) ListComplianceAudit(ctx context.Context, event, cursor string, after, before time.Time, limit int) (items []ComplianceAudit, err error) {
	err = s.Read(ctx, ServerOwner, func(ctx context.Context, db ReadOnlyDatabase) error {
		query := `SELECT id, event, actor, created_at, source_ip, user_agent, details_json FROM compliance_audit WHERE 1 = 1`
		args := make([]any, 0, 7)
		if event != "" {
			query += ` AND event = ?`
			args = append(args, event)
		}
		if !after.IsZero() {
			query += ` AND created_at >= ?`
			args = append(args, after)
		}
		if !before.IsZero() {
			query += ` AND created_at <= ?`
			args = append(args, before)
		}
		if cursor != "" {
			query += ` AND (created_at < (SELECT created_at FROM compliance_audit WHERE id = ?) OR (created_at = (SELECT created_at FROM compliance_audit WHERE id = ?) AND id < ?))`
			args = append(args, cursor, cursor, cursor)
		}
		query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
		args = append(args, limit)
		rows, err := db.QueryContext(ctx, s.Bind(query), args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var item ComplianceAudit
			if err := rows.Scan(&item.ID, &item.Event, &item.Actor, &item.CreatedAt, &item.SourceIP, &item.UserAgent, &item.Details); err != nil {
				return err
			}
			items = append(items, item)
		}
		return rows.Err()
	})
	return
}
