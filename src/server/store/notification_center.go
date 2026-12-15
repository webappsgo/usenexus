package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

const maxNotificationsPerOwner = 100

// Notification is one persisted WebUI notification.
type Notification struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	Title     string    `json:"title"`
	Message   string    `json:"message"`
	Link      string    `json:"link,omitempty"`
	Read      bool      `json:"read"`
	CreatedAt time.Time `json:"created_at"`
}

// NotificationInput contains the fields supplied when the server creates a notification.
type NotificationInput struct {
	Type    string
	Title   string
	Message string
	Link    string
}

type notificationOwner struct {
	table  string
	column string
	id     any
}

func (s *Store) CreateAdminNotification(ctx context.Context, adminID string, input NotificationInput) (Notification, error) {
	id, err := parseAdminPreferenceID(adminID)
	if err != nil {
		return Notification{}, err
	}
	return s.createNotification(ctx, notificationOwner{table: "admin_notifications", column: "admin_id", id: id}, input)
}

func (s *Store) CreateUserNotification(ctx context.Context, userID any, input NotificationInput) (Notification, error) {
	id, err := notificationUserID(userID)
	if err != nil {
		return Notification{}, err
	}
	return s.createNotification(ctx, notificationOwner{table: "user_notifications", column: "user_id", id: id}, input)
}

func notificationUserID(value any) (any, error) {
	switch id := value.(type) {
	case string:
		if strings.TrimSpace(id) != "" {
			return id, nil
		}
	case int:
		if id > 0 {
			return id, nil
		}
	case int32:
		if id > 0 {
			return id, nil
		}
	case int64:
		if id > 0 {
			return id, nil
		}
	}
	return nil, errors.New("user ID is invalid")
}

func (s *Store) createNotification(ctx context.Context, owner notificationOwner, input NotificationInput) (Notification, error) {
	input.Type = strings.TrimSpace(input.Type)
	input.Title = strings.TrimSpace(input.Title)
	input.Message = strings.TrimSpace(input.Message)
	input.Link = strings.TrimSpace(input.Link)
	if err := validateNotificationInput(input); err != nil {
		return Notification{}, err
	}
	id, err := newID()
	if err != nil {
		return Notification{}, err
	}
	item := Notification{ID: "notif_" + id, Type: input.Type, Title: input.Title, Message: input.Message, Link: input.Link, CreatedAt: time.Now().UTC()}
	err = s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		query := fmt.Sprintf(`INSERT INTO %s (id, %s, type, title, message, link, is_read, created_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?)`, owner.table, owner.column)
		if _, err := tx.ExecContext(ctx, s.Bind(query), item.ID, owner.id, item.Type, item.Title, item.Message, item.Link, item.CreatedAt); err != nil {
			return fmt.Errorf("create notification: %w", err)
		}
		return trimNotificationsToLimit(ctx, tx, s, owner)
	})
	if err != nil {
		return Notification{}, err
	}
	return item, nil
}

func validateNotificationInput(input NotificationInput) error {
	switch input.Type {
	case "success", "info", "warning", "error", "security":
	default:
		return errors.New("notification type is invalid")
	}
	if input.Title == "" || len(input.Title) > 255 {
		return errors.New("notification title must contain 1 to 255 characters")
	}
	if input.Message == "" || len(input.Message) > 20000 {
		return errors.New("notification message must contain 1 to 20000 characters")
	}
	if len(input.Link) > 2048 || strings.ContainsAny(input.Link, "\r\n\x00") {
		return errors.New("notification link is invalid")
	}
	return nil
}

func trimNotificationsToLimit(ctx context.Context, tx WriteTx, s *Store, owner notificationOwner) error {
	for {
		query := fmt.Sprintf(`SELECT id FROM %s WHERE %s = ? ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`, owner.table, owner.column)
		rows, err := tx.QueryContext(ctx, s.Bind(query), owner.id, 1000, maxNotificationsPerOwner)
		if err != nil {
			return fmt.Errorf("list excess notifications: %w", err)
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read excess notification ID: %w", err)
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read excess notifications: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close excess notification rows: %w", err)
		}
		for _, id := range ids {
			deleteQuery := fmt.Sprintf(`DELETE FROM %s WHERE %s = ? AND id = ?`, owner.table, owner.column)
			if _, err := tx.ExecContext(ctx, s.Bind(deleteQuery), owner.id, id); err != nil {
				return fmt.Errorf("remove excess notification: %w", err)
			}
		}
		if len(ids) < 1000 {
			return nil
		}
	}
}

func (s *Store) ListAdminNotifications(ctx context.Context, adminID string, unreadOnly bool) ([]Notification, error) {
	id, err := parseAdminPreferenceID(adminID)
	if err != nil {
		return nil, err
	}
	return s.listNotifications(ctx, notificationOwner{table: "admin_notifications", column: "admin_id", id: id}, unreadOnly)
}

func (s *Store) ListUserNotifications(ctx context.Context, userID any, unreadOnly bool) ([]Notification, error) {
	id, err := notificationUserID(userID)
	if err != nil {
		return nil, err
	}
	return s.listNotifications(ctx, notificationOwner{table: "user_notifications", column: "user_id", id: id}, unreadOnly)
}

func (s *Store) UnreadAdminNotificationCount(ctx context.Context, adminID string) (int, error) {
	id, err := parseAdminPreferenceID(adminID)
	if err != nil {
		return 0, err
	}
	return s.unreadNotificationCount(ctx, notificationOwner{table: "admin_notifications", column: "admin_id", id: id})
}

func (s *Store) UnreadUserNotificationCount(ctx context.Context, userID any) (int, error) {
	id, err := notificationUserID(userID)
	if err != nil {
		return 0, err
	}
	return s.unreadNotificationCount(ctx, notificationOwner{table: "user_notifications", column: "user_id", id: id})
}

func (s *Store) unreadNotificationCount(ctx context.Context, owner notificationOwner) (int, error) {
	query := fmt.Sprintf(`SELECT COUNT(*) FROM %s WHERE %s = ? AND is_read = 0`, owner.table, owner.column)
	var count int
	if err := s.usersRead().QueryRowContext(ctx, s.Bind(query), owner.id).Scan(&count); err != nil {
		return 0, fmt.Errorf("count unread notifications: %w", err)
	}
	return count, nil
}

func (s *Store) listNotifications(ctx context.Context, owner notificationOwner, unreadOnly bool) ([]Notification, error) {
	query := fmt.Sprintf(`SELECT id, type, title, message, link, is_read, created_at FROM %s WHERE %s = ?`, owner.table, owner.column)
	if unreadOnly {
		query += ` AND is_read = 0`
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT ?`
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(query), owner.id, maxNotificationsPerOwner)
	if err != nil {
		return nil, fmt.Errorf("list notifications: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]Notification, 0, maxNotificationsPerOwner)
	for rows.Next() {
		var item Notification
		var read int
		if err := rows.Scan(&item.ID, &item.Type, &item.Title, &item.Message, &item.Link, &read, &item.CreatedAt); err != nil {
			return nil, fmt.Errorf("read notification: %w", err)
		}
		item.Read = read != 0
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate notifications: %w", err)
	}
	return items, nil
}

func (s *Store) MarkAdminNotificationRead(ctx context.Context, adminID, notificationID string) (bool, error) {
	id, err := parseAdminPreferenceID(adminID)
	if err != nil {
		return false, err
	}
	return s.markNotificationRead(ctx, notificationOwner{table: "admin_notifications", column: "admin_id", id: id}, notificationID)
}

func (s *Store) MarkUserNotificationRead(ctx context.Context, userID any, notificationID string) (bool, error) {
	id, err := notificationUserID(userID)
	if err != nil {
		return false, err
	}
	return s.markNotificationRead(ctx, notificationOwner{table: "user_notifications", column: "user_id", id: id}, notificationID)
}

func (s *Store) markNotificationRead(ctx context.Context, owner notificationOwner, notificationID string) (bool, error) {
	query := fmt.Sprintf(`UPDATE %s SET is_read = 1 WHERE %s = ? AND id = ? AND is_read = 0`, owner.table, owner.column)
	result, err := s.execWriteUsers(ctx, s.Bind(query), owner.id, strings.TrimSpace(notificationID))
	if err != nil {
		return false, fmt.Errorf("mark notification read: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("count updated notifications: %w", err)
	}
	if count > 1 {
		return false, errors.New("notification update affected multiple records")
	}
	return count == 1, nil
}

func (s *Store) MarkAllAdminNotificationsRead(ctx context.Context, adminID string) error {
	id, err := parseAdminPreferenceID(adminID)
	if err != nil {
		return err
	}
	return s.markAllNotificationsRead(ctx, notificationOwner{table: "admin_notifications", column: "admin_id", id: id})
}

func (s *Store) MarkAllUserNotificationsRead(ctx context.Context, userID any) error {
	id, err := notificationUserID(userID)
	if err != nil {
		return err
	}
	return s.markAllNotificationsRead(ctx, notificationOwner{table: "user_notifications", column: "user_id", id: id})
}

func (s *Store) markAllNotificationsRead(ctx context.Context, owner notificationOwner) error {
	query := fmt.Sprintf(`UPDATE %s SET is_read = 1 WHERE %s = ? AND is_read = 0`, owner.table, owner.column)
	if _, err := s.execWriteUsers(ctx, s.Bind(query), owner.id); err != nil {
		return fmt.Errorf("mark all notifications read: %w", err)
	}
	return nil
}

func (s *Store) ClearAdminNotifications(ctx context.Context, adminID string) error {
	id, err := parseAdminPreferenceID(adminID)
	if err != nil {
		return err
	}
	return s.clearNotifications(ctx, notificationOwner{table: "admin_notifications", column: "admin_id", id: id})
}

func (s *Store) ClearUserNotifications(ctx context.Context, userID any) error {
	id, err := notificationUserID(userID)
	if err != nil {
		return err
	}
	return s.clearNotifications(ctx, notificationOwner{table: "user_notifications", column: "user_id", id: id})
}

func (s *Store) clearNotifications(ctx context.Context, owner notificationOwner) error {
	query := fmt.Sprintf(`DELETE FROM %s WHERE %s = ?`, owner.table, owner.column)
	if _, err := s.execWriteUsers(ctx, s.Bind(query), owner.id); err != nil {
		return fmt.Errorf("clear notifications: %w", err)
	}
	return nil
}

// PruneNotifications removes notifications older than the configured retention period.
func (s *Store) PruneNotifications(ctx context.Context, retentionDays int) error {
	if retentionDays < 1 || retentionDays > 3650 {
		return errors.New("notification retention must be between 1 and 3650 days")
	}
	cutoff := time.Now().UTC().Add(-time.Duration(retentionDays) * 24 * time.Hour)
	return s.Write(ctx, UsersOwner, func(ctx context.Context, tx WriteTx) error {
		for _, table := range []string{"admin_notifications", "user_notifications"} {
			if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM `+table+` WHERE created_at < ?`), cutoff); err != nil {
				return fmt.Errorf("prune %s: %w", table, err)
			}
		}
		return nil
	})
}
