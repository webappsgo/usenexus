package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// AdminPreferences stores a Server Admin's appearance and notification choices.
type AdminPreferences struct {
	Theme                  string                       `json:"theme"`
	FontSize               string                       `json:"font_size"`
	ReduceMotion           bool                         `json:"reduce_motion"`
	DateFormat             string                       `json:"date_format"`
	TimeFormat             string                       `json:"time_format"`
	Notifications          AdminNotificationPreferences `json:"notifications"`
	UpdateDismissedVersion string                       `json:"update_dismissed_version,omitempty"`
}

type adminPreferenceNotificationStorage struct {
	WebUI                  map[string]bool `json:"webui"`
	Email                  map[string]bool `json:"email"`
	UpdateDismissedVersion string          `json:"update_dismissed_version,omitempty"`
}

// AdminNotificationPreferences contains event-level channel choices for a Server Admin.
type AdminNotificationPreferences struct {
	WebUI map[string]bool `json:"webui"`
	Email map[string]bool `json:"email"`
}

var requiredAdminNotificationEvents = []string{"login_alert", "security_alert", "two_factor_changed", "password_changed", "token_regenerated", "recovery_key_used", "recovery_keys_low"}

var optionalAdminNotificationEvents = map[string]bool{
	"ssl_expiring": true, "ssl_renewed": false, "ssl_renewal_failed": true,
	"update_available": false, "update_installed": true, "update_failed": true, "update_staged": true,
	"disk_low": true, "database_error": true, "database_recovered": true, "backup_complete": false, "backup_failed": true,
	"scheduler_error": true,
}

var adminWebUIOnlyNotificationEvents = []string{"scheduler.task_manual_run", "admin.login", "admin.logout"}

// DefaultAdminPreferences returns the required default appearance and notification values.
func DefaultAdminPreferences() AdminPreferences {
	notifications := AdminNotificationPreferences{WebUI: make(map[string]bool), Email: make(map[string]bool)}
	for _, event := range requiredAdminNotificationEvents {
		notifications.WebUI[event] = true
		notifications.Email[event] = true
	}
	for event, emailDefault := range optionalAdminNotificationEvents {
		notifications.WebUI[event] = true
		notifications.Email[event] = emailDefault
	}
	for _, event := range adminWebUIOnlyNotificationEvents {
		notifications.WebUI[event] = true
	}
	return AdminPreferences{
		Theme:         "dark",
		FontSize:      "medium",
		DateFormat:    "YYYY-MM-DD",
		TimeFormat:    "24h",
		Notifications: notifications,
	}
}

// AdminPreferencesByID returns the stored preferences or the specification defaults.
func (s *Store) AdminPreferencesByID(ctx context.Context, adminID string) (AdminPreferences, error) {
	return s.AdminPreferencesByIDWithEmailDefaults(ctx, adminID, nil)
}

// AdminPreferencesByIDWithEmailDefaults overlays configured email defaults unless an event has a saved choice.
func (s *Store) AdminPreferencesByIDWithEmailDefaults(ctx context.Context, adminID string, emailDefaults map[string]bool) (AdminPreferences, error) {
	preferences := DefaultAdminPreferences()
	for event, enabled := range emailDefaults {
		if isAllowedAdminNotificationEvent(event) && !isRequiredAdminNotificationEvent(event) {
			if _, hasEmail := optionalAdminNotificationEvents[event]; hasEmail {
				preferences.Notifications.Email[event] = enabled
			}
		}
	}
	id, err := parseAdminPreferenceID(adminID)
	if err != nil {
		return AdminPreferences{}, err
	}
	var reduceMotion int
	var notifications string
	err = s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT theme, font_size, reduce_motion, date_format, time_format, notifications FROM admin_preferences WHERE admin_id = ?`), id).Scan(
		&preferences.Theme,
		&preferences.FontSize,
		&reduceMotion,
		&preferences.DateFormat,
		&preferences.TimeFormat,
		&notifications,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return preferences, nil
	}
	if err != nil {
		return AdminPreferences{}, fmt.Errorf("read Server Admin preferences: %w", err)
	}
	preferences.ReduceMotion = reduceMotion != 0
	if strings.TrimSpace(notifications) != "" {
		var stored adminPreferenceNotificationStorage
		if err := json.Unmarshal([]byte(notifications), &stored); err != nil {
			return AdminPreferences{}, fmt.Errorf("decode Server Admin notification preferences: %w", err)
		}
		for event, enabled := range stored.WebUI {
			preferences.Notifications.WebUI[event] = enabled
		}
		for event, enabled := range stored.Email {
			preferences.Notifications.Email[event] = enabled
		}
		preferences.UpdateDismissedVersion = stored.UpdateDismissedVersion
	}
	return preferences, nil
}

// SaveAdminPreferences validates and atomically stores a Server Admin's preferences.
func (s *Store) SaveAdminPreferences(ctx context.Context, adminID string, preferences AdminPreferences) error {
	id, err := parseAdminPreferenceID(adminID)
	if err != nil {
		return err
	}
	if err := validateAdminPreferences(preferences); err != nil {
		return err
	}
	if _, err := s.AdminByID(ctx, adminID); err != nil {
		return fmt.Errorf("verify Server Admin before saving preferences: %w", err)
	}
	stored := adminPreferenceNotificationStorage{WebUI: make(map[string]bool), Email: make(map[string]bool), UpdateDismissedVersion: preferences.UpdateDismissedVersion}
	for event, enabled := range preferences.Notifications.WebUI {
		if !isRequiredAdminNotificationEvent(event) {
			stored.WebUI[event] = enabled
		}
	}
	for event, enabled := range preferences.Notifications.Email {
		if !isRequiredAdminNotificationEvent(event) {
			stored.Email[event] = enabled
		}
	}
	notifications, err := json.Marshal(stored)
	if err != nil {
		return fmt.Errorf("encode Server Admin notification preferences: %w", err)
	}
	updatedAt := time.Now().Unix()
	var query string
	switch s.driver {
	case "sqlserver":
		query = `MERGE admin_preferences WITH (HOLDLOCK) AS target USING (SELECT ? AS admin_id, ? AS theme, ? AS font_size, ? AS reduce_motion, ? AS date_format, ? AS time_format, ? AS notifications, ? AS created_at, ? AS updated_at) AS source ON target.admin_id = source.admin_id WHEN MATCHED THEN UPDATE SET theme = source.theme, font_size = source.font_size, reduce_motion = source.reduce_motion, date_format = source.date_format, time_format = source.time_format, notifications = source.notifications, updated_at = source.updated_at WHEN NOT MATCHED THEN INSERT (admin_id, theme, font_size, reduce_motion, date_format, time_format, notifications, created_at, updated_at) VALUES (source.admin_id, source.theme, source.font_size, source.reduce_motion, source.date_format, source.time_format, source.notifications, source.created_at, source.updated_at);`
	case "mysql":
		query = `INSERT INTO admin_preferences (admin_id, theme, font_size, reduce_motion, date_format, time_format, notifications, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE theme = VALUES(theme), font_size = VALUES(font_size), reduce_motion = VALUES(reduce_motion), date_format = VALUES(date_format), time_format = VALUES(time_format), notifications = VALUES(notifications), updated_at = VALUES(updated_at)`
	default:
		query = `INSERT INTO admin_preferences (admin_id, theme, font_size, reduce_motion, date_format, time_format, notifications, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(admin_id) DO UPDATE SET theme = excluded.theme, font_size = excluded.font_size, reduce_motion = excluded.reduce_motion, date_format = excluded.date_format, time_format = excluded.time_format, notifications = excluded.notifications, updated_at = excluded.updated_at`
	}
	_, err = s.execWriteUsers(ctx, s.Bind(query), id, preferences.Theme, preferences.FontSize, boolInt(preferences.ReduceMotion), preferences.DateFormat, preferences.TimeFormat, string(notifications), updatedAt, updatedAt)
	if err != nil {
		return fmt.Errorf("save Server Admin preferences: %w", err)
	}
	return nil
}

func parseAdminPreferenceID(value string) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || id < 1 {
		return 0, errors.New("server admin ID is invalid")
	}
	return id, nil
}

func validateAdminPreferences(preferences AdminPreferences) error {
	if preferences.Theme != "dark" && preferences.Theme != "light" && preferences.Theme != "auto" {
		return errors.New("appearance theme is invalid")
	}
	if preferences.FontSize != "small" && preferences.FontSize != "medium" && preferences.FontSize != "large" {
		return errors.New("appearance font size is invalid")
	}
	if preferences.DateFormat != "YYYY-MM-DD" && preferences.DateFormat != "MM/DD/YYYY" && preferences.DateFormat != "DD/MM/YYYY" {
		return errors.New("appearance date format is invalid")
	}
	if preferences.TimeFormat != "12h" && preferences.TimeFormat != "24h" {
		return errors.New("appearance time format is invalid")
	}
	for event, enabled := range preferences.Notifications.WebUI {
		if !isAllowedAdminNotificationEvent(event) {
			return fmt.Errorf("unknown WebUI notification event %q", event)
		}
		if isRequiredAdminNotificationEvent(event) && !enabled {
			return fmt.Errorf("required security notification %q cannot be disabled", event)
		}
	}
	for event, enabled := range preferences.Notifications.Email {
		if !isEmailAdminNotificationEvent(event) {
			return fmt.Errorf("unknown Email notification event %q", event)
		}
		if isRequiredAdminNotificationEvent(event) && !enabled {
			return fmt.Errorf("required security notification %q cannot be disabled", event)
		}
	}
	return nil
}

func isRequiredAdminNotificationEvent(event string) bool {
	for _, required := range requiredAdminNotificationEvents {
		if event == required {
			return true
		}
	}
	return false
}

func isAllowedAdminNotificationEvent(event string) bool {
	if isRequiredAdminNotificationEvent(event) {
		return true
	}
	_, exists := optionalAdminNotificationEvents[event]
	if exists {
		return true
	}
	for _, webUIOnly := range adminWebUIOnlyNotificationEvents {
		if event == webUIOnly {
			return true
		}
	}
	return false
}

func isEmailAdminNotificationEvent(event string) bool {
	if isRequiredAdminNotificationEvent(event) {
		return true
	}
	_, exists := optionalAdminNotificationEvents[event]
	return exists
}
