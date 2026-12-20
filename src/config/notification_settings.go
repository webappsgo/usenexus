package config

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ValidateNotificationsSettings validates the server-wide notification policy.
func ValidateNotificationsSettings(settings NotificationsConfig) error {
	if settings.RetentionDays < 1 || settings.RetentionDays > 3650 {
		return errors.New("server.notifications.retention_days must be between 1 and 3650")
	}
	switch settings.WebUI.Position {
	case "top-right", "top-left", "bottom-right", "bottom-left":
	default:
		return errors.New("server.notifications.webui.position must be top-right, top-left, bottom-right, or bottom-left")
	}
	if settings.WebUI.Duration < 0 || settings.WebUI.WarningDuration < 0 || settings.WebUI.Duration > 3600 || settings.WebUI.WarningDuration > 3600 {
		return errors.New("server.notifications.webui durations must be between 0 and 3600 seconds")
	}
	if settings.DatabaseError.Failures < 1 || settings.DatabaseError.Failures > 100 {
		return errors.New("server.notifications.database_error.failures must be between 1 and 100")
	}
	if err := validateNotificationRepeat("server.notifications.database_error.repeat", settings.DatabaseError.Repeat); err != nil {
		return err
	}
	if settings.DiskLow.ThresholdPercent < 1 || settings.DiskLow.ThresholdPercent > 100 {
		return errors.New("server.notifications.disk_low.threshold_percent must be between 1 and 100")
	}
	if err := validateNotificationRepeat("server.notifications.disk_low.repeat", settings.DiskLow.Repeat); err != nil {
		return err
	}
	switch settings.SSLExpiringDays {
	case 1, 3, 7:
	default:
		return errors.New("server.notifications.ssl_expiring_days must be 1, 3, or 7")
	}
	return nil
}

func validateNotificationRepeat(key, value string) error {
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return fmt.Errorf("%s must be a positive duration", key)
	}
	return nil
}

func normalizeNotificationsSettings(settings NotificationsConfig) (NotificationsConfig, []string) {
	defaults := DefaultNotificationsConfig()
	warnings := make([]string, 0)
	if settings.WebUI.Position == "" {
		settings.WebUI.Position = defaults.WebUI.Position
	}
	switch settings.WebUI.Position {
	case "top-right", "top-left", "bottom-right", "bottom-left":
	default:
		settings.WebUI.Position = defaults.WebUI.Position
		warnings = append(warnings, "invalid server.notifications.webui.position; using top-right")
	}
	if settings.WebUI.Duration < 0 || settings.WebUI.Duration > 3600 {
		settings.WebUI.Duration = defaults.WebUI.Duration
		warnings = append(warnings, "invalid server.notifications.webui.duration; using 3")
	}
	if settings.WebUI.WarningDuration < 0 || settings.WebUI.WarningDuration > 3600 {
		settings.WebUI.WarningDuration = defaults.WebUI.WarningDuration
		warnings = append(warnings, "invalid server.notifications.webui.warning_duration; using 5")
	}
	if settings.DatabaseError.Failures == 0 {
		settings.DatabaseError.Failures = defaults.DatabaseError.Failures
	}
	if settings.DatabaseError.Failures < 1 || settings.DatabaseError.Failures > 100 {
		settings.DatabaseError.Failures = defaults.DatabaseError.Failures
		warnings = append(warnings, "invalid server.notifications.database_error.failures; using 3")
	}
	if settings.DatabaseError.Repeat == "" {
		settings.DatabaseError.Repeat = defaults.DatabaseError.Repeat
	}
	if validateNotificationRepeat("server.notifications.database_error.repeat", settings.DatabaseError.Repeat) != nil {
		settings.DatabaseError.Repeat = defaults.DatabaseError.Repeat
		warnings = append(warnings, "invalid server.notifications.database_error.repeat; using 24h")
	}
	if settings.DiskLow.ThresholdPercent == 0 {
		settings.DiskLow.ThresholdPercent = defaults.DiskLow.ThresholdPercent
	}
	if settings.DiskLow.ThresholdPercent < 1 || settings.DiskLow.ThresholdPercent > 100 {
		settings.DiskLow.ThresholdPercent = defaults.DiskLow.ThresholdPercent
		warnings = append(warnings, "invalid server.notifications.disk_low.threshold_percent; using 85")
	}
	if settings.DiskLow.Repeat == "" {
		settings.DiskLow.Repeat = defaults.DiskLow.Repeat
	}
	if validateNotificationRepeat("server.notifications.disk_low.repeat", settings.DiskLow.Repeat) != nil {
		settings.DiskLow.Repeat = defaults.DiskLow.Repeat
		warnings = append(warnings, "invalid server.notifications.disk_low.repeat; using 24h")
	}
	if settings.SSLExpiringDays == 0 {
		settings.SSLExpiringDays = defaults.SSLExpiringDays
	}
	if settings.SSLExpiringDays != 1 && settings.SSLExpiringDays != 3 && settings.SSLExpiringDays != 7 {
		settings.SSLExpiringDays = defaults.SSLExpiringDays
		warnings = append(warnings, "invalid server.notifications.ssl_expiring_days; using 7")
	}
	if settings.RetentionDays < 1 || settings.RetentionDays > 3650 {
		settings.RetentionDays = defaults.RetentionDays
		warnings = append(warnings, "invalid server.notifications.retention_days; using 30")
	}
	return settings, warnings
}

// LoadNotificationsSettings loads the canonical notification policy drop-in.
func LoadNotificationsSettings(configPath string, bases ...NotificationsConfig) (NotificationsConfig, error) {
	defaults := DefaultNotificationsConfig()
	if len(bases) > 0 {
		defaults = bases[0]
	}
	if strings.TrimSpace(configPath) == "" {
		return defaults, errors.New("configuration path is required")
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return defaults, fmt.Errorf("read notification settings: %w", err)
	}
	merged, _, err := mergeDropIns(configPath, data)
	if err != nil {
		return defaults, err
	}
	return loadNotificationsSettingsFromData(merged, defaults)
}

func loadNotificationsSettingsFromData(data []byte, defaults NotificationsConfig) (NotificationsConfig, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return defaults, fmt.Errorf("parse notification settings: %w", err)
	}
	if err := rejectDuplicateYAMLKeys(&document); err != nil {
		return defaults, fmt.Errorf("parse notification settings: %w", err)
	}
	normalizeLegacyOverlaySections(&document)
	normalizeCanonicalSections(&document)
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return defaults, errors.New("notification settings must contain a YAML mapping")
	}
	root := document.Content[0]
	server := privacyYAMLValue(root, "server")
	if server != nil && server.Kind != yaml.MappingNode {
		return defaults, errors.New("server in notification settings must be a mapping")
	}
	notifications := privacyYAMLValue(server, "notifications")
	if notifications == nil {
		return defaults, nil
	}
	if err := validatePrivacyYAMLKeys(notifications, reflect.TypeOf(NotificationsConfig{}), "server.notifications"); err != nil {
		return defaults, err
	}
	base := &yaml.Node{}
	if err := base.Encode(defaults); err != nil {
		return defaults, fmt.Errorf("encode notification defaults: %w", err)
	}
	mergePrivacyYAML(base, notifications)
	var settings NotificationsConfig
	if err := base.Decode(&settings); err != nil {
		return defaults, fmt.Errorf("decode notification settings: %w", err)
	}
	settings.BackupSuccess = settings.Email.Events["backup_complete"]
	settings.BackupFailure = settings.Email.Events["backup_failed"]
	settings.SSLExpiring = settings.Email.Events["ssl_expiring"]
	settings.SSLRenewalFailed = settings.Email.Events["ssl_renewal_failed"]
	settings.SecurityAlerts = settings.Email.Events["security_alert"]
	settings.UpdateAvailable = settings.Email.Events["update_available"]
	settings.Email.SMTP.Password = ""
	if err := ValidateNotificationsSettings(settings); err != nil {
		return defaults, err
	}
	return settings, nil
}

// SaveNotificationsSettings atomically persists policy settings without writing SMTP credentials.
func SaveNotificationsSettings(configPath string, settings NotificationsConfig) error {
	if strings.TrimSpace(configPath) == "" {
		return errors.New("configuration path is required")
	}
	if err := ValidateNotificationsSettings(settings); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "notifications.yml")
	if err != nil {
		return err
	}
	if err := rejectDuplicateYAMLKeys(document); err != nil {
		return fmt.Errorf("parse notification settings: %w", err)
	}
	notifications := ensureYAMLMapValue(document.Content[0], "notify")
	setYAMLScalar(notifications, "retention_days", fmt.Sprint(settings.RetentionDays), "!!int")
	setNotificationNode(notifications, "webui", settings.WebUI)
	setNotificationNode(notifications, "database_error", settings.DatabaseError)
	setNotificationNode(notifications, "disk_low", settings.DiskLow)
	email := ensureYAMLMapValue(notifications, "email")
	setYAMLScalar(email, "ssl_expiring_days", fmt.Sprint(settings.SSLExpiringDays), "!!int")
	settings.Email.Events["backup_complete"] = settings.BackupSuccess || settings.Email.Events["backup_complete"]
	settings.Email.Events["backup_failed"] = settings.BackupFailure || settings.Email.Events["backup_failed"]
	settings.Email.Events["ssl_expiring"] = settings.SSLExpiring || settings.Email.Events["ssl_expiring"]
	settings.Email.Events["ssl_renewal_failed"] = settings.SSLRenewalFailed || settings.Email.Events["ssl_renewal_failed"]
	settings.Email.Events["security_alert"] = settings.SecurityAlerts || settings.Email.Events["security_alert"]
	settings.Email.Events["update_available"] = settings.UpdateAvailable || settings.Email.Events["update_available"]
	eventNames := make([]string, 0, len(settings.Email.Events))
	for name := range settings.Email.Events {
		eventNames = append(eventNames, name)
	}
	sort.Strings(eventNames)
	for _, name := range eventNames {
		setYAMLScalar(email, "events_"+name, fmt.Sprint(settings.Email.Events[name]), "!!bool")
	}
	return saveAreaDocument(configPath, "notifications.yml", document)
}

func setNotificationNode(node *yaml.Node, key string, value any) {
	encoded := &yaml.Node{}
	if err := encoded.Encode(value); err == nil {
		setYAMLNode(node, key, encoded)
	}
}
