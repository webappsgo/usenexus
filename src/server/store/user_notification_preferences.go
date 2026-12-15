package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

var requiredUserNotificationEvents = []string{
	"password_changed",
	"two_factor_changed",
	"login_alert",
	"recovery_key_used",
	"recovery_keys_low",
}

var optionalUserNotificationEvents = []string{
	"api_token_created",
	"api_token_revoked",
	"profile_updated",
}

type UserNotificationPreferences struct {
	WebUI   map[string]bool `json:"webui"`
	Email   map[string]bool `json:"email,omitempty"`
	WebPush map[string]bool `json:"webpush,omitempty"`
}

func DefaultUserNotificationPreferences() UserNotificationPreferences {
	preferences := UserNotificationPreferences{
		WebUI: make(map[string]bool, len(requiredUserNotificationEvents)+len(optionalUserNotificationEvents)),
		Email: make(map[string]bool, len(requiredUserNotificationEvents)),
	}
	for _, event := range requiredUserNotificationEvents {
		preferences.WebUI[event] = true
		preferences.Email[event] = true
	}
	for _, event := range optionalUserNotificationEvents {
		preferences.WebUI[event] = true
	}
	return preferences
}

func (s *Store) UserNotificationPreferences(ctx context.Context, userID string) (UserNotificationPreferences, error) {
	if userID == "" {
		return UserNotificationPreferences{}, errors.New("user ID is required")
	}
	if _, _, err := s.UserNotificationAppearanceSettings(ctx, userID); err != nil {
		return UserNotificationPreferences{}, err
	}
	var encoded string
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT notifications FROM user_preferences WHERE user_id = ?`), userID).Scan(&encoded)
	if err != nil {
		return UserNotificationPreferences{}, fmt.Errorf("read user notification preferences: %w", err)
	}
	preferences := DefaultUserNotificationPreferences()
	if encoded == "" || encoded == "{}" {
		return preferences, nil
	}
	var stored UserNotificationPreferences
	if err := json.Unmarshal([]byte(encoded), &stored); err != nil {
		return UserNotificationPreferences{}, fmt.Errorf("decode user notification preferences: %w", err)
	}
	for _, event := range optionalUserNotificationEvents {
		if value, exists := stored.WebUI[event]; exists {
			preferences.WebUI[event] = value
		}
	}
	return preferences, nil
}

func (s *Store) SaveUserNotificationPreferences(ctx context.Context, userID string, preferences UserNotificationPreferences) error {
	if userID == "" {
		return errors.New("user ID is required")
	}
	if err := validateUserNotificationPreferences(preferences); err != nil {
		return err
	}
	if _, _, err := s.UserNotificationAppearanceSettings(ctx, userID); err != nil {
		return err
	}
	stored := UserNotificationPreferences{WebUI: make(map[string]bool)}
	for _, event := range optionalUserNotificationEvents {
		if value, exists := preferences.WebUI[event]; exists {
			stored.WebUI[event] = value
		}
	}
	encoded, err := json.Marshal(stored)
	if err != nil {
		return fmt.Errorf("encode user notification preferences: %w", err)
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE user_preferences SET notifications = ?, updated_at = CURRENT_TIMESTAMP WHERE user_id = ?`), string(encoded), userID)
	if err != nil {
		return fmt.Errorf("save user notification preferences: %w", err)
	}
	return requireOneRow(result)
}

func validateUserNotificationPreferences(preferences UserNotificationPreferences) error {
	allowedWebUI := make(map[string]bool, len(requiredUserNotificationEvents)+len(optionalUserNotificationEvents))
	for _, event := range requiredUserNotificationEvents {
		allowedWebUI[event] = true
	}
	for _, event := range optionalUserNotificationEvents {
		allowedWebUI[event] = true
	}
	for event, enabled := range preferences.WebUI {
		if !allowedWebUI[event] {
			return fmt.Errorf("unknown WebUI notification event %q", event)
		}
		if isRequiredUserNotificationEvent(event) && !enabled {
			return fmt.Errorf("required security notification %q cannot be disabled", event)
		}
	}
	for event, enabled := range preferences.Email {
		if !isRequiredUserNotificationEvent(event) {
			return fmt.Errorf("unknown or optional Email notification event %q", event)
		}
		if !enabled {
			return fmt.Errorf("required security notification %q cannot be disabled", event)
		}
	}
	if len(preferences.WebPush) != 0 {
		return errors.New("web push preferences are unavailable")
	}
	return nil
}

func isRequiredUserNotificationEvent(event string) bool {
	for _, required := range requiredUserNotificationEvents {
		if event == required {
			return true
		}
	}
	return false
}
