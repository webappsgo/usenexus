package config

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

const maximumTokenExpiry = 365 * 24 * time.Hour

func ParseTokenDuration(value string, allowNever bool) (time.Duration, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "0" || value == "never" {
		if allowNever {
			return 0, nil
		}
		return 0, errors.New("duration must be positive")
	}
	if duration, err := time.ParseDuration(value); err == nil {
		if duration <= 0 {
			return 0, errors.New("duration must be positive")
		}
		return duration, nil
	}
	for _, suffix := range []struct {
		text     string
		duration time.Duration
	}{{"days", 24 * time.Hour}, {"day", 24 * time.Hour}, {"d", 24 * time.Hour}, {"weeks", 7 * 24 * time.Hour}, {"week", 7 * 24 * time.Hour}, {"w", 7 * 24 * time.Hour}, {"months", 30 * 24 * time.Hour}, {"month", 30 * 24 * time.Hour}, {"years", 365 * 24 * time.Hour}, {"year", 365 * 24 * time.Hour}} {
		if strings.HasSuffix(value, suffix.text) {
			amountText := strings.TrimSpace(strings.TrimSuffix(value, suffix.text))
			amount, err := strconv.ParseFloat(amountText, 64)
			if err != nil || amount <= 0 || amount > float64((1<<63-1)/suffix.duration) {
				return 0, errors.New("duration value is out of range")
			}
			duration := time.Duration(amount * float64(suffix.duration))
			if duration <= 0 {
				return 0, errors.New("duration must be positive")
			}
			return duration, nil
		}
	}
	return 0, errors.New("duration must use seconds, minutes, hours, days, weeks, months, or years")
}

func ValidateTokenExpirySettings(settings TokenExpiryConfig) error {
	maxExpiry, err := ParseTokenDuration(settings.MaxExpiry, false)
	if err != nil || maxExpiry > maximumTokenExpiry {
		return errors.New("maximum token expiry must be a positive duration no greater than 365 days")
	}
	defaultExpiry, err := ParseTokenDuration(settings.DefaultExpiry, true)
	if err != nil || (defaultExpiry > 0 && defaultExpiry > maxExpiry) {
		return errors.New("default token expiry must be never or no greater than the maximum expiry")
	}
	reminder, err := ParseTokenDuration(settings.RotationReminder, false)
	if err != nil || reminder > maximumTokenExpiry {
		return errors.New("token rotation reminder must be a positive duration no greater than 365 days")
	}
	return nil
}

func (settings TokenExpiryConfig) MaxExpiryDuration() time.Duration {
	duration, _ := ParseTokenDuration(settings.MaxExpiry, false)
	return duration
}

func (settings TokenExpiryConfig) DefaultExpiryDuration() time.Duration {
	duration, _ := ParseTokenDuration(settings.DefaultExpiry, true)
	return duration
}

func (settings TokenExpiryConfig) RotationReminderDuration() time.Duration {
	duration, _ := ParseTokenDuration(settings.RotationReminder, false)
	return duration
}

func SaveTokenExpirySettings(configPath string, settings TokenExpiryConfig) error {
	if configPath == "" {
		return errors.New("configuration path is required")
	}
	if err := ValidateTokenExpirySettings(settings); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "security.yml")
	if err != nil {
		return err
	}
	tokens := ensureYAMLMapValue(ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "security"), "tokens")
	setYAMLScalar(tokens, "default_expiry", settings.DefaultExpiry, "!!str")
	setYAMLScalar(tokens, "max_expiry", settings.MaxExpiry, "!!str")
	setYAMLScalar(tokens, "rotation_reminder", settings.RotationReminder, "!!str")
	return saveAreaDocument(configPath, "security.yml", document)
}
