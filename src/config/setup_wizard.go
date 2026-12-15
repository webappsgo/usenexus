package config

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

func SaveSetupTimezone(configPath, timezone string) error {
	if configPath == "" {
		return errors.New("configuration path is required")
	}
	timezone = strings.TrimSpace(timezone)
	if timezone == "" || len(timezone) > 100 {
		return errors.New("timezone is required")
	}
	if _, err := time.LoadLocation(timezone); err != nil {
		return errors.New("timezone is not recognized")
	}
	_, document, err := readAreaDocumentForSave(configPath, "maintenance.yml")
	if err != nil {
		return err
	}
	scheduler := ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "scheduler")
	setYAMLScalar(scheduler, "timezone", timezone, "!!str")
	return saveAreaDocument(configPath, "maintenance.yml", document)
}

func SaveSetupUsersEnabled(configPath string, enabled bool) error {
	if configPath == "" {
		return errors.New("configuration path is required")
	}
	_, document, err := readAreaDocumentForSave(configPath, "accounts.yml")
	if err != nil {
		return err
	}
	users := ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "users")
	setYAMLScalar(users, "enabled", fmt.Sprint(enabled), "!!bool")
	return saveAreaDocument(configPath, "accounts.yml", document)
}
