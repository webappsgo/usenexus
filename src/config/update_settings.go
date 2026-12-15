package config

import (
	"errors"
	"fmt"
	"strings"
)

// ValidateUpdateSettings checks the release channel, deferral, and advertised client minima.
func ValidateUpdateSettings(settings UpdateConfig) error {
	switch settings.Branch {
	case "stable", "beta", "devel":
	default:
		return errors.New("update branch must be stable, beta, or devel")
	}
	if settings.DeferDays < 0 || settings.DeferDays > 365 {
		return errors.New("update defer_days must be between 0 and 365")
	}
	if settings.Branch == "devel" && strings.TrimSpace(settings.AgentMinVersion) != "" {
		return errors.New("update agent_min_version must be empty on the devel channel")
	}
	for name, value := range map[string]string{"cli_min_version": settings.CLIMinVersion, "agent_min_version": settings.AgentMinVersion} {
		if len(value) > 100 || strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("update %s must be at most 100 characters without line breaks", name)
		}
	}
	return nil
}

// SaveUpdateSettings updates only the admin-managed server.update keys in server.yml.
func SaveUpdateSettings(configPath string, settings UpdateConfig) error {
	if err := ValidateUpdateSettings(settings); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "maintenance.yml")
	if err != nil {
		return err
	}
	update := ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "update")
	setYAMLScalar(update, "branch", settings.Branch, "!!str")
	setYAMLScalar(update, "auto_install", fmt.Sprintf("%t", settings.AutoInstall), "!!bool")
	setYAMLScalar(update, "defer_days", fmt.Sprintf("%d", settings.DeferDays), "!!int")
	setYAMLScalar(update, "cli_min_version", settings.CLIMinVersion, "!!str")
	setYAMLScalar(update, "agent_min_version", settings.AgentMinVersion, "!!str")
	return saveAreaDocument(configPath, "maintenance.yml", document)
}
