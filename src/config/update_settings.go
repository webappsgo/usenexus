package config

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var (
	stableMinimumVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	betaTimestampVersion = regexp.MustCompile(`^[0-9]{14}-beta$`)
	betaSemverVersion    = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-beta$`)
	develMinimumVersion  = regexp.MustCompile(`^[0-9a-fA-F]{7,40}$`)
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
	return validateUpdateMinimumVersions(settings)
}

func validateUpdateMinimumVersions(settings UpdateConfig) error {
	for name, value := range map[string]string{"cli_min_version": settings.CLIMinVersion, "agent_min_version": settings.AgentMinVersion} {
		if len(value) > 100 || strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("update %s must be at most 100 characters without line breaks", name)
		}
	}
	if settings.Branch == "devel" {
		if strings.TrimSpace(settings.AgentMinVersion) != "" {
			return errors.New("update agent_min_version must be empty on the devel channel")
		}
		if value := strings.TrimSpace(settings.CLIMinVersion); value != "" && !develMinimumVersion.MatchString(value) {
			return errors.New("update cli_min_version must be a short commit ID on the devel channel")
		}
		return nil
	}
	for name, value := range map[string]string{"cli_min_version": settings.CLIMinVersion, "agent_min_version": settings.AgentMinVersion} {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		valid := false
		switch settings.Branch {
		case "stable":
			valid = stableMinimumVersion.MatchString(value)
		case "beta":
			valid = betaTimestampVersion.MatchString(value) || betaSemverVersion.MatchString(value)
		}
		if !valid {
			return fmt.Errorf("update %s does not match the %s channel version format", name, settings.Branch)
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
