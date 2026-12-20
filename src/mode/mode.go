package mode

import (
	"errors"
	"strings"

	"github.com/webappsgo/usenexus/src/config"
)

type AppMode string

const (
	AppModeProduction  AppMode = "production"
	AppModeDevelopment AppMode = "development"
	AppModeDebug       AppMode = "debug"
)

func NormalizeAppMode(value string) (AppMode, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "prod", "production":
		return AppModeProduction, nil
	case "dev", "devel", "development":
		return AppModeDevelopment, nil
	case "debug":
		return AppModeDebug, nil
	default:
		return "", errors.New("mode must be production, development, or debug")
	}
}

func FormatAppModeLabel(appMode string, debugEnabled bool) string {
	appMode = strings.TrimSpace(appMode)
	if appMode == "" {
		appMode = string(AppModeProduction)
	}
	if debugEnabled {
		appMode += " [debugging]"
	}
	return appMode
}

func ResolveAppMode(cliMode, envMode, configMode string) (AppMode, error) {
	if strings.TrimSpace(cliMode) != "" {
		if selectedMode, err := NormalizeAppMode(cliMode); err == nil {
			return selectedMode, nil
		}
		config.WarnInvalidLayer("--mode")
	}
	if strings.TrimSpace(envMode) != "" {
		selectedMode, err := NormalizeAppMode(envMode)
		if err == nil {
			return selectedMode, nil
		}
		config.WarnInvalidLayer("MODE")
	}
	if strings.TrimSpace(configMode) != "" {
		selectedMode, err := NormalizeAppMode(configMode)
		if err == nil {
			return selectedMode, nil
		}
		config.WarnInvalidLayer("server.mode")
	}
	return AppModeProduction, nil
}

func IsDebugFlagEnabled(cliSet, cliValue bool, envValue string, selectedMode AppMode) bool {
	if cliSet {
		return cliValue
	}
	if strings.TrimSpace(envValue) == "" {
		return selectedMode == AppModeDebug
	}
	return config.ParseBoolOrDefault("DEBUG", envValue, selectedMode == AppModeDebug)
}
