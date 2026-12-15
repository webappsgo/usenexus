package mode

import (
	"errors"
	"strings"
)

type Mode string

const (
	Production  Mode = "production"
	Development Mode = "development"
	Debug       Mode = "debug"
)

func Normalize(value string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "prod", "production":
		return Production, nil
	case "dev", "devel", "development":
		return Development, nil
	case "debug":
		return Debug, nil
	default:
		return "", errors.New("mode must be production, development, or debug")
	}
}

func Resolve(cliValue, envValue, configValue string) (Mode, error) {
	for _, value := range []string{cliValue, envValue, configValue} {
		if strings.TrimSpace(value) == "" {
			continue
		}
		return Normalize(value)
	}
	return Production, nil
}

func DebugEnabled(cliSet, cliValue bool, envValue string, selected Mode) bool {
	if cliSet {
		return cliValue
	}
	if strings.TrimSpace(envValue) != "" {
		switch strings.ToLower(strings.TrimSpace(envValue)) {
		case "1", "true", "yes", "on":
			return true
		default:
			return false
		}
	}
	return selected == Debug
}
