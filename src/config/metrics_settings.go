package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

// ValidateMetricsSettings checks the administrator-editable metrics settings.
func ValidateMetricsSettings(settings MetricsConfig) error {
	if settings.Loki.MaxEntries < 1 || settings.Loki.MaxEntries > 100000 {
		return errors.New("metrics.loki.max_entries must be between 1 and 100000")
	}
	maxAge, err := time.ParseDuration(settings.Loki.MaxAge)
	if err != nil || maxAge <= 0 {
		return errors.New("metrics.loki.max_age must be a valid positive duration")
	}
	return nil
}

// SaveMetricsSettings writes public metrics controls to security.yml.
func SaveMetricsSettings(configPath string, settings MetricsConfig) error {
	if configPath == "" {
		return errors.New("server configuration path is required")
	}
	if err := ValidateMetricsSettings(settings); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "security.yml")
	if err != nil {
		return err
	}
	metrics := ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "metrics")
	setYAMLScalar(metrics, "enabled", fmt.Sprint(settings.Enabled), "!!bool")
	setYAMLScalar(ensureYAMLMapValue(metrics, "root"), "enabled", fmt.Sprint(settings.Root.Enabled), "!!bool")
	setYAMLScalar(ensureYAMLMapValue(metrics, "auth"), "allow_unauthenticated", fmt.Sprint(settings.Auth.AllowUnauthenticated), "!!bool")
	setYAMLScalar(metrics, "include_system", fmt.Sprint(settings.IncludeSystem), "!!bool")
	setYAMLScalar(metrics, "include_runtime", fmt.Sprint(settings.IncludeRuntime), "!!bool")
	loki := ensureYAMLMapValue(metrics, "loki")
	setYAMLScalar(loki, "max_entries", fmt.Sprint(settings.Loki.MaxEntries), "!!int")
	setYAMLScalar(loki, "max_age", settings.Loki.MaxAge, "!!str")
	return saveAreaDocument(configPath, "security.yml", document)
}

// SaveMetricsTokens stores metrics service tokens in the protected secrets file.
func SaveMetricsTokens(configPath string, values map[string]string) (map[string]string, error) {
	if configPath == "" {
		return nil, errors.New("server configuration path is required")
	}
	EncryptionKeyMu.Lock()
	defer EncryptionKeyMu.Unlock()
	path := filepath.Join(filepath.Dir(configPath), "secrets.yml")
	if err := secureExistingSecretsFile(path); err != nil {
		return nil, err
	}
	var document yaml.Node
	data, err := os.ReadFile(path)
	if err == nil {
		if err := yaml.Unmarshal(data, &document); err != nil {
			return nil, fmt.Errorf("parse metrics secrets: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read metrics secrets: %w", err)
	}
	if len(document.Content) == 0 {
		document = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	metrics := ensureYAMLMapValue(document.Content[0], "metrics")
	prometheus := ensureYAMLMapValue(metrics, "prometheus")
	grafana := ensureYAMLMapValue(metrics, "grafana")
	lokiToken := ensureYAMLMapValue(ensureYAMLMapValue(metrics, "loki"), "token")
	for _, name := range []string{"prometheus", "grafana", "loki"} {
		value := values[name]
		if value == "" {
			var err error
			value, err = newMetricsToken()
			if err != nil {
				return nil, fmt.Errorf("generate %s metrics token: %w", name, err)
			}
		}
		if !validPrefixedToken(value, "mtr_") {
			return nil, fmt.Errorf("%s metrics token must be an mtr_ token with 32 base62 characters", name)
		}
		target := prometheus
		key := "token"
		switch name {
		case "grafana":
			target = grafana
		case "loki":
			target = lokiToken
			key = "pull"
		}
		setYAMLScalar(target, key, value, "!!str")
		values[name] = value
	}
	if err := saveYAMLConfig(path, &document); err != nil {
		return nil, fmt.Errorf("save metrics tokens: %w", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		return nil, fmt.Errorf("protect metrics secrets: %w", err)
	}
	return values, nil
}
