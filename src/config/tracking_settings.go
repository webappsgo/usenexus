package config

import (
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

type TrackingConfig struct {
	Type string `yaml:"type" json:"type"`
	ID   string `yaml:"id" json:"id"`
	URL  string `yaml:"url" json:"url"`
}

var googleTrackingID = regexp.MustCompile(`^(UA-[0-9]+-[0-9]+|G-[A-Z0-9]+)$`)
var umamiTrackingID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$`)
var trackingDomain = regexp.MustCompile(`^(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func ValidateTracking(cfg *TrackingConfig) error {
	if cfg == nil {
		return errors.New("tracking configuration is required")
	}
	cfg.Type = strings.ToLower(strings.TrimSpace(cfg.Type))
	cfg.ID, cfg.URL = strings.TrimSpace(cfg.ID), strings.TrimSpace(cfg.URL)
	if cfg.Type == "" || cfg.Type == "none" {
		cfg.Type, cfg.ID, cfg.URL = "", "", ""
		return nil
	}
	switch cfg.Type {
	case "google":
		if !googleTrackingID.MatchString(cfg.ID) {
			return errors.New("invalid Google Analytics ID format")
		}
	case "matomo", "piwik":
		if _, err := strconv.Atoi(cfg.ID); err != nil || cfg.ID == "" {
			return errors.New("matomo/piwik ID must be an integer")
		}
		if cfg.URL == "" {
			return errors.New("matomo/piwik requires URL")
		}
	case "owa":
		if cfg.ID == "" || cfg.URL == "" {
			return errors.New("OWA requires site ID and URL")
		}
	case "fathom":
		if cfg.ID == "" {
			return errors.New("fathom requires site ID")
		}
	case "plausible":
		if !trackingDomain.MatchString(cfg.ID) {
			return errors.New("plausible requires a valid domain")
		}
	case "umami":
		if !umamiTrackingID.MatchString(cfg.ID) {
			return errors.New("umami ID must be a valid UUID")
		}
		if cfg.URL == "" {
			return errors.New("umami requires URL")
		}
	case "simple":
		cfg.ID, cfg.URL = "", ""
	case "cloudflare":
		if cfg.ID == "" {
			return errors.New("cloudflare requires beacon token")
		}
	default:
		return fmt.Errorf("unknown tracking type: %s", cfg.Type)
	}
	if cfg.URL != "" {
		u, err := url.Parse(cfg.URL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Contains(cfg.URL, "\\") {
			return errors.New("tracking URL must be an HTTPS origin or base path")
		}
		cfg.URL = strings.TrimSuffix(u.String(), "/")
	}
	return nil
}

func LoadTrackingSettings(configPath string) (TrackingConfig, error) {
	defaults := TrackingConfig{}
	if strings.TrimSpace(configPath) == "" {
		return defaults, errors.New("configuration path is required")
	}
	document, err := mergedConfigurationDocument(configPath)
	if err != nil {
		return defaults, err
	}
	if err := rejectDuplicateYAMLKeys(document); err != nil {
		return defaults, fmt.Errorf("parse tracking settings: %w", err)
	}
	root := document.Content[0]
	server := privacyYAMLValue(root, "server")
	if server != nil && server.Kind != yaml.MappingNode {
		return defaults, errors.New("server in privacy.yml must be a mapping")
	}
	tracking := privacyYAMLValue(server, "tracking")
	if tracking == nil {
		return defaults, nil
	}
	if tracking.Kind != yaml.MappingNode {
		return defaults, errors.New("server.tracking in privacy.yml must be a mapping")
	}
	if err := validatePrivacyYAMLKeys(tracking, reflect.TypeOf(TrackingConfig{}), "server.tracking"); err != nil {
		return defaults, err
	}
	var settings TrackingConfig
	if err := tracking.Decode(&settings); err != nil {
		return defaults, err
	}
	if err := ValidateTracking(&settings); err != nil {
		return defaults, err
	}
	return settings, nil
}

func SaveTrackingSettings(configPath string, settings TrackingConfig) error {
	if strings.TrimSpace(configPath) == "" {
		return errors.New("configuration path is required")
	}
	if err := ValidateTracking(&settings); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "privacy.yml")
	if err != nil {
		return err
	}
	if err := rejectDuplicateYAMLKeys(document); err != nil {
		return fmt.Errorf("parse tracking settings: %w", err)
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	node := &yaml.Node{}
	if err := node.Encode(settings); err != nil {
		return fmt.Errorf("encode tracking settings: %w", err)
	}
	setYAMLNode(server, "tracking", node)
	return saveAreaDocument(configPath, "privacy.yml", document)
}
