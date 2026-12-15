package config

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"

	"gopkg.in/yaml.v3"
)

var blocklistIDPattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

func ValidateBlocklistSettings(settings BlocklistsConfig) error {
	if settings.Action != "reject" && settings.Action != "drop" {
		return errors.New("blocklist action must be reject or drop")
	}
	if len(settings.RejectMessage) > 500 {
		return errors.New("blocklist reject message must not exceed 500 characters")
	}
	seen := make(map[string]struct{}, len(settings.ExtraSources))
	for _, source := range settings.ExtraSources {
		if !blocklistIDPattern.MatchString(source.ID) || source.ID == "firehol_level1" {
			return fmt.Errorf("blocklist source id %q is invalid or reserved", source.ID)
		}
		if _, exists := seen[source.ID]; exists {
			return fmt.Errorf("blocklist source id %q is duplicated", source.ID)
		}
		seen[source.ID] = struct{}{}
		if source.Type != "ip" && source.Type != "domain" {
			return fmt.Errorf("blocklist source %s type must be ip or domain", source.ID)
		}
		format := source.Format
		if format == "" {
			format = "auto"
		}
		if format != "auto" && format != "plain" && format != "cidr" && format != "hosts" {
			return fmt.Errorf("blocklist source %s format must be auto, plain, cidr, or hosts", source.ID)
		}
		if source.Type != "ip" && (format == "cidr" || format == "hosts") {
			return fmt.Errorf("blocklist source %s format %s is only valid for ip sources", source.ID, format)
		}
		parsed, err := url.Parse(source.URL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
			return fmt.Errorf("blocklist source %s URL must be HTTPS", source.ID)
		}
	}
	return nil
}

// SaveBlocklistSettings updates only the specified blocklist keys in security.yml.
func SaveBlocklistSettings(configPath string, settings BlocklistsConfig) error {
	if err := ValidateBlocklistSettings(settings); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "security.yml")
	if err != nil {
		return err
	}
	blocklists := ensureYAMLMapValue(ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "security"), "blocklists")
	setYAMLScalar(blocklists, "enabled", fmt.Sprint(settings.Enabled), "!!bool")
	setYAMLScalar(blocklists, "auto_update", fmt.Sprint(settings.AutoUpdate), "!!bool")
	setYAMLScalar(blocklists, "action", settings.Action, "!!str")
	setYAMLScalar(blocklists, "reject_message", settings.RejectMessage, "!!str")
	setYAMLScalar(blocklists, "log_blocked", fmt.Sprint(settings.LogBlocked), "!!bool")
	items := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, source := range settings.ExtraSources {
		item := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setYAMLScalar(item, "id", source.ID, "!!str")
		setYAMLScalar(item, "type", source.Type, "!!str")
		setYAMLScalar(item, "url", source.URL, "!!str")
		format := source.Format
		if format == "" {
			format = "auto"
		}
		setYAMLScalar(item, "format", format, "!!str")
		setYAMLScalar(item, "enabled", fmt.Sprint(source.Enabled), "!!bool")
		items.Content = append(items.Content, item)
	}
	setYAMLNode(blocklists, "extra_sources", items)
	return saveAreaDocument(configPath, "security.yml", document)
}
