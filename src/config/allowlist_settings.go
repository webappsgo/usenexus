package config

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// NormalizeAllowlistEntry validates and canonicalizes one IP or CIDR allowlist entry.
func NormalizeAllowlistEntry(entry IPAllowlistEntry) (IPAllowlistEntry, error) {
	prefix, err := parseAllowlistPrefix(entry.CIDR)
	if err != nil {
		return IPAllowlistEntry{}, errors.New("enter a valid IP address or CIDR")
	}
	if (prefix.Addr().Is4() && prefix.Bits() < 8) || (prefix.Addr().Is6() && prefix.Bits() < 16) {
		return IPAllowlistEntry{}, errors.New("allowlist ranges broader than IPv4 /8 or IPv6 /16 are not accepted")
	}
	if utf8.RuneCountInString(entry.Description) > 200 {
		return IPAllowlistEntry{}, errors.New("description must be at most 200 characters")
	}
	entry.CIDR = prefix.String()
	entry.Description = strings.TrimSpace(entry.Description)
	return entry, nil
}

// SaveAllowlistSettings persists only the configured trusted IP/CIDR list.
func SaveAllowlistSettings(configPath string, entries []IPAllowlistEntry) error {
	for index := range entries {
		normalized, err := NormalizeAllowlistEntry(entries[index])
		if err != nil {
			return fmt.Errorf("allowlist entry %d: %w", index+1, err)
		}
		entries[index] = normalized
	}
	_, document, err := readAreaDocumentForSave(configPath, "security.yml")
	if err != nil {
		return err
	}
	security := ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "security")
	sequence := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, entry := range entries {
		mapping := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "cidr"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: entry.CIDR})
		if entry.Description != "" {
			mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "description"}, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: entry.Description})
		}
		sequence.Content = append(sequence.Content, mapping)
	}
	setYAMLNode(security, "allowlist", sequence)
	return saveAreaDocument(configPath, "security.yml", document)
}
