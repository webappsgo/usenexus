package config

import (
	"errors"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

var complianceStandards = []string{"gdpr", "ccpa", "hipaa", "soc2", "pci_dss", "iso27001", "fedramp", "lgpd", "pipeda", "appi", "pdpa"}

// ComplianceStandards returns the supported standards in their canonical order.
func ComplianceStandards() []string { return append([]string(nil), complianceStandards...) }

// SaveComplianceStandard atomically persists one standard in server.d/privacy.yml.
func SaveComplianceStandard(configPath, standard string, enabled bool) error {
	if strings.TrimSpace(configPath) == "" {
		return errors.New("configuration path is required")
	}
	valid := false
	for _, key := range complianceStandards {
		if key == standard {
			valid = true
			break
		}
	}
	if !valid {
		return errors.New("unsupported compliance standard")
	}
	_, document, err := readAreaDocumentForSave(configPath, "privacy.yml")
	if err != nil {
		return err
	}
	compliance := ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "compliance")
	setYAMLScalar(compliance, standard, strconv.FormatBool(enabled), "!!bool")
	return saveAreaDocument(configPath, "privacy.yml", document)
}

// ReadComplianceSettings reads enabled standards from canonical server.d/privacy.yml.
func ReadComplianceSettings(configPath string) (ComplianceConfig, error) {
	if strings.TrimSpace(configPath) == "" {
		return nil, errors.New("configuration path is required")
	}
	_, document, err := readAreaDocumentForSave(configPath, "privacy.yml")
	if err != nil {
		return nil, err
	}
	settings := make(ComplianceConfig, len(complianceStandards))
	root := document.Content[0]
	server := complianceYAMLNodeValue(root, "server")
	compliance := complianceYAMLNodeValue(server, "compliance")
	for _, standard := range complianceStandards {
		value := complianceYAMLNodeValue(compliance, standard)
		if value != nil {
			var enabled bool
			if err := value.Decode(&enabled); err != nil {
				return nil, err
			}
			settings[standard] = enabled
		}
	}
	return settings, nil
}

func complianceYAMLNodeValue(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}
