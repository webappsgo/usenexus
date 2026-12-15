package config

import (
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

var privacyVersionPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

// ValidatePrivacySettings validates the operator-controlled privacy settings.
func ValidatePrivacySettings(settings PrivacyConfig) error {
	if len(settings.Data.Sharing) > 20 {
		return errors.New("server.privacy.data.sharing may contain at most 20 entries")
	}
	for index, sharing := range settings.Data.Sharing {
		prefix := fmt.Sprintf("server.privacy.data.sharing[%d]", index)
		for _, field := range []struct{ name, value string }{{"condition", sharing.Condition}, {"when", sharing.When}, {"data", sharing.Data}} {
			if err := validatePrivacyText(prefix+"."+field.name, field.value, 500); err != nil {
				return err
			}
		}
	}
	if err := validatePrivacyText("server.privacy.retention.period", settings.Retention.Period, 2000); err != nil {
		return err
	}
	for _, field := range []struct{ name, value string }{{"message", settings.Consent.Message}, {"message_if_sold", settings.Consent.MessageIfSold}} {
		if err := validatePrivacyText("server.privacy.consent."+field.name, field.value, 2000); err != nil {
			return err
		}
	}
	if err := validatePrivacyText("server.privacy.consent.policy.text", settings.Consent.Policy.Text, 80); err != nil {
		return err
	}
	if !privacyVersionPattern.MatchString(settings.Consent.Policy.Version) {
		return errors.New("server.privacy.consent.policy.version must be 1-32 characters using letters, digits, dot, underscore, or hyphen")
	}
	if err := validatePrivacyPolicyURL(settings.Consent.Policy.URL); err != nil {
		return err
	}
	for _, field := range []struct{ name, value string }{{"decline", settings.Consent.Buttons.Decline}, {"accept", settings.Consent.Buttons.Accept}} {
		if err := validatePrivacyText("server.privacy.consent.buttons."+field.name, field.value, 40); err != nil {
			return err
		}
	}
	if err := validatePrivacyText("server.privacy.consent.preferences_text", settings.Consent.PreferencesText, 40); err != nil {
		return err
	}
	if !settings.Cookies.Essential.Enabled {
		return errors.New("server.privacy.cookies.essential.enabled must always be true")
	}
	for _, category := range []struct {
		name   string
		cookie PrivacyCookieConfig
	}{{"essential", settings.Cookies.Essential}, {"preferences", settings.Cookies.Preferences}, {"analytics", settings.Cookies.Analytics}} {
		for _, field := range []struct{ name, value string }{
			{"description", category.cookie.Description},
			{"description_suffix_not_sold", category.cookie.DescriptionSuffixNotSold},
			{"description_suffix_sold", category.cookie.DescriptionSuffixSold},
		} {
			if err := validatePrivacyText("server.privacy.cookies."+category.name+"."+field.name, field.value, 500); err != nil {
				return err
			}
		}
	}
	if len(settings.ThirdParty.Services) > 50 {
		return errors.New("server.privacy.third_party.services may contain at most 50 entries")
	}
	for index, service := range settings.ThirdParty.Services {
		prefix := fmt.Sprintf("server.privacy.third_party.services[%d]", index)
		for _, field := range []struct{ name, value string }{{"name", service.Name}, {"purpose", service.Purpose}, {"data_sent", service.DataSent}} {
			if strings.TrimSpace(field.value) == "" {
				return fmt.Errorf("%s.%s is required", prefix, field.name)
			}
			if err := validatePrivacyText(prefix+"."+field.name, field.value, 200); err != nil {
				return err
			}
		}
		if err := validateHTTPSURL(prefix+".policy_url", service.PolicyURL); err != nil {
			return err
		}
	}
	return nil
}

// LoadPrivacySettings reads the canonical privacy drop-in and falls back to
// defaults when persisted settings are invalid. The returned error lets the
// caller issue the required one-time configuration warning.
func LoadPrivacySettings(configPath string) (PrivacyConfig, error) {
	defaults := Default().Server.Privacy
	if strings.TrimSpace(configPath) == "" {
		return defaults, errors.New("configuration path is required")
	}
	_, document, err := readAreaDocument(configPath, "privacy.yml")
	if err != nil {
		return defaults, err
	}
	if err := rejectDuplicateYAMLKeys(document); err != nil {
		return defaults, fmt.Errorf("parse privacy settings: %w", err)
	}
	root := document.Content[0]
	server := privacyYAMLValue(root, "server")
	if server != nil && server.Kind != yaml.MappingNode {
		return defaults, errors.New("server in privacy.yml must be a mapping")
	}
	privacy := privacyYAMLValue(server, "privacy")
	if privacy == nil {
		return defaults, nil
	}
	if privacy.Kind != yaml.MappingNode {
		return defaults, errors.New("server.privacy in privacy.yml must be a mapping")
	}
	if err := validatePrivacyYAMLKeys(privacy, reflect.TypeOf(PrivacyConfig{}), "server.privacy"); err != nil {
		return defaults, err
	}
	if err := validatePrivacyYAMLBooleans(privacy, "server.privacy"); err != nil {
		return defaults, err
	}
	base := &yaml.Node{}
	if err := base.Encode(defaults); err != nil {
		return defaults, fmt.Errorf("encode default privacy settings: %w", err)
	}
	mergePrivacyYAML(base, privacy)
	var settings PrivacyConfig
	if err := base.Decode(&settings); err != nil {
		return defaults, fmt.Errorf("decode privacy settings: %w", err)
	}
	if err := ValidatePrivacySettings(settings); err != nil {
		return defaults, err
	}
	return settings, nil
}

// SavePrivacySettings atomically persists privacy settings in server.d/privacy.yml.
func SavePrivacySettings(configPath string, settings PrivacyConfig) error {
	if strings.TrimSpace(configPath) == "" {
		return errors.New("configuration path is required")
	}
	if err := ValidatePrivacySettings(settings); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "privacy.yml")
	if err != nil {
		return err
	}
	if err := rejectDuplicateYAMLKeys(document); err != nil {
		return fmt.Errorf("parse privacy settings: %w", err)
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	privacy := &yaml.Node{}
	if err := privacy.Encode(settings); err != nil {
		return fmt.Errorf("encode privacy settings: %w", err)
	}
	setYAMLNode(server, "privacy", privacy)
	return saveAreaDocument(configPath, "privacy.yml", document)
}

func validatePrivacyText(key, value string, maximum int) error {
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > maximum {
		return fmt.Errorf("%s must be valid text with at most %d characters", key, maximum)
	}
	for _, char := range value {
		if char == 0 || (char < 0x20 && char != '\n' && char != '\r' && char != '\t') {
			return fmt.Errorf("%s contains an invalid control character", key)
		}
	}
	return nil
}

func validatePrivacyPolicyURL(value string) error {
	if strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//") {
		parsed, err := url.Parse(value)
		if err == nil && !parsed.IsAbs() && parsed.Host == "" && !strings.Contains(value, "\\") {
			return nil
		}
	}
	return validateHTTPSURL("server.privacy.consent.policy.url", value)
}

func validateHTTPSURL(key, value string) error {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return fmt.Errorf("%s must be an HTTPS URL", key)
	}
	return nil
}

func validatePrivacyYAMLBooleans(node *yaml.Node, prefix string) error {
	paths := [][]string{
		{"data", "sold"}, {"data", "stored_on_server"},
		{"retention", "export_available"}, {"retention", "deletion_available"},
		{"consent", "show_until_acknowledged"}, {"consent", "show_preferences"},
		{"cookies", "essential", "enabled"}, {"cookies", "preferences", "enabled"},
		{"cookies", "analytics", "enabled"}, {"hash_report_ips"},
	}
	for _, path := range paths {
		value := node
		for _, key := range path {
			value = privacyYAMLValue(value, key)
			if value == nil {
				break
			}
		}
		if value != nil && (value.Kind != yaml.ScalarNode || value.Tag != "!!bool" || (value.Value != "true" && value.Value != "false")) {
			return fmt.Errorf("%s.%s must be a YAML boolean", prefix, strings.Join(path, "."))
		}
	}
	return nil
}

func validatePrivacyYAMLKeys(node *yaml.Node, valueType reflect.Type, path string) error {
	for valueType.Kind() == reflect.Pointer {
		valueType = valueType.Elem()
	}
	switch valueType.Kind() {
	case reflect.Struct:
		if node.Kind != yaml.MappingNode {
			return fmt.Errorf("%s must be a mapping", path)
		}
		fields := make(map[string]reflect.Type, valueType.NumField())
		for index := 0; index < valueType.NumField(); index++ {
			field := valueType.Field(index)
			name := strings.Split(field.Tag.Get("yaml"), ",")[0]
			if name == "" {
				name = field.Name
			}
			if name != "-" {
				fields[name] = field.Type
			}
		}
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			fieldType, ok := fields[key.Value]
			if !ok {
				return fmt.Errorf("%s.%s is not a supported privacy setting", path, key.Value)
			}
			if err := validatePrivacyYAMLKeys(value, fieldType, path+"."+key.Value); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		if node.Kind != yaml.SequenceNode {
			return fmt.Errorf("%s must be a sequence", path)
		}
		for index, child := range node.Content {
			if err := validatePrivacyYAMLKeys(child, valueType.Elem(), fmt.Sprintf("%s[%d]", path, index)); err != nil {
				return err
			}
		}
	}
	return nil
}

func privacyYAMLValue(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == key {
			return mapping.Content[index+1]
		}
	}
	return nil
}

func mergePrivacyYAML(defaults, overrides *yaml.Node) {
	if defaults == nil || overrides == nil || defaults.Kind != yaml.MappingNode || overrides.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(overrides.Content); index += 2 {
		key, value := overrides.Content[index], overrides.Content[index+1]
		current := privacyYAMLValue(defaults, key.Value)
		if current == nil {
			defaults.Content = append(defaults.Content, key, value)
			continue
		}
		if current.Kind == yaml.MappingNode && value.Kind == yaml.MappingNode {
			mergePrivacyYAML(current, value)
		} else {
			for child := 0; child+1 < len(defaults.Content); child += 2 {
				if defaults.Content[child].Value == key.Value {
					defaults.Content[child+1] = value
					break
				}
			}
		}
	}
}
