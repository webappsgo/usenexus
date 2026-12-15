package config

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

var robotsPathPattern = regexp.MustCompile(`^/(?:[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)$`)
var keyserverHostPattern = regexp.MustCompile(`^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*$`)

// ValidateWebSettings validates the configured web, crawler, disclosure-policy, and security.txt settings.
func ValidateWebSettings(settings WebConfig) error {
	if err := validateCORS(settings.CORS); err != nil {
		return err
	}
	for name, paths := range map[string][]string{"robots.allow": settings.Robots.Allow, "robots.deny": settings.Robots.Deny} {
		if len(paths) > 100 {
			return fmt.Errorf("web.%s may contain at most 100 paths", name)
		}
		for _, path := range paths {
			if !robotsPathPattern.MatchString(path) || strings.Contains(path, "//") || strings.Contains(path, "..") || len(path) > 512 {
				return fmt.Errorf("web.%s contains an invalid path %q", name, path)
			}
		}
	}
	security := settings.Security
	if len(security.Policy) > 65536 || !utf8.ValidString(security.Policy) {
		return errors.New("web.security.policy must be valid UTF-8 and no larger than 65,536 bytes")
	}
	if strings.TrimSpace(security.ReportURL) == "" {
		return errors.New("web.security.report_url is required")
	}
	if len(security.ReportURL) > 2048 {
		return errors.New("web.security.report_url is too long")
	}
	if security.ReportURL != "" {
		parsed, err := url.Parse(security.ReportURL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return errors.New("web.security.report_url must be an absolute HTTPS URL without credentials, query, or fragment")
		}
	}
	if security.Expires != "" {
		if _, err := time.Parse(time.RFC3339, security.Expires); err != nil {
			if _, dateErr := time.Parse("2006-01-02", security.Expires); dateErr != nil {
				return errors.New("web.security.expires must be an RFC 3339 timestamp or YYYY-MM-DD date")
			}
		}
	}
	if len(security.Keyservers) > 20 {
		return errors.New("web.security.keyservers may contain at most 20 hosts")
	}
	for _, host := range security.Keyservers {
		if len(host) > 253 || !keyserverHostPattern.MatchString(host) {
			return fmt.Errorf("web.security.keyservers contains an invalid hostname %q", host)
		}
	}
	return nil
}

// SaveWebSettings atomically writes the web settings to server.d/web.yml.
func SaveWebSettings(configPath string, settings WebConfig) error {
	if strings.TrimSpace(configPath) == "" {
		return errors.New("configuration path is required")
	}
	if err := ValidateWebSettings(settings); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "web.yml")
	if err != nil {
		return err
	}
	web := ensureYAMLMapValue(document.Content[0], "web")
	setYAMLScalar(web, "cors", settings.CORS, "!!str")
	robots := ensureYAMLMapValue(web, "robots")
	setYAMLSequence(robots, "allow", settings.Robots.Allow)
	setYAMLSequence(robots, "deny", settings.Robots.Deny)
	security := ensureYAMLMapValue(web, "security")
	setYAMLScalar(security, "report_url", settings.Security.ReportURL, "!!str")
	setYAMLScalar(security, "expires", settings.Security.Expires, "!!str")
	setYAMLScalar(security, "policy", settings.Security.Policy, "!!str")
	keyservers := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, host := range settings.Security.Keyservers {
		keyservers.Content = append(keyservers.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: host})
	}
	setYAMLNode(security, "keyservers", keyservers)
	return saveAreaDocument(configPath, "web.yml", document)
}

// SaveRootHealthzSetting persists the optional root health alias in server.yml.
func SaveRootHealthzSetting(configPath string, enabled bool) error {
	if strings.TrimSpace(configPath) == "" {
		return errors.New("configuration path is required")
	}
	_, document, err := readAreaDocumentForSave(configPath, "web.yml")
	if err != nil {
		return err
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	healthz := ensureYAMLMapValue(server, "healthz")
	root := ensureYAMLMapValue(healthz, "root")
	setYAMLScalar(root, "enabled", fmt.Sprint(enabled), "!!bool")
	return saveAreaDocument(configPath, "web.yml", document)
}
