package config

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

var brandingPageNamePattern = regexp.MustCompile(`^(header|about|privacy|footer|terms)$`)
var brandingPageLanguagePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,34}$`)

func LocalizedBrandingPageBody(content BrandingPageContentConfig, language string) string {
	if value, ok := content.Body[language]; ok && strings.TrimSpace(value) != "" {
		return value
	}
	if value, ok := content.Body[strings.ToLower(language)]; ok && strings.TrimSpace(value) != "" {
		return value
	}
	return content.Body["default"]
}

func ValidateBrandingPageContent(name string, content BrandingPageContentConfig) error {
	if !brandingPageNamePattern.MatchString(name) {
		return errors.New("page content name must be header, about, privacy, footer, or terms")
	}
	if content.Format == "" {
		content.Format = "md"
	}
	if name == "header" || name == "footer" {
		if content.Format != "html" {
			return fmt.Errorf("server.branding.content.%s.format must be html", name)
		}
	} else if content.Format != "md" && content.Format != "html" && content.Format != "txt" {
		return fmt.Errorf("server.branding.content.%s.format must be md, html, or txt", name)
	}
	if len(content.Body) == 0 {
		return fmt.Errorf("server.branding.content.%s.body must contain a string or language map", name)
	}
	hasBody := false
	for language, body := range content.Body {
		if language != "default" && !brandingPageLanguagePattern.MatchString(language) {
			return fmt.Errorf("server.branding.content.%s.body language key %q is invalid", name, language)
		}
		if len(body) > 256<<10 {
			return fmt.Errorf("server.branding.content.%s.body.%s exceeds 256 KiB", name, language)
		}
		if strings.ContainsRune(body, '\x00') {
			return fmt.Errorf("server.branding.content.%s.body.%s contains a null byte", name, language)
		}
		hasBody = hasBody || strings.TrimSpace(body) != ""
	}
	if name != "footer" && !hasBody {
		return fmt.Errorf("server.branding.content.%s.body must not be empty", name)
	}
	return nil
}

func SaveBrandingPageContent(configPath, name string, content BrandingPageContentConfig) error {
	if configPath == "" {
		return errors.New("configuration path is required")
	}
	if content.Format == "" {
		content.Format = "md"
	}
	if err := ValidateBrandingPageContent(name, content); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "branding.yml")
	if err != nil {
		return err
	}
	encoded, err := yaml.Marshal(content)
	if err != nil {
		return fmt.Errorf("encode branding page content: %w", err)
	}
	var node yaml.Node
	if err := yaml.Unmarshal(encoded, &node); err != nil {
		return fmt.Errorf("decode branding page content: %w", err)
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	branding := ensureYAMLMapValue(server, "branding")
	pageContent := ensureYAMLMapValue(branding, "content")
	setYAMLNode(pageContent, name, node.Content[0])
	return saveAreaDocument(configPath, "branding.yml", document)
}

func ResetBrandingPageContent(configPath, name string) error {
	if configPath == "" {
		return errors.New("configuration path is required")
	}
	if !brandingPageNamePattern.MatchString(name) {
		return errors.New("page content name must be header, about, privacy, footer, or terms")
	}
	_, document, err := readAreaDocumentForSave(configPath, "branding.yml")
	if err != nil {
		return err
	}
	server := yamlMapNode(document.Content[0], "server")
	branding := yamlMapNode(server, "branding")
	content := yamlMapNode(branding, "content")
	if content != nil {
		removeYAMLMapValue(content, name)
		if len(content.Content) == 0 {
			removeYAMLMapValue(branding, "content")
		}
	}
	return saveAreaDocument(configPath, "branding.yml", document)
}

func validateLoadedBrandingPageContent(content *BrandingContentConfig, warnings *[]string) {
	entries := []struct {
		name  string
		value *BrandingPageContentConfig
	}{{"header", &content.Header}, {"about", &content.About}, {"privacy", &content.Privacy}, {"footer", &content.Footer}, {"terms", &content.Terms}}
	for _, entry := range entries {
		if entry.value.Format == "" && len(entry.value.Body) == 0 {
			continue
		}
		if err := ValidateBrandingPageContent(entry.name, *entry.value); err != nil {
			*warnings = append(*warnings, "invalid server.branding.content."+entry.name+" settings; using built-in content")
			*entry.value = BrandingPageContentConfig{}
		}
	}
}
