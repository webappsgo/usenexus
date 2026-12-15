package config

import (
	"errors"
	"net/mail"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

const maxHelpMarkdownBytes = 256 * 1024

func ValidateHelpPageSettings(settings HelpPageConfig) error {
	if len(settings.Content) == 0 {
		return errors.New("at least one localized help page is required")
	}
	contentFound := false
	for language, content := range settings.Content {
		if strings.TrimSpace(language) == "" || len(language) > 35 {
			return errors.New("help page language key is invalid")
		}
		if len(content) > maxHelpMarkdownBytes {
			return errors.New("help page content exceeds 256 KiB")
		}
		if strings.ContainsRune(content, '\x00') {
			return errors.New("help page content contains a null byte")
		}
		contentFound = contentFound || strings.TrimSpace(content) != ""
	}
	if !contentFound {
		return errors.New("help page content must not be empty")
	}
	if strings.TrimSpace(settings.MCP) == "" {
		return errors.New("MCP help content must not be empty")
	}
	if len(settings.MCP) > maxHelpMarkdownBytes {
		return errors.New("MCP help content exceeds 256 KiB")
	}
	if strings.ContainsRune(settings.MCP, '\x00') {
		return errors.New("MCP help content contains a null byte")
	}
	return nil
}

// SaveHelpPageSettings writes the help-page overrides to their owning area file.
func SaveHelpPageSettings(configPath string, settings HelpPageConfig) error {
	if configPath == "" {
		return errors.New("configuration path is required")
	}
	if err := ValidateHelpPageSettings(settings); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "pages.yml")
	if err != nil {
		return err
	}
	help := ensureYAMLMapValue(ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "pages"), "help")
	content := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	languages := make([]string, 0, len(settings.Content))
	for language := range settings.Content {
		languages = append(languages, language)
	}
	sort.Strings(languages)
	for _, language := range languages {
		content.Content = append(content.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: language},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: settings.Content[language]},
		)
	}
	setYAMLNode(help, "content", content)
	setYAMLScalar(help, "mcp", settings.MCP, "!!str")
	return saveAreaDocument(configPath, "pages.yml", document)
}

func ValidatePublicPageMarkdown(page, content string) error {
	if page != "about" && page != "privacy" && page != "terms" {
		return errors.New("page must be about, privacy, or terms")
	}
	if strings.TrimSpace(content) == "" {
		return errors.New("page content must not be empty")
	}
	if len(content) > maxHelpMarkdownBytes {
		return errors.New("page content exceeds 256 KiB")
	}
	if strings.ContainsRune(content, '\x00') {
		return errors.New("page content contains a null byte")
	}
	return nil
}

func SavePublicPageMarkdown(configPath, page, content string) error {
	if configPath == "" {
		return errors.New("configuration path is required")
	}
	if err := ValidatePublicPageMarkdown(page, content); err != nil {
		return err
	}
	_, document, err := readAreaDocumentForSave(configPath, "pages.yml")
	if err != nil {
		return err
	}
	pages := ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "pages")
	contentNode := ensureYAMLMapValue(pages, "content")
	setYAMLScalar(contentNode, page, content, "!!str")
	return saveAreaDocument(configPath, "pages.yml", document)
}

func ResetPublicPageMarkdown(configPath, page string) error {
	if configPath == "" {
		return errors.New("configuration path is required")
	}
	if page != "about" && page != "privacy" && page != "terms" && page != "help" {
		return errors.New("page must be about, privacy, terms, or help")
	}
	_, document, err := readAreaDocumentForSave(configPath, "pages.yml")
	if err != nil {
		return err
	}
	server := ensureYAMLMapValue(document.Content[0], "server")
	pages := ensureYAMLMapValue(server, "pages")
	if page == "help" {
		removeYAMLMapValue(pages, "help")
	} else if content := yamlMapNode(pages, "content"); content != nil {
		removeYAMLMapValue(content, page)
		if len(content.Content) == 0 {
			removeYAMLMapValue(pages, "content")
		}
	}
	return saveAreaDocument(configPath, "pages.yml", document)
}

func SaveContactPageSettings(configPath string, settings ContactPageConfig) error {
	if configPath == "" {
		return errors.New("configuration path is required")
	}
	if strings.TrimSpace(settings.SuccessMessage) == "" || len(settings.SuccessMessage) > 2000 || strings.ContainsRune(settings.SuccessMessage, '\x00') {
		return errors.New("contact success message must contain 1 to 2000 characters")
	}
	if settings.Captcha != "simple" && settings.Captcha != "hcaptcha" && settings.Captcha != "recaptcha" {
		return errors.New("contact captcha provider is invalid")
	}
	if settings.Antispam.MinFillSeconds < 0 || settings.Antispam.MaxAgeSeconds < 1 || settings.Antispam.PerIP < 1 || settings.Antispam.PerEmail < 1 || settings.Antispam.Global < 1 {
		return errors.New("contact anti-spam limits are invalid")
	}
	_, document, err := readAreaDocumentForSave(configPath, "pages.yml")
	if err != nil {
		return err
	}
	pages := ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "pages")
	contact := ensureYAMLMapValue(pages, "contact")
	encoded, err := yaml.Marshal(settings)
	if err != nil {
		return err
	}
	var node yaml.Node
	if err = yaml.Unmarshal(encoded, &node); err != nil {
		return err
	}
	*contact = *node.Content[0]
	return saveAreaDocument(configPath, "pages.yml", document)
}

// SaveContactGeneralEmail persists the public general contact address in contact.yml.
func SaveContactGeneralEmail(configPath, email string) error {
	if configPath == "" {
		return errors.New("configuration path is required")
	}
	email = strings.TrimSpace(email)
	if email != "" && !strings.Contains(email, "{fqdn}") {
		parsed, err := mail.ParseAddress(email)
		if err != nil || parsed.Address != email || strings.ContainsAny(email, ",;<>\r\n") {
			return errors.New("recipient email is invalid")
		}
	}
	_, document, err := readAreaDocumentForSave(configPath, "contact.yml")
	if err != nil {
		return err
	}
	general := ensureYAMLMapValue(ensureYAMLMapValue(ensureYAMLMapValue(document.Content[0], "server"), "contact"), "general")
	setYAMLScalar(general, "email", email, "!!str")
	return saveAreaDocument(configPath, "contact.yml", document)
}
