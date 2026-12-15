package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveHelpPageSettingsWritesPagesAreaFile(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := HelpPageConfig{
		Content: map[string]string{"en": "# usenexus help", "fr": "# Aide usenexus"},
		MCP:     "Use groups_list to browse groups and groups_articles to inspect public articles.",
	}
	if err := SaveHelpPageSettings(configPath, settings); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"server:", "pages:", "help:", "en: '# usenexus help'", "fr: '# Aide usenexus'", "mcp:", "groups_list"} {
		if !strings.Contains(string(saved), expected) {
			t.Errorf("pages area file missing %q: %s", expected, saved)
		}
	}
}

func TestSaveContactGeneralEmailPreservesOtherContactSettings(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	areaDir := filepath.Join(filepath.Dir(configPath), "server.d")
	if err := os.Mkdir(areaDir, 0700); err != nil {
		t.Fatal(err)
	}
	contactPath := filepath.Join(areaDir, "contact.yml")
	if err := os.WriteFile(contactPath, []byte("server:\n  contact:\n    security:\n      email: security@example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveContactGeneralEmail(configPath, "  contact@example.test  "); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Contact.General.Email != "contact@example.test" || loaded.Server.Contact.Security.Email != "security@example.test" {
		t.Fatalf("contact values = %+v", loaded.Server.Contact)
	}
	for _, invalid := range []string{"Not an address", "Admin <contact@example.test>", "one@example.test, two@example.test"} {
		if err := SaveContactGeneralEmail(configPath, invalid); err == nil {
			t.Errorf("invalid recipient %q was accepted", invalid)
		}
	}
}

func TestValidateHelpPageSettingsRejectsEmptyAndOversizedContent(t *testing.T) {
	for name, settings := range map[string]HelpPageConfig{
		"empty":     {Content: map[string]string{"en": " "}, MCP: "MCP project help"},
		"empty MCP": {Content: map[string]string{"en": "Help"}, MCP: " "},
		"oversized": {Content: map[string]string{"en": strings.Repeat("x", maxHelpMarkdownBytes+1)}, MCP: "MCP project help"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateHelpPageSettings(settings); err == nil {
				t.Fatal("invalid help-page settings were accepted")
			}
		})
	}
	if err := ValidateHelpPageSettings(HelpPageConfig{Content: map[string]string{"en": "Help"}, MCP: "MCP project help"}); err != nil {
		t.Fatalf("valid help-page settings rejected: %v", err)
	}
}

func TestSaveAndResetPublicPageMarkdownOverrides(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	content := "# About\n\nA customized deployment page."
	if err := SavePublicPageMarkdown(configPath, "about", content); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil || loaded.Server.Pages.Content.About != content {
		t.Fatalf("saved page content = %q, %v", loaded.Server.Pages.Content.About, err)
	}
	if err := ResetPublicPageMarkdown(configPath, "about"); err != nil {
		t.Fatal(err)
	}
	loaded, err = Load(configPath)
	if err != nil || loaded.Server.Pages.Content.About != "" {
		t.Fatalf("reset page content = %q, %v", loaded.Server.Pages.Content.About, err)
	}
}
