package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestBrandingPageContentUnmarshalSupportsLocalizedAndLegacyBodies(t *testing.T) {
	var document struct {
		Content map[string]BrandingPageContentConfig `yaml:"content"`
	}
	input := "content:\n  about:\n    format: md\n    body:\n      default: Default body\n      fr: French body\n  terms: Legacy body\n"
	if err := yaml.Unmarshal([]byte(input), &document); err != nil {
		t.Fatal(err)
	}
	if got := LocalizedBrandingPageBody(document.Content["about"], "fr"); got != "French body" {
		t.Fatalf("localized body = %q", got)
	}
	if got := LocalizedBrandingPageBody(document.Content["about"], "de"); got != "Default body" {
		t.Fatalf("default body = %q", got)
	}
	if entry := document.Content["terms"]; entry.Format != "md" || entry.Body["default"] != "Legacy body" {
		t.Fatalf("legacy scalar body was not normalized: %#v", entry)
	}
}

func TestSaveAndResetBrandingPageContentUsesBrandingAreaFile(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	entry := BrandingPageContentConfig{Format: "md", Body: map[string]string{"default": "Run by the Example team.", "fr": "Géré par l'équipe Example."}}
	if err := SaveBrandingPageContent(configPath, "about", entry); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := LocalizedBrandingPageBody(loaded.Server.Branding.Content.About, "fr"); got != entry.Body["fr"] {
		t.Fatalf("saved localized page body = %q", got)
	}
	brandingFile := configPath
	saved, err := os.ReadFile(brandingFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(saved), "branding:") || !strings.Contains(string(saved), "about:") || strings.Contains(string(saved), "pages:") {
		t.Fatalf("page content was not saved under branding.yml: %s", saved)
	}
	if err := ResetBrandingPageContent(configPath, "about"); err != nil {
		t.Fatal(err)
	}
	loaded, err = Load(configPath)
	if err != nil || len(loaded.Server.Branding.Content.About.Body) != 0 {
		t.Fatalf("reset page content = %#v, %v", loaded.Server.Branding.Content.About, err)
	}
}

func TestValidateBrandingPageContentEnforcesFormatsAndLimits(t *testing.T) {
	valid := BrandingPageContentConfig{Format: "md", Body: map[string]string{"default": "Custom text"}}
	for name, entry := range map[string]struct {
		name    string
		content BrandingPageContentConfig
	}{
		"unknown format": {"about", BrandingPageContentConfig{Format: "xml", Body: map[string]string{"default": "text"}}},
		"header format":  {"header", valid},
		"large body":     {"about", BrandingPageContentConfig{Format: "md", Body: map[string]string{"default": strings.Repeat("x", 256<<10+1)}}},
		"invalid locale": {"about", BrandingPageContentConfig{Format: "md", Body: map[string]string{"bad locale": "text"}}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateBrandingPageContent(entry.name, entry.content); err == nil {
				t.Fatal("invalid page content was accepted")
			}
		})
	}
	if err := ValidateBrandingPageContent("about", valid); err != nil {
		t.Fatalf("valid page content rejected: %v", err)
	}
}

func TestLoadMigratesLegacyPageContentToBrandingArea(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	legacy := "server:\n  mode: production\n  pages:\n    content:\n      about: '# Legacy About'\n"
	if err := os.WriteFile(configPath, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Server.Branding.Content.About.Body["default"]; got != "# Legacy About" {
		t.Fatalf("migrated About content = %q", got)
	}
	if _, err := os.Stat(configPath + ".bak"); err != nil {
		t.Fatalf("legacy configuration backup missing: %v", err)
	}
	updated, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(updated), "pages:") {
		t.Fatalf("legacy page content remained in server.yml: %s", updated)
	}
	loaded, err = Load(configPath)
	if err != nil || loaded.Server.Branding.Content.About.Body["default"] != "# Legacy About" {
		t.Fatalf("migrated content did not survive a second load: %+v, %v", loaded.Server.Branding.Content.About, err)
	}
}

func TestLoadPreservesLegacyContentWhenBrandingDropInDefinesPage(t *testing.T) {
	configDirectory := t.TempDir()
	configPath := filepath.Join(configDirectory, "server.yml")
	legacy := "server:\n  mode: production\n  pages:\n    content:\n      about: Legacy content\n"
	if err := os.WriteFile(configPath, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	brandingPath := filepath.Join(configDirectory, "server.d", "branding.yml")
	if err := os.MkdirAll(filepath.Dir(brandingPath), 0700); err != nil {
		t.Fatal(err)
	}
	canonical := "server:\n  branding:\n    content:\n      about:\n        format: md\n        body:\n          default: Canonical content\n"
	if err := os.WriteFile(brandingPath, []byte(canonical), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Server.Branding.Content.About.Body["default"]; got != "Canonical content" {
		t.Fatalf("canonical page content lost: %q", got)
	}
	if _, err := os.Stat(configPath + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("legacy content was migrated despite the canonical drop-in: %v", err)
	}
	unchanged, err := os.ReadFile(configPath)
	if err != nil || !strings.Contains(string(unchanged), "Legacy content") {
		t.Fatalf("legacy source was modified despite the canonical drop-in: %s, %v", unchanged, err)
	}
}
