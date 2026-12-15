package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestValidatePrivacySettingsAcceptsCanonicalDefaultsAndPolicyURLs(t *testing.T) {
	settings := Default().Server.Privacy
	if err := ValidatePrivacySettings(settings); err != nil {
		t.Fatalf("default privacy settings are invalid: %v", err)
	}
	settings.Consent.Policy.URL = "/privacy?version=2#policy"
	if err := ValidatePrivacySettings(settings); err != nil {
		t.Fatalf("relative privacy policy URL was rejected: %v", err)
	}
	settings.Consent.Policy.URL = "https://example.test/privacy"
	if err := ValidatePrivacySettings(settings); err != nil {
		t.Fatalf("HTTPS privacy policy URL was rejected: %v", err)
	}
}

func TestValidatePrivacySettingsRejectsSchemaBounds(t *testing.T) {
	tests := []struct {
		name string
		set  func(*PrivacyConfig)
	}{
		{name: "sharing count", set: func(settings *PrivacyConfig) {
			settings.Data.Sharing = make([]PrivacySharing, 21)
		}},
		{name: "sharing condition", set: func(settings *PrivacyConfig) { settings.Data.Sharing[0].Condition = strings.Repeat("x", 501) }},
		{name: "sharing when", set: func(settings *PrivacyConfig) { settings.Data.Sharing[0].When = strings.Repeat("x", 501) }},
		{name: "sharing data", set: func(settings *PrivacyConfig) { settings.Data.Sharing[0].Data = strings.Repeat("x", 501) }},
		{name: "retention period", set: func(settings *PrivacyConfig) { settings.Retention.Period = strings.Repeat("x", 2001) }},
		{name: "consent message", set: func(settings *PrivacyConfig) { settings.Consent.Message = strings.Repeat("x", 2001) }},
		{name: "sold consent message", set: func(settings *PrivacyConfig) { settings.Consent.MessageIfSold = strings.Repeat("x", 2001) }},
		{name: "button label", set: func(settings *PrivacyConfig) { settings.Consent.Buttons.Accept = strings.Repeat("x", 41) }},
		{name: "preferences label", set: func(settings *PrivacyConfig) { settings.Consent.PreferencesText = strings.Repeat("x", 41) }},
		{name: "policy text", set: func(settings *PrivacyConfig) { settings.Consent.Policy.Text = strings.Repeat("x", 81) }},
		{name: "policy version characters", set: func(settings *PrivacyConfig) { settings.Consent.Policy.Version = "invalid/version" }},
		{name: "policy version length", set: func(settings *PrivacyConfig) { settings.Consent.Policy.Version = strings.Repeat("x", 33) }},
		{name: "policy URL scheme-relative", set: func(settings *PrivacyConfig) { settings.Consent.Policy.URL = "//example.test/privacy" }},
		{name: "policy URL unsafe scheme", set: func(settings *PrivacyConfig) { settings.Consent.Policy.URL = "javascript:alert(1)" }},
		{name: "essential cookie disabled", set: func(settings *PrivacyConfig) { settings.Cookies.Essential.Enabled = false }},
		{name: "essential description", set: func(settings *PrivacyConfig) { settings.Cookies.Essential.Description = strings.Repeat("x", 501) }},
		{name: "preferences description", set: func(settings *PrivacyConfig) { settings.Cookies.Preferences.Description = strings.Repeat("x", 501) }},
		{name: "analytics description", set: func(settings *PrivacyConfig) { settings.Cookies.Analytics.Description = strings.Repeat("x", 501) }},
		{name: "analytics description suffix not sold", set: func(settings *PrivacyConfig) {
			settings.Cookies.Analytics.DescriptionSuffixNotSold = strings.Repeat("x", 501)
		}},
		{name: "analytics description suffix sold", set: func(settings *PrivacyConfig) {
			settings.Cookies.Analytics.DescriptionSuffixSold = strings.Repeat("x", 501)
		}},
		{name: "third party service count", set: func(settings *PrivacyConfig) {
			settings.ThirdParty.Services = make([]PrivacyThirdPartyService, 51)
		}},
		{name: "third party service name", set: func(settings *PrivacyConfig) {
			settings.ThirdParty.Services = []PrivacyThirdPartyService{{Name: strings.Repeat("x", 201), Purpose: "purpose", DataSent: "data", PolicyURL: "https://example.test/policy"}}
		}},
		{name: "third party service purpose", set: func(settings *PrivacyConfig) {
			settings.ThirdParty.Services = []PrivacyThirdPartyService{{Name: "service", Purpose: strings.Repeat("x", 201), DataSent: "data", PolicyURL: "https://example.test/policy"}}
		}},
		{name: "third party service data", set: func(settings *PrivacyConfig) {
			settings.ThirdParty.Services = []PrivacyThirdPartyService{{Name: "service", Purpose: "purpose", DataSent: strings.Repeat("x", 201), PolicyURL: "https://example.test/policy"}}
		}},
		{name: "third party service required field", set: func(settings *PrivacyConfig) {
			settings.ThirdParty.Services = []PrivacyThirdPartyService{{Purpose: "purpose", DataSent: "data", PolicyURL: "https://example.test/policy"}}
		}},
		{name: "third party policy URL", set: func(settings *PrivacyConfig) {
			settings.ThirdParty.Services = []PrivacyThirdPartyService{{Name: "service", Purpose: "purpose", DataSent: "data", PolicyURL: "http://example.test/policy"}}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			settings := Default().Server.Privacy
			test.set(&settings)
			if err := ValidatePrivacySettings(settings); err == nil {
				t.Fatal("invalid privacy settings were accepted")
			}
		})
	}
}

func TestValidatePrivacySettingsCountsUnicodeCharacters(t *testing.T) {
	settings := Default().Server.Privacy
	settings.Consent.Message = strings.Repeat("é", 2000)
	if got := utf8.RuneCountInString(settings.Consent.Message); got != 2000 {
		t.Fatalf("test input has %d runes, want 2000", got)
	}
	if err := ValidatePrivacySettings(settings); err != nil {
		t.Fatalf("2000-character Unicode message was rejected: %v", err)
	}
	settings.Consent.Message += "é"
	if err := ValidatePrivacySettings(settings); err == nil {
		t.Fatal("message exceeding 2000 Unicode characters was accepted")
	}
}

func TestLoadPrivacySettingsMergesDefaultsAndRejectsInvalidBooleanTypes(t *testing.T) {
	configPath := privacyConfigPath(t)
	dropIn := filepath.Join(filepath.Dir(configPath), "server.d", "privacy.yml")
	if err := os.MkdirAll(filepath.Dir(dropIn), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, []byte("server:\n  privacy:\n    data:\n      sold: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err := LoadPrivacySettings(configPath)
	if err != nil {
		t.Fatal(err)
	}
	defaults := Default().Server.Privacy
	if !settings.Data.Sold || settings.Consent.Message != defaults.Consent.Message || settings.Cookies.Analytics.Enabled != defaults.Cookies.Analytics.Enabled {
		t.Fatalf("partial privacy settings did not merge with defaults: %#v", settings)
	}
	if err := os.WriteFile(dropIn, []byte("server:\n  privacy:\n    data:\n      sold: \"true\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings, err = LoadPrivacySettings(configPath)
	if err == nil || !reflect.DeepEqual(settings, defaults) {
		t.Fatalf("invalid boolean input returned settings=%#v error=%v, want defaults and an error", settings, err)
	}
}

func TestLoadPrivacySettingsFallsBackOnInvalidPolicyAndMalformedYAML(t *testing.T) {
	configPath := privacyConfigPath(t)
	dropIn := filepath.Join(filepath.Dir(configPath), "server.d", "privacy.yml")
	if err := os.MkdirAll(filepath.Dir(dropIn), 0700); err != nil {
		t.Fatal(err)
	}
	defaults := Default().Server.Privacy
	for _, contents := range []string{
		"server:\n  privacy:\n    consent:\n      policy:\n        url: javascript:alert(1)\n",
		"server:\n  privacy: [invalid\n",
		"server:\n  privacy:\n    cookies:\n      advertising:\n        enabled: false\n",
	} {
		if err := os.WriteFile(dropIn, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		settings, err := LoadPrivacySettings(configPath)
		if err == nil || !reflect.DeepEqual(settings, defaults) {
			t.Fatalf("invalid source returned settings=%#v error=%v, want defaults and an error", settings, err)
		}
	}
}

func TestSavePrivacySettingsProtectsFileAndPreservesComplianceSettings(t *testing.T) {
	configPath := privacyConfigPath(t)
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveComplianceStandard(configPath, "gdpr", true); err != nil {
		t.Fatal(err)
	}
	settings := Default().Server.Privacy
	settings.Data.Sold = true
	if err := SavePrivacySettings(configPath, settings); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadPrivacySettings(configPath)
	if err != nil || !reflect.DeepEqual(loaded, settings) {
		t.Fatalf("loaded privacy settings=%#v error=%v, want %#v", loaded, err, settings)
	}
	compliance, err := ReadComplianceSettings(configPath)
	if err != nil || !compliance["gdpr"] {
		t.Fatalf("unrelated compliance settings changed: settings=%v error=%v", compliance, err)
	}
	info, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("privacy settings mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestSavePrivacySettingsRejectsInvalidValuesWithoutWriting(t *testing.T) {
	configPath := privacyConfigPath(t)
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := Default().Server.Privacy
	if err := SavePrivacySettings(configPath, settings); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	settings.Cookies.Essential.Enabled = false
	if err := SavePrivacySettings(configPath, settings); err == nil {
		t.Fatal("invalid privacy settings were saved")
	}
	after, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("invalid save changed the persisted privacy file")
	}
}

func privacyConfigPath(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
