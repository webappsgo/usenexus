package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveSecuritySettingsPersistsPublicControlsWithoutSecrets(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := SecurityConfig{
		Allowlist: []IPAllowlistEntry{{CIDR: "192.0.2.8/24", Description: "office"}},
		Blocklists: BlocklistsConfig{
			Enabled: true, AutoUpdate: true, Action: "reject", LogBlocked: true,
			ExtraSources: []BlocklistSource{{ID: "example", Type: "ip", URL: "https://example.test/list", Format: "cidr", Enabled: true}},
		},
		IPBlock:       IPBlockConfig{Enabled: true, Escalation: true, FirstDuration: "1 hour", MaxDuration: "7 days"},
		Password:      PasswordPolicyConfig{MinLength: 8},
		Tokens:        TokenExpiryConfig{DefaultExpiry: "0", MaxExpiry: "365d", RotationReminder: "90d"},
		EncryptionKey: "must-not-be-written",
	}
	if err := SaveSecuritySettings(configPath, settings); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"192.0.2.0/24", "office", "example", "format: cidr", "first_duration: 1 hour", "max_duration: 7 days"} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("security config omitted %q: %s", expected, data)
		}
	}
	if strings.Contains(string(data), "must-not-be-written") || strings.Contains(string(data), "encryption_key") {
		t.Fatalf("security config included a secret: %s", data)
	}
}

func TestValidateBlocklistSourceFormats(t *testing.T) {
	base := BlocklistsConfig{Action: "reject", ExtraSources: []BlocklistSource{{ID: "source", Type: "ip", URL: "https://example.test/list"}}}
	if err := ValidateBlocklistSettings(base); err != nil {
		t.Fatalf("empty format should default to auto: %v", err)
	}
	base.ExtraSources[0].Format = "invalid"
	if err := ValidateBlocklistSettings(base); err == nil {
		t.Fatal("unsupported format was accepted")
	}
	base.ExtraSources[0].Format = "hosts"
	base.ExtraSources[0].Type = "domain"
	if err := ValidateBlocklistSettings(base); err == nil {
		t.Fatal("hosts format was accepted for a domain source")
	}
}
