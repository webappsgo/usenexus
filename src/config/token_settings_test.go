package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseTokenDurationSupportsCalendarStyleUnits(t *testing.T) {
	for value, want := range map[string]time.Duration{"0": 0, "7d": 7 * 24 * time.Hour, "2 weeks": 14 * 24 * time.Hour, "3months": 90 * 24 * time.Hour, "1year": 365 * 24 * time.Hour} {
		got, err := ParseTokenDuration(value, true)
		if err != nil || got != want {
			t.Errorf("ParseTokenDuration(%q) = %s, %v; want %s", value, got, err, want)
		}
	}
	if _, err := ParseTokenDuration("never", false); err == nil {
		t.Fatal("ParseTokenDuration accepted never where a positive duration is required")
	}
	for _, value := range []string{"0s", "-1h", "-2d"} {
		if _, err := ParseTokenDuration(value, true); err == nil {
			t.Errorf("ParseTokenDuration accepted non-positive duration %q", value)
		}
	}
}

func TestValidateTokenExpirySettingsHonorsMaximum(t *testing.T) {
	settings := TokenExpiryConfig{DefaultExpiry: "90d", MaxExpiry: "365d", RotationReminder: "90d"}
	if err := ValidateTokenExpirySettings(settings); err != nil {
		t.Fatalf("valid token expiry settings rejected: %v", err)
	}
	settings.DefaultExpiry = "366d"
	if err := ValidateTokenExpirySettings(settings); err == nil {
		t.Fatal("token default above the configured maximum was accepted")
	}
}

func TestTokenExpiryDurationHelpersParseConfiguredValues(t *testing.T) {
	settings := TokenExpiryConfig{DefaultExpiry: "never", MaxExpiry: "180d", RotationReminder: "12h"}
	if settings.DefaultExpiryDuration() != 0 {
		t.Fatalf("never default expiry = %s, want 0", settings.DefaultExpiryDuration())
	}
	if settings.MaxExpiryDuration() != 180*24*time.Hour {
		t.Fatalf("maximum expiry = %s", settings.MaxExpiryDuration())
	}
	if settings.RotationReminderDuration() != 12*time.Hour {
		t.Fatalf("rotation reminder = %s", settings.RotationReminderDuration())
	}
	settings.MaxExpiry = "invalid"
	if settings.MaxExpiryDuration() != 0 {
		t.Fatalf("invalid maximum expiry did not fail safely: %s", settings.MaxExpiryDuration())
	}
}

func TestSaveTokenExpirySettingsUsesSecurityAreaFile(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := TokenExpiryConfig{DefaultExpiry: "0", MaxExpiry: "365d", RotationReminder: "90d"}
	if err := SaveTokenExpirySettings(configPath, settings); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"default_expiry: \"0\"", "max_expiry: 365d", "rotation_reminder: 90d"} {
		if !strings.Contains(string(saved), expected) {
			t.Errorf("security area file missing %q: %s", expected, saved)
		}
	}
}
