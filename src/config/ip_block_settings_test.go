package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSaveIPBlockSettingsPersistsAllFields(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := IPBlockConfig{Enabled: false, Escalation: false, FirstDuration: "2h", MaxDuration: "48h"}
	if err := SaveIPBlockSettings(configPath, settings); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"enabled: false", "escalation: false", "first_duration: 2h", "max_duration: 48h"} {
		if !strings.Contains(string(saved), expected) {
			t.Errorf("security config omitted %q: %s", expected, saved)
		}
	}
}

func TestValidateIPBlockSettingsRejectsInvalidDurations(t *testing.T) {
	for _, settings := range []IPBlockConfig{{FirstDuration: "0s", MaxDuration: "1h"}, {FirstDuration: "2h", MaxDuration: "1h"}, {FirstDuration: "invalid", MaxDuration: "1h"}} {
		if err := ValidateIPBlockSettings(settings); err == nil {
			t.Errorf("accepted invalid settings: %+v", settings)
		}
	}
}

func TestParseIPBlockDurationAcceptsHumanUnits(t *testing.T) {
	for input, expected := range map[string]time.Duration{"1 hour": time.Hour, "7 days": 7 * 24 * time.Hour, "1.5 days": 36 * time.Hour, "30m": 30 * time.Minute} {
		actual, err := ParseIPBlockDuration(input)
		if err != nil || actual != expected {
			t.Errorf("ParseIPBlockDuration(%q) = %s, %v; want %s", input, actual, err, expected)
		}
	}
}
