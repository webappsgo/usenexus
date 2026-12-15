package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateTrackingProviders(t *testing.T) {
	tests := []struct {
		name  string
		cfg   TrackingConfig
		valid bool
	}{
		{"disabled", TrackingConfig{}, true},
		{"google", TrackingConfig{Type: "google", ID: "G-ABC123"}, true},
		{"bad google", TrackingConfig{Type: "google", ID: "G-"}, false},
		{"matomo", TrackingConfig{Type: "matomo", ID: "1", URL: "https://analytics.example.test"}, true},
		{"matomo missing URL", TrackingConfig{Type: "matomo", ID: "1"}, false},
		{"plausible", TrackingConfig{Type: "plausible", ID: "example.com"}, true},
		{"bad domain", TrackingConfig{Type: "plausible", ID: "example"}, false},
		{"umami", TrackingConfig{Type: "umami", ID: "123e4567-e89b-42d3-a456-426614174000", URL: "https://analytics.example.test"}, true},
		{"unsafe URL", TrackingConfig{Type: "owa", ID: "site", URL: "http://analytics.example.test"}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateTracking(&test.cfg)
			if (err == nil) != test.valid {
				t.Fatalf("ValidateTracking() error = %v, valid = %v", err, test.valid)
			}
		})
	}
}

func TestTrackingSettingsRoundTripPreservesPrivacy(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "config.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	privacyPath := filepath.Join(root, "server.d", "privacy.yml")
	if err := os.MkdirAll(filepath.Dir(privacyPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privacyPath, []byte("server:\n  privacy:\n    hash_report_ips: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	want := TrackingConfig{Type: "plausible", ID: "example.com", URL: "https://analytics.example.test"}
	if err := SaveTrackingSettings(configPath, want); err != nil {
		t.Fatal(err)
	}
	got, err := LoadTrackingSettings(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("tracking settings = %#v, want %#v", got, want)
	}
	data, err := os.ReadFile(privacyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "hash_report_ips: true") {
		t.Fatalf("saving tracking discarded privacy settings: %s", data)
	}
}
