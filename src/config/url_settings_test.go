package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestURLDetectionDefaultsAndValidation(t *testing.T) {
	settings := DefaultURLDetectionConfig()
	if !settings.Learning || settings.MinSamples != 3 || settings.SampleWindow != "5m" || !settings.LogChanges || !settings.LiveReload {
		t.Fatalf("URL detection defaults = %+v", settings)
	}
	if err := ValidateURLDetectionSettings(settings); err != nil {
		t.Fatalf("default URL detection settings rejected: %v", err)
	}
	for _, invalid := range []URLDetectionConfig{
		{Learning: true, MinSamples: 0, SampleWindow: "5m", LogChanges: true, LiveReload: true},
		{Learning: true, MinSamples: 3, SampleWindow: "0s", LogChanges: true, LiveReload: true},
		{Learning: true, MinSamples: 3, SampleWindow: "not-a-duration", LogChanges: true, LiveReload: true},
	} {
		if err := ValidateURLDetectionSettings(invalid); err == nil {
			t.Errorf("invalid URL detection settings were accepted: %+v", invalid)
		}
	}
}

func TestValidatePublicOriginRejectsUnsafeOrigins(t *testing.T) {
	for _, origin := range []string{"https://news.example.test", "http://127.0.0.1:8080", "http://service.onion", "http://router.exit"} {
		if err := ValidatePublicOrigin(origin); err != nil {
			t.Errorf("valid public origin %q rejected: %v", origin, err)
		}
	}
	for _, origin := range []string{"http://news.example.test", "https://news.example.test/path", "https://user@news.example.test", "https://news.example.test?x=1", "https://news.example.test:0", "https://news.example.test:", "https://news.example.test#", "ftp://news.example.test"} {
		if err := ValidatePublicOrigin(origin); err == nil {
			t.Errorf("invalid public origin %q accepted", origin)
		}
	}
}

func TestSaveURLSettingsPreservesConfigurationAndReloads(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	base := []byte("server:\n  fqdn: news.example.test\n  public_origin: https://old.example.test\n")
	if err := os.WriteFile(configPath, base, 0600); err != nil {
		t.Fatal(err)
	}
	settings := URLDetectionConfig{Learning: false, MinSamples: 5, SampleWindow: "10m", LogChanges: false, LiveReload: true}
	if err := SaveURLSettings(configPath, settings, "https://news.example.test"); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.URLDetection != settings || loaded.Server.PublicOrigin != "https://news.example.test" || loaded.Server.FQDN != "news.example.test" {
		t.Fatalf("reloaded URL settings = %+v, public origin %q, fqdn %q", loaded.Server.URLDetection, loaded.Server.PublicOrigin, loaded.Server.FQDN)
	}
	contents, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "fqdn: news.example.test") {
		t.Fatalf("unrelated configuration was not preserved: %s", contents)
	}
}
