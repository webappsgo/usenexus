package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLiveReloadSettingsDefaultsAndNormalization(t *testing.T) {
	cfg := Default()
	if cfg.Server.Limits != (ServerLimitsConfig{MaxBodySize: "10MB", ReadTimeout: "30s", WriteTimeout: "30s", IdleTimeout: "120s"}) {
		t.Fatalf("server limits defaults = %+v", cfg.Server.Limits)
	}
	if cfg.Server.BaseURL != "/" || !cfg.Server.Compression.Enabled || cfg.Server.Compression.Level != 5 || EffectiveMaxActiveRequests(nil, 2) != 128 {
		t.Fatalf("server HTTP defaults = baseurl %q, compression %+v, active limit %d", cfg.Server.BaseURL, cfg.Server.Compression, EffectiveMaxActiveRequests(nil, 2))
	}
	if EffectiveLogLevel(cfg.Server.Logs.Level, "production") != "info" || EffectiveLogLevel("", "development") != "debug" {
		t.Fatal("mode log defaults are incorrect")
	}
	cfg.Server.Limits = ServerLimitsConfig{ReadTimeout: "invalid", WriteTimeout: "0s", IdleTimeout: "3m"}
	cfg.Server.Logs.Level = "trace"
	cfg.normalizeServerLiveSettings()
	if cfg.Server.Limits.ReadTimeout != "30s" || cfg.Server.Limits.WriteTimeout != "30s" || cfg.Server.Limits.IdleTimeout != "3m" || cfg.Server.Logs.Level != "" || len(cfg.Warnings) != 3 {
		t.Fatalf("invalid settings normalization = %+v, warnings %v", cfg.Server, cfg.Warnings)
	}
	read, write, idle := cfg.Server.Limits.Durations()
	if read != 30*time.Second || write != 30*time.Second || idle != 3*time.Minute {
		t.Fatalf("timeout durations = %s, %s, %s", read, write, idle)
	}
}

func TestHTTPConfigurationValidationAndFallback(t *testing.T) {
	for _, value := range []string{"/", "/myproject", "/api/v2"} {
		if err := ValidateBaseURL(value); err != nil {
			t.Errorf("ValidateBaseURL(%q): %v", value, err)
		}
	}
	for _, value := range []string{"//host", "/a//b", "/../admin", "/a%2fadmin", "https://example.test"} {
		if err := ValidateBaseURL(value); err == nil {
			t.Errorf("ValidateBaseURL(%q) accepted an unsafe path", value)
		}
	}
	if err := ValidateServerCompression(DefaultServerCompressionConfig()); err != nil {
		t.Fatalf("default compression settings invalid: %v", err)
	}
	if err := ValidateServerLimits(DefaultServerLimitsConfig()); err != nil {
		t.Fatalf("default limits invalid: %v", err)
	}
	if EffectiveMaxActiveRequests(nil, 0) != 64 || EffectiveMaxActiveRequests(nil, 100) != 4096 {
		t.Fatal("CPU-scaled request limit bounds are incorrect")
	}
	configured := 256
	if EffectiveMaxActiveRequests(&configured, 2) != configured {
		t.Fatal("explicit active-request limit was not applied")
	}

	cfg := Default()
	invalidActiveRequestLimit := 0
	cfg.Server.BaseURL = "/../invalid"
	cfg.Server.Limits.MaxBodySize = "not-a-size"
	cfg.Server.Limits.MaxActiveRequests = &invalidActiveRequestLimit
	cfg.Server.Compression.Level = 12
	cfg.Server.Compression.Types = []string{"invalid"}
	cfg.normalizeServerLiveSettings()
	if cfg.Server.BaseURL != "/" || cfg.Server.Limits.MaxBodySize != "10MB" || cfg.Server.Limits.MaxActiveRequests != nil || cfg.Server.Compression.Level != 5 || len(cfg.Server.Compression.Types) != len(DefaultServerCompressionConfig().Types) || len(cfg.Warnings) != 5 {
		t.Fatalf("invalid HTTP settings fallback = %+v, warnings %v", cfg.Server, cfg.Warnings)
	}
}

func TestSaveRuntimeSettingsWritesServerFile(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  port: 8080\n"), 0600); err != nil {
		t.Fatal(err)
	}
	limits := ServerLimitsConfig{ReadTimeout: "45s", WriteTimeout: "40s", IdleTimeout: "3m"}
	if err := SaveServerLimitsSettings(configPath, limits); err != nil {
		t.Fatal(err)
	}
	if err := SaveServerLogLevel(configPath, "warn"); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(configPath)
	if err != nil || !strings.Contains(string(contents), "read_timeout: 45s") || !strings.Contains(string(contents), "idle_timeout: 3m") || !strings.Contains(string(contents), "level: warn") {
		t.Fatalf("server.yml settings = %q, %v", contents, err)
	}
}
