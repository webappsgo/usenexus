package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveAreaSettingsUpdatesArbitraryDropInSource(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	base := []byte("server:\n  fqdn: news.example.test\n  rate_limit:\n    read:\n      requests: 120\n      window: 60\n")
	if err := os.WriteFile(configPath, base, 0600); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(directory, "server.d", "60-operator.yaml")
	if err := os.MkdirAll(filepath.Dir(dropInPath), 0700); err != nil {
		t.Fatal(err)
	}
	dropIn := []byte("# operator-owned settings\nserver:\n  rate_limit:\n    read:\n      requests: 90\n")
	if err := os.WriteFile(dropInPath, dropIn, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	settings := loaded.Server.RateLimit
	settings.Read.Requests = 42
	if err := SaveRateLimitSettings(configPath, settings); err != nil {
		t.Fatal(err)
	}
	actualBase, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(actualBase), "limit:") || !strings.Contains(string(actualBase), "requests: 120") || strings.Contains(string(actualBase), "rate_limit:") {
		t.Fatalf("legacy base settings were not renamed in place: %s", actualBase)
	}
	actualDropIn, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(actualDropIn), "# operator-owned settings") || !strings.Contains(string(actualDropIn), "requests: 42") {
		t.Fatalf("source drop-in lost its comment or updated value: %s", actualDropIn)
	}
	updated, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Server.RateLimit.Read.Requests != 42 {
		t.Fatalf("effective read limit = %d, want 42", updated.Server.RateLimit.Read.Requests)
	}
}
