package config

import (
	"os"
	"strings"
	"testing"
)

func TestDefaultNotificationRetention(t *testing.T) {
	cfg := Default()
	if got := cfg.Server.Notifications.RetentionDays; got != 30 {
		t.Fatalf("notification retention = %d days; want 30", got)
	}
}

func TestEnsureFileWritesNotificationRetentionDefault(t *testing.T) {
	path, err := EnsureFile(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "notify:\n  retention_days: 30\n") || strings.Contains(string(contents), "  notifications:\n") {
		t.Fatalf("generated configuration is missing the 30-day notification retention default: %s", contents)
	}
}
