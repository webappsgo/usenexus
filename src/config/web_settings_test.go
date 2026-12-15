package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateWebSettings(t *testing.T) {
	settings := Default().Web
	settings.Robots = RobotsConfig{Allow: []string{"/", "/api"}, Deny: []string{"/server/administration"}}
	settings.Security = WebSecurityConfig{ReportURL: "https://github.com/webappsgo/usenexus/security/advisories/new", Expires: "2030-01-01", Keyservers: []string{"keys.openpgp.org"}, Policy: "## Scope\n\nResponsible disclosure."}
	if err := ValidateWebSettings(settings); err != nil {
		t.Fatalf("valid settings rejected: %v", err)
	}
	settings.Robots.Deny = []string{"/../../etc/passwd"}
	if err := ValidateWebSettings(settings); err == nil {
		t.Fatal("traversal robots path accepted")
	}
	settings.Robots.Deny = []string{"/server/administration"}
	settings.Security.ReportURL = "http://github.com/example/repo/security"
	if err := ValidateWebSettings(settings); err == nil {
		t.Fatal("non-HTTPS security report URL accepted")
	}
	settings.Security.ReportURL = "https://github.com/example/repo/security"
	settings.Security.Keyservers = []string{"keys.example.test/path"}
	if err := ValidateWebSettings(settings); err == nil {
		t.Fatal("keyserver path accepted")
	}
	settings.Security.Keyservers = []string{"keys.openpgp.org"}
	settings.Security.Policy = strings.Repeat("x", 65537)
	if err := ValidateWebSettings(settings); err == nil {
		t.Fatal("oversized disclosure policy accepted")
	}
	settings.Security.Policy = string([]byte{0xff})
	if err := ValidateWebSettings(settings); err == nil {
		t.Fatal("invalid UTF-8 disclosure policy accepted")
	}
}

func TestSaveWebSettingsPreservesOtherAreas(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  admin_path: administration\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := Default().Web
	settings.CORS = "https://client.example.test"
	settings.Robots = RobotsConfig{Allow: []string{"/", "/api"}, Deny: []string{"/server/administration"}}
	settings.Security = WebSecurityConfig{ReportURL: "https://github.com/example/repo/security", Expires: "2030-01-01", Keyservers: []string{"keys.openpgp.org"}, Policy: "## Scope\n\nConfigured policy."}
	if err := SaveWebSettings(configPath, settings); err != nil {
		t.Fatalf("save web settings: %v", err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatalf("load saved web settings: %v", err)
	}
	if loaded.Web.CORS != settings.CORS || strings.Join(loaded.Web.Robots.Allow, ",") != "/,/api" || loaded.Web.Security.ReportURL != settings.Security.ReportURL || loaded.Web.Security.Expires != settings.Security.Expires || strings.Join(loaded.Web.Security.Keyservers, ",") != "keys.openpgp.org" || loaded.Web.Security.Policy != settings.Security.Policy {
		t.Fatalf("saved web settings were not restored: %+v", loaded.Web)
	}
}
