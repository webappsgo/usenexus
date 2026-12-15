package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateServerLiveAdminSettings(t *testing.T) {
	valid := ServerAdminSettings{ReadTimeout: "30s", WriteTimeout: "45s", IdleTimeout: "2m", LogLevel: "info"}
	if err := ValidateServerLiveAdminSettings(valid); err != nil {
		t.Fatalf("valid live server settings rejected: %v", err)
	}
	for _, invalid := range []ServerAdminSettings{
		{ReadTimeout: "invalid", WriteTimeout: "45s", IdleTimeout: "2m", LogLevel: "info"},
		{ReadTimeout: "30s", WriteTimeout: "45s", IdleTimeout: "2m", LogLevel: "trace"},
	} {
		if err := ValidateServerLiveAdminSettings(invalid); err == nil {
			t.Fatalf("invalid live server settings accepted: %+v", invalid)
		}
	}
}

func TestValidateAndSaveServerAdminSettings(t *testing.T) {
	valid := ServerAdminSettings{Address: "127.0.0.1", Port: "8080,8443", Mode: "production", FQDN: "news.example.test", Daemonize: true, PIDFile: true}
	if err := ValidateServerAdminSettings(valid); err != nil {
		t.Fatalf("valid server admin settings rejected: %v", err)
	}
	for _, invalid := range []ServerAdminSettings{
		{Address: "127.0.0.1", Port: "bad", Mode: "production"},
		{Address: "127.0.0.1", Port: "8080", Mode: "test"},
		{Address: "", Port: "8080", Mode: "production"},
		{Address: "127.0.0.1", Port: "8080", Mode: "production", FQDN: "bad..host"},
	} {
		if err := ValidateServerAdminSettings(invalid); err == nil {
			t.Fatalf("invalid server admin settings accepted: %+v", invalid)
		}
	}
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  https_port: 443\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveServerAdminSettings(path, valid); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"address: 127.0.0.1", "port: 8080,8443", "mode: production", "fqdn: news.example.test", "daemonize: true", "pidfile: true"} {
		if !strings.Contains(string(contents), expected) {
			t.Errorf("saved server configuration lacks %q: %s", expected, contents)
		}
	}
	if strings.Contains(string(contents), "https_port:") {
		t.Fatal("dual port save retained the legacy HTTPS port key")
	}
}

func TestSaveRootHealthzSetting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  healthz:\n    enabled: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveRootHealthzSetting(path, true); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(contents), "enabled: true") {
		t.Fatalf("enabled root health alias config = %s, %v", contents, err)
	}
	if err := SaveRootHealthzSetting(path, false); err != nil {
		t.Fatal(err)
	}
	contents, err = os.ReadFile(path)
	if err != nil || !strings.Contains(string(contents), "enabled: false") {
		t.Fatalf("disabled root health alias config = %s, %v", contents, err)
	}
	if err := SaveRootHealthzSetting("", true); err == nil {
		t.Fatal("empty configuration path was accepted")
	}
}
