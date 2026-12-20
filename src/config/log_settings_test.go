package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateLogFormatSelectionChecksKindsAndCustomVariables(t *testing.T) {
	valid := []struct{ kind, format, custom string }{
		{"access", "custom", "{remote_ip} {method} {path}"},
		{"audit", "json", ""},
		{"security", "cef", ""},
	}
	for _, test := range valid {
		if err := ValidateLogFormatSelection(test.kind, test.format, test.custom); err != nil {
			t.Errorf("valid format %s/%s rejected: %v", test.kind, test.format, err)
		}
	}
	for _, test := range []struct{ kind, format, custom string }{
		{"audit", "text", ""},
		{"server", "custom", "{method}"},
		{"access", "custom", "{unknown}"},
		{"access", "custom", "{method"},
	} {
		if err := ValidateLogFormatSelection(test.kind, test.format, test.custom); err == nil {
			t.Errorf("invalid format %s/%s/%q was accepted", test.kind, test.format, test.custom)
		}
	}
}

func TestSaveServerLogSettingsPersistsAllowedFormatsAndSyslog(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  fqdn: logs.example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := Default().Server.Logs
	settings.Access.Format = "custom"
	settings.Access.Custom = "{remote_ip} {method} {path}"
	settings.Defaults.Compress = true
	auditCompression := false
	settings.Audit.Compress = &auditCompression
	settings.Remote.Syslog.Enabled = true
	settings.Remote.Syslog.ForwardDebug = true
	settings.Remote.Syslog.Address = "logs.example.test:514"
	if err := SaveServerLogSettings(configPath, settings); err != nil {
		t.Fatalf("SaveServerLogSettings(): %v", err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Logs.Access.Format != "custom" || loaded.Server.Logs.Access.Custom != settings.Access.Custom || !loaded.Server.Logs.Remote.Syslog.ForwardDebug || !loaded.Server.Logs.Defaults.Compress || loaded.Server.Logs.Audit.Compress == nil || *loaded.Server.Logs.Audit.Compress {
		t.Fatalf("saved log settings did not reload: %+v", loaded.Server.Logs)
	}
	contents, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "forward_debug: true") {
		t.Fatalf("syslog forward_debug missing from configuration: %s", contents)
	}
}
