package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComplianceSettingsPersistCanonicalYAMLAndPreserveNeighbors(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	privacyPath := filepath.Join(dir, "server.d", "privacy.yml")
	if err := os.MkdirAll(filepath.Dir(privacyPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privacyPath, []byte("server:\n  privacy:\n    consent:\n      policy:\n        version: '3'\n  compliance:\n    gdpr: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveComplianceStandard(configPath, "gdpr", true); err != nil {
		t.Fatal(err)
	}
	got, err := ReadComplianceSettings(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !got["gdpr"] || got["ccpa"] {
		t.Fatalf("unexpected settings: %#v", got)
	}
	contents, err := os.ReadFile(privacyPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"policy:", "version: '3'", "gdpr: true"} {
		if !strings.Contains(string(contents), want) {
			t.Errorf("privacy.yml missing %q", want)
		}
	}
}

func TestSaveComplianceStandardRejectsUnknownStandard(t *testing.T) {
	if err := SaveComplianceStandard(filepath.Join(t.TempDir(), "server.yml"), "unknown", true); err == nil {
		t.Fatal("expected unknown standard to fail")
	}
}
