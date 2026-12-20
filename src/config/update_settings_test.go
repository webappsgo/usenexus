package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveUpdateSettingsPersistsConfiguredValues(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n  update:\n    branch: stable\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := UpdateConfig{Branch: "beta", AutoInstall: true, DeferDays: 14, CLIMinVersion: "20261204120000-beta", AgentMinVersion: "2.0.0-beta"}
	if err := SaveUpdateSettings(configPath, settings); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"branch: beta", "auto_install: true", "defer_days: 14", "cli_min_version: 20261204120000-beta", "agent_min_version: 2.0.0-beta"} {
		if !strings.Contains(string(saved), expected) {
			t.Errorf("saved maintenance area omitted %q: %s", expected, saved)
		}
	}
	nodeConfig, err := os.ReadFile(configPath)
	if err != nil || !strings.Contains(string(nodeConfig), "mode: production") {
		t.Fatalf("node-local config was not preserved: %s, %v", nodeConfig, err)
	}
}

func TestValidateUpdateSettingsEnforcesChannelMinimumFormats(t *testing.T) {
	for _, settings := range []UpdateConfig{
		{Branch: "stable", CLIMinVersion: "1.2.3-beta"},
		{Branch: "beta", AgentMinVersion: "1.2.3"},
		{Branch: "devel", CLIMinVersion: "1.2.3"},
		{Branch: "devel", AgentMinVersion: "abcdef1"},
	} {
		if err := ValidateUpdateSettings(settings); err == nil {
			t.Errorf("invalid update minima accepted: %+v", settings)
		}
	}
	for _, settings := range []UpdateConfig{
		{Branch: "stable", CLIMinVersion: "1.2.3", AgentMinVersion: "2.0.0"},
		{Branch: "beta", CLIMinVersion: "20261204120000-beta", AgentMinVersion: "2.0.0-beta"},
		{Branch: "beta", CLIMinVersion: "1.2.3-beta"},
		{Branch: "devel", CLIMinVersion: "abcdef123456"},
	} {
		if err := ValidateUpdateSettings(settings); err != nil {
			t.Errorf("valid update minima rejected: %+v: %v", settings, err)
		}
	}
}

func TestValidateLoadedUpdateSettingsEnforcesChannelMinimumFormats(t *testing.T) {
	if err := validateUpdate(UpdateConfig{Branch: "stable", CLIMinVersion: "1.2.3-beta"}); err == nil {
		t.Fatal("configuration accepted a beta minimum on stable")
	}
	if err := validateUpdate(UpdateConfig{Branch: "devel", CLIMinVersion: "abcdef123456"}); err != nil {
		t.Fatalf("configuration rejected a devel CLI minimum: %v", err)
	}
}

func TestValidateUpdateSettingsRejectsInvalidChannelAndDeferral(t *testing.T) {
	settings := UpdateConfig{Branch: "nightly", DeferDays: 366}
	if err := ValidateUpdateSettings(settings); err == nil {
		t.Fatal("invalid update settings were accepted")
	}
}

func TestValidateUpdateSettingsRejectsDevelAgentMinimum(t *testing.T) {
	settings := UpdateConfig{Branch: "devel", AgentMinVersion: "20261204120000-beta"}
	if err := ValidateUpdateSettings(settings); err == nil {
		t.Fatal("devel channel accepted an agent minimum version")
	}
	settings.AgentMinVersion = "  "
	if err := ValidateUpdateSettings(settings); err != nil {
		t.Fatalf("devel channel rejected an empty agent minimum: %v", err)
	}
}
