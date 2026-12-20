package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveI2PEnabledPreservesOtherConfig(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(directory, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	legacy := []byte("server:\n  i2p:\n    enabled: false\n    sam_address: 127.0.0.1:7656\n")
	if err := os.WriteFile(filepath.Join(directory, "server.d", "i2p.yml"), legacy, 0600); err != nil {
		t.Fatal(err)
	}
	if err := SaveI2PEnabled(configPath, true); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(filepath.Join(directory, "server.d", "i2p.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(saved), "enabled: true") || !strings.Contains(string(saved), "sam_address: 127.0.0.1:7656") {
		t.Fatalf("saved configuration did not update only I2P activation: %s", saved)
	}
	if strings.Contains(string(saved), "server:\n  i2p:") || !strings.Contains(string(saved), "\ni2p:\n") {
		t.Fatalf("saved I2P area is not in the canonical root section: %s", saved)
	}
	backup, err := os.ReadFile(filepath.Join(directory, "server.d", "i2p.yml.bak"))
	if err != nil || string(backup) != string(legacy) {
		t.Fatalf("legacy I2P migration backup differs from the original: %s, %v", backup, err)
	}
	nodeConfig, err := os.ReadFile(configPath)
	if err != nil || !strings.Contains(string(nodeConfig), "mode: production") {
		t.Fatalf("node-local configuration was not preserved: %s, %v", nodeConfig, err)
	}
}

func TestSaveI2PEnabledIgnoresInitOnlyEnvironmentVariable(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("I2P_ENABLED", "false")
	if err := SaveI2PEnabled(configPath, true); err != nil {
		t.Fatalf("init-only environment variable prevented saving I2P settings: %v", err)
	}
	loaded, err := Load(configPath)
	if err != nil || !loaded.Server.I2P.Enabled {
		t.Fatalf("saved I2P setting = %t, %v", loaded.Server.I2P.Enabled, err)
	}
}

func TestValidateI2PSettingsAppliesAdminBounds(t *testing.T) {
	settings := Default().Server.I2P
	settings.VirtualPort = 0
	settings.InboundLength = 8
	settings.OutboundQuantity = 17
	settings.SignatureType = 4
	settings.BootstrapTimeout = 29
	settings.SAMAddress = "localhost:70000"
	if failures := ValidateI2PSettings(settings); len(failures) != 6 {
		t.Fatalf("I2P validation returned %d failures, want 6: %#v", len(failures), failures)
	}
}

func TestSaveI2PSettingsPreservesUnrelatedConfig(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	contents := "server:\n  mode: production\n  i2p:\n    enabled: false\n    sam_address: 127.0.0.1:7656\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	settings := Default().Server.I2P
	settings.Enabled = true
	settings.VirtualPort = 81
	if err := SaveI2PSettings(configPath, settings); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"enabled: true", "virtual_port: 81", "sam_address: 127.0.0.1:7656"} {
		if !strings.Contains(string(saved), expected) {
			t.Errorf("saved I2P area omitted %q: %s", expected, saved)
		}
	}
	if strings.Contains(string(saved), "server:\n  i2p:") || !strings.Contains(string(saved), "\ni2p:\n") {
		t.Fatalf("saved I2P area is not in the canonical root section: %s", saved)
	}
	nodeConfig, err := os.ReadFile(configPath)
	if err != nil || !strings.Contains(string(nodeConfig), "mode: production") {
		t.Fatalf("node-local config was not preserved: %s, %v", nodeConfig, err)
	}
}
