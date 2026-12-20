package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveTorSettingsPreservesUnexposedConfig(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(directory, "server.d"), 0700); err != nil {
		t.Fatal(err)
	}
	legacy := []byte("server:\n  tor:\n    binary: /usr/bin/tor\n    contact_email: operator@example.test\n    max_circuits: 32\n")
	if err := os.WriteFile(filepath.Join(directory, "server.d", "tor.yml"), legacy, 0600); err != nil {
		t.Fatal(err)
	}
	settings := Default().Server.Tor
	settings.MaxCircuits = 64
	if err := SaveTorSettings(configPath, settings); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(filepath.Join(directory, "server.d", "tor.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"binary: /usr/bin/tor", "contact_email: operator@example.test", "max_circuits: 64"} {
		if !strings.Contains(string(saved), expected) {
			t.Fatalf("saved Tor area is missing %q: %s", expected, saved)
		}
	}
	if strings.Contains(string(saved), "server:\n  tor:") || !strings.Contains(string(saved), "\ntor:\n") {
		t.Fatalf("saved Tor area is not in the canonical root section: %s", saved)
	}
	backup, err := os.ReadFile(filepath.Join(directory, "server.d", "tor.yml.bak"))
	if err != nil || string(backup) != string(legacy) {
		t.Fatalf("legacy Tor migration backup differs from the original: %s, %v", backup, err)
	}
	nodeConfig, err := os.ReadFile(configPath)
	if err != nil || !strings.Contains(string(nodeConfig), "mode: production") {
		t.Fatalf("node-local config was not preserved: %s, %v", nodeConfig, err)
	}
}

func TestLoadMigratesLegacyOverlaySectionsInPlaceWithBackup(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	legacy := []byte("server:\n  mode: production\n  tor:\n    use_network: true\n  i2p:\n    enabled: true\n")
	if err := os.WriteFile(configPath, legacy, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Server.Tor.UseNetwork || !loaded.Server.I2P.Enabled {
		t.Fatalf("legacy overlay values were not applied: tor=%+v i2p=%+v", loaded.Server.Tor, loaded.Server.I2P)
	}
	migrated, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(migrated), "server:\n  mode: production\n  tor:") || strings.Contains(string(migrated), "  i2p:") || !strings.Contains(string(migrated), "\ntor:\n") || !strings.Contains(string(migrated), "\ni2p:\n") {
		t.Fatalf("legacy overlay sections were not moved to the root: %s", migrated)
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil || string(backup) != string(legacy) {
		t.Fatalf("legacy overlay backup differs from the original: %s, %v", backup, err)
	}
}

func TestDefaultTorTimingMatchesSpecification(t *testing.T) {
	settings := Default().Server.Tor
	if settings.CircuitTimeout != 60 {
		t.Fatalf("default circuit timeout = %d, want 60 seconds", settings.CircuitTimeout)
	}
	if settings.BootstrapTimeout != 180 {
		t.Fatalf("default bootstrap timeout = %d, want 180 seconds", settings.BootstrapTimeout)
	}
}

func TestValidateTorSettingsReportsEveryInvalidField(t *testing.T) {
	settings := Default().Server.Tor
	settings.MaxCircuits = 0
	settings.CircuitTimeout = 1
	settings.BootstrapTimeout = 1
	settings.MaxStreamsPerCircuit = 1
	settings.BandwidthRate = "bad"
	settings.BandwidthBurst = "bad"
	settings.MaxMonthlyBandwidth = "bad"
	settings.NumIntroPoints = 1
	settings.VirtualPort = 0
	if got := ValidateTorSettings(settings); len(got) != 9 {
		t.Fatalf("Tor validation errors = %+v; want 9 field errors", got)
	}
}
