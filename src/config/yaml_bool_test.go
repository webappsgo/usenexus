package config

import (
	"testing"

	"gopkg.in/yaml.v3"
)

func TestYAMLConfigAcceptsFlexibleBooleansAndDefaultsInvalidValues(t *testing.T) {
	cfg := Default()
	defaultI2PEnabled := cfg.Server.I2P.Enabled
	input := []byte("server:\n  tor:\n    use_network: YES\n  i2p:\n    enabled: maybe\n")
	if err := yaml.Unmarshal(input, &cfg); err != nil {
		t.Fatal(err)
	}
	if !cfg.Server.Tor.UseNetwork {
		t.Fatal("truthy YAML value did not enable Tor")
	}
	if cfg.Server.I2P.Enabled != defaultI2PEnabled {
		t.Fatalf("invalid YAML value changed I2P enabled state: got %t, want default %t", cfg.Server.I2P.Enabled, defaultI2PEnabled)
	}
}
