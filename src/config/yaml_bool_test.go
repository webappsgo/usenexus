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

func TestYAMLConfigAcceptsCanonicalTopLevelSections(t *testing.T) {
	cfg := Default()
	input := []byte("db:\n  driver: postgres\ncache:\n  type: redis\nlog:\n  level: warn\nuser:\n  registration:\n    mode: private\nnotify:\n  email:\n    events:\n      welcome: false\nssl:\n  enabled: true\ntor:\n  use_network: true\ni2p:\n  enabled: true\n")
	if err := yaml.Unmarshal(input, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Database.Driver != "postgres" || cfg.Server.Cache.Type != "redis" || cfg.Server.Logs.Level != "warn" {
		t.Fatalf("canonical infrastructure sections were not mapped: db=%+v cache=%+v log=%+v", cfg.Server.Database, cfg.Server.Cache, cfg.Server.Logs)
	}
	if cfg.Users.Registration.Mode != "private" || cfg.Server.Notifications.Email.Events["welcome"] || !cfg.Server.SSL.Enabled || !cfg.Server.Tor.UseNetwork || !cfg.Server.I2P.Enabled {
		t.Fatalf("canonical user/service sections were not mapped: users=%+v notify=%+v ssl=%+v tor=%+v i2p=%+v", cfg.Users, cfg.Server.Notifications.Email, cfg.Server.SSL, cfg.Server.Tor, cfg.Server.I2P)
	}
}

func TestYAMLConfigMigratesLegacyTorSectionAndPrefersCanonicalSection(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{name: "legacy section", input: "server:\n  tor:\n    use_network: true\n", want: true},
		{name: "canonical section wins", input: "server:\n  tor:\n    use_network: false\ntor:\n  use_network: true\n", want: true},
		{name: "canonical false wins", input: "server:\n  tor:\n    use_network: true\ntor:\n  use_network: false\n", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := Default()
			if err := yaml.Unmarshal([]byte(test.input), &cfg); err != nil {
				t.Fatal(err)
			}
			if cfg.Server.Tor.UseNetwork != test.want {
				t.Fatalf("got use_network=%t, want %t", cfg.Server.Tor.UseNetwork, test.want)
			}
		})
	}
}
