package config

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestLetsEncryptDomainsValidation(t *testing.T) {
	valid := make([]string, 100)
	for index := range valid {
		valid[index] = "node-" + strconv.Itoa(index) + ".example.test"
	}
	if err := ValidateSSLSettings(SSLConfig{MinVersion: "TLS1.2", LetsEncrypt: LetsEncryptConfig{Domains: valid}}); err != nil {
		t.Fatalf("100 valid domains rejected: %v", err)
	}
	cases := []struct {
		name    string
		domains []string
	}{
		{name: "empty host", domains: []string{""}},
		{name: "invalid host", domains: []string{"https://example.test"}},
		{name: "IP address", domains: []string{"192.0.2.1"}},
		{name: "duplicate ignoring case", domains: []string{"example.test", "EXAMPLE.test"}},
		{name: "too many", domains: append(append([]string{}, valid...), "extra.example.test")},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if err := ValidateSSLSettings(SSLConfig{MinVersion: "TLS1.2", LetsEncrypt: LetsEncryptConfig{Domains: test.domains}}); err == nil {
				t.Fatal("invalid domain list was accepted")
			}
		})
	}
}

func TestSaveSSLSettingsPersistsNormalizedDomains(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  ssl:\n    enabled: false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := SSLConfig{MinVersion: "TLS1.2", LetsEncrypt: LetsEncryptConfig{Domains: []string{"Example.test", "www.example.test"}}}
	if err := SaveSSLSettings(path, settings); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Server struct {
			SSL SSLConfig `yaml:"ssl"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(contents, &document); err != nil {
		t.Fatal(err)
	}
	got := document.Server.SSL.LetsEncrypt.Domains
	if len(got) != 2 || got[0] != "example.test" || got[1] != "www.example.test" {
		t.Fatalf("saved certificate domains = %#v", got)
	}
}
