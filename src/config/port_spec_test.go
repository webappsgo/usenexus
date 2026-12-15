package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParsePortSpec(t *testing.T) {
	for _, test := range []struct {
		value       string
		http, https int
		dual        bool
		wantErr     bool
	}{
		{"8080", 8080, 0, false, false}, {"80,443", 80, 443, true, false}, {" 8080 , 8443 ", 8080, 8443, true, false},
		{"0", 0, 0, false, true}, {"65536", 0, 0, false, true}, {"80,80", 0, 0, false, true}, {"80,443,8443", 0, 0, false, true}, {"abc", 0, 0, false, true},
	} {
		t.Run(test.value, func(t *testing.T) {
			httpPort, httpsPort, dual, err := ParsePortSpec(test.value)
			if (err != nil) != test.wantErr {
				t.Fatalf("ParsePortSpec error = %v", err)
			}
			if err == nil && (httpPort != test.http || httpsPort != test.https || dual != test.dual) {
				t.Fatalf("ParsePortSpec = %d,%d,%t", httpPort, httpsPort, dual)
			}
		})
	}
}

func TestLoadDualPortConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: \"8080,8443\"\n  address: 127.0.0.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Port != 8080 || cfg.Server.HTTPSPort != 8443 || cfg.Server.PortSpec != "8080,8443" {
		t.Fatalf("dual ports were not retained: %+v", cfg.Server)
	}
}
