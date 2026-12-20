package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateServerNetworkSettingsBoundaries(t *testing.T) {
	valid := ServerNetworkSettings{Address: "127.0.0.1", Port: 8080, TrustedProxies: []string{"192.0.2.0/24", "2001:db8::1"}, ClientIPHeader: "auto"}
	if err := ValidateServerNetworkSettings(valid); err != nil {
		t.Fatalf("valid network settings rejected: %v", err)
	}
	for _, invalid := range []ServerNetworkSettings{
		{Address: " \t", Port: 8080},
		{Address: "127.0.0.1\n", Port: 8080},
		{Address: "127.0.0.1", Port: 0},
		{Address: "127.0.0.1", Port: 65536},
		{Address: "127.0.0.1", Port: 8080, TrustedProxies: []string{"invalid/999"}},
		{Address: "127.0.0.1", Port: 8080, ClientIPHeader: "bad header"},
	} {
		if err := ValidateServerNetworkSettings(invalid); err == nil {
			t.Fatalf("invalid network settings accepted: %+v", invalid)
		}
	}
	proxies := make([]string, 256)
	for index := range proxies {
		proxies[index] = "192.0.2.1"
	}
	valid.TrustedProxies = proxies
	if err := ValidateServerNetworkSettings(valid); err != nil {
		t.Fatalf("256 trusted proxies rejected: %v", err)
	}
	valid.TrustedProxies = append(proxies, "192.0.2.2")
	if err := ValidateServerNetworkSettings(valid); err == nil {
		t.Fatal("257 trusted proxies were accepted")
	}
}

func TestSaveServerNetworkSettingsWritesAddressPortAndProxyList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  address: 0.0.0.0\n  port: 80\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := ServerNetworkSettings{Address: " 127.0.0.1 ", Port: 8080, TrustedProxies: []string{"192.0.2.0/24"}, ClientIPHeader: "x-forwarded-for"}
	if err := SaveServerNetworkSettings(path, settings); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"address: 127.0.0.1", "port: 8080", "trusted:", "192.0.2.0/24", "ip_header: x-forwarded-for"} {
		if !strings.Contains(string(contents), expected) {
			t.Errorf("saved network settings lack %q: %s", expected, contents)
		}
	}
}
