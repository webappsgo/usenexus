package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestURLDetectionDefaultsAndValidation(t *testing.T) {
	settings := DefaultURLDetectionConfig()
	if !settings.Learning || settings.MinSamples != 3 || settings.SampleWindow != "5m" || !settings.LogChanges || !settings.LiveReload {
		t.Fatalf("URL detection defaults = %+v", settings)
	}
	if err := ValidateURLDetectionSettings(settings); err != nil {
		t.Fatalf("default URL detection settings rejected: %v", err)
	}
	for _, invalid := range []URLDetectionConfig{
		{Learning: true, MinSamples: 0, SampleWindow: "5m", LogChanges: true, LiveReload: true},
		{Learning: true, MinSamples: 3, SampleWindow: "0s", LogChanges: true, LiveReload: true},
		{Learning: true, MinSamples: 3, SampleWindow: "not-a-duration", LogChanges: true, LiveReload: true},
	} {
		if err := ValidateURLDetectionSettings(invalid); err == nil {
			t.Errorf("invalid URL detection settings were accepted: %+v", invalid)
		}
	}
}

func TestValidatePublicOriginRejectsUnsafeOrigins(t *testing.T) {
	for _, origin := range []string{"https://news.example.com", "http://127.0.0.1:8080", "https://192.168.1.10:8443", "http://service.onion", "http://router.exit"} {
		if err := ValidatePublicOrigin(origin); err != nil {
			t.Errorf("valid public origin %q rejected: %v", origin, err)
		}
	}
	for _, origin := range []string{"https://news.example.test", "https://8.8.8.8", "http://news.example.com", "https://news.example.com/path", "https://user@news.example.com", "https://news.example.com?x=1", "https://news.example.com:0", "https://news.example.com:", "https://news.example.com#", "ftp://news.example.com"} {
		if err := ValidatePublicOrigin(origin); err == nil {
			t.Errorf("invalid public origin %q accepted", origin)
		}
	}
	if err := ValidatePublicOriginForMode("http://news.example.test", "development", "usenexus"); err != nil {
		t.Fatalf("development public origin rejected: %v", err)
	}
	if err := ValidatePublicOriginForMode("http://news.example.test", "production", "usenexus"); err == nil {
		t.Fatal("production accepted a development-only public origin")
	}
}

func TestNodeOwnedPublicIPStillRequiresHTTPS(t *testing.T) {
	address := netip.MustParseAddr("8.8.8.8")
	allowed, httpAllowed := publicOriginIPPolicy(address, true)
	if !allowed || httpAllowed {
		t.Fatalf("node-owned public IP policy = allowed %t, HTTP %t; want allowed HTTPS only", allowed, httpAllowed)
	}
	allowed, httpAllowed = publicOriginIPPolicy(netip.MustParseAddr("192.168.1.10"), false)
	if !allowed || !httpAllowed {
		t.Fatalf("private IP policy = allowed %t, HTTP %t; want HTTP permitted", allowed, httpAllowed)
	}
}

func TestIsValidHostModeRules(t *testing.T) {
	for _, host := range []string{"news.example.com", "mail.company.co.uk"} {
		if !IsValidHost(host, "production", "usenexus") {
			t.Errorf("production rejected public host %q", host)
		}
	}
	for _, host := range []string{"localhost", "dev.local", "app.test", "dev.usenexus", "usenexus"} {
		if IsValidHost(host, "production", "usenexus") {
			t.Errorf("production accepted development host %q", host)
		}
		if !IsValidHost(host, "development", "usenexus") {
			t.Errorf("development rejected host %q", host)
		}
	}
	for _, host := range []string{"devbox", "192.168.1.1", "co.uk"} {
		if IsValidHost(host, "development", "usenexus") {
			t.Errorf("development accepted invalid environment host %q", host)
		}
	}
	if !IsValidHost("router.onion", "production", "usenexus") {
		t.Fatal("internal host validator rejected an app-managed overlay identity")
	}
}

func TestIsValidSSLHostRequiresPublicResolvableName(t *testing.T) {
	for _, host := range []string{"news.example.com", "mail.example.co.uk"} {
		if !IsValidSSLHost(host) {
			t.Errorf("public TLS host %q was rejected", host)
		}
	}
	for _, host := range []string{"", "localhost", "news.example.test", "usenexus.example", "router.onion", "router.i2p", "router.exit", "192.168.1.1", "co.uk"} {
		if IsValidSSLHost(host) {
			t.Errorf("non-public TLS host %q was accepted", host)
		}
	}
}

func TestSaveURLSettingsPreservesConfigurationAndReloads(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	base := []byte("server:\n  fqdn: news.example.test\n  public_origin: https://old.example.com\n")
	if err := os.WriteFile(configPath, base, 0600); err != nil {
		t.Fatal(err)
	}
	settings := URLDetectionConfig{Learning: false, MinSamples: 5, SampleWindow: "10m", LogChanges: false, LiveReload: true}
	if err := SaveURLSettings(configPath, settings, "https://news.example.com"); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.URLDetection != settings || loaded.Server.PublicOrigin != "https://news.example.com" || loaded.Server.FQDN != "news.example.test" {
		t.Fatalf("reloaded URL settings = %+v, public origin %q, fqdn %q", loaded.Server.URLDetection, loaded.Server.PublicOrigin, loaded.Server.FQDN)
	}
	contents, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "fqdn: news.example.test") {
		t.Fatalf("unrelated configuration was not preserved: %s", contents)
	}
}
