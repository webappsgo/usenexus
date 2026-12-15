package server

import (
	"bytes"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestPublicURLUsesValidatedRequestHostAndDomainAllowList(t *testing.T) {
	t.Setenv("DOMAIN", "example.test,www.example.test")
	app := &App{Config: config.Default()}
	app.Config.Web.BaseURL = "/prefix"
	request := negotiatedTestRequest("GET", "http://attacker.test/", nil)
	request.Header.Set("X-Forwarded-Host", "forged.example.test")
	request.Header.Set("X-Forwarded-Proto", "https")
	if got := app.publicURL(request, "/server/auth/verify/token"); got != "http://example.test/prefix/server/auth/verify/token" {
		t.Fatalf("untrusted request host produced %q", got)
	}
	request.Host = "reader.example.test:80"
	if got := app.publicURL(request, "/groups"); got != "http://reader.example.test/prefix/groups" {
		t.Fatalf("allowed wildcard host URL = %q", got)
	}
}

func TestBuildStartupURLUsesConfiguredSchemeAndDomain(t *testing.T) {
	t.Setenv("DOMAIN", "news.example.test")
	app := &App{Config: config.Default()}
	app.Config.Server.Port = 8080
	app.Config.Server.HTTPSPort = 0
	if got, ok := app.BuildStartupURL("/server/administration/setup"); !ok || got != "http://news.example.test:8080/server/administration/setup" {
		t.Fatalf("HTTP startup URL = %q, %t", got, ok)
	}
	app.Config.Server.HTTPSPort = 8443
	if got, ok := app.BuildStartupURL("/server/administration/setup"); !ok || got != "https://news.example.test:8443/server/administration/setup" {
		t.Fatalf("HTTPS startup URL = %q, %t", got, ok)
	}
}

func TestOutboundArchiveOriginUsesConfiguredOriginOrResolvedStartupURL(t *testing.T) {
	t.Setenv("DOMAIN", "news.example.test")
	app := &App{Config: config.Default()}
	app.Config.Server.Port = 8080
	app.Config.Server.HTTPSPort = 0
	app.Config.Web.BaseURL = "/prefix"
	if got, want := app.OutboundArchiveOrigin(), "http://news.example.test:8080/prefix"; got != want {
		t.Fatalf("resolved archive origin = %q, want %q", got, want)
	}
	app.Config.Server.PublicOrigin = "https://canonical.example.test/"
	if got, want := app.OutboundArchiveOrigin(), "https://canonical.example.test"; got != want {
		t.Fatalf("configured archive origin = %q, want %q", got, want)
	}
}

func TestPublicURLRejectsLocalAndMalformedHostnames(t *testing.T) {
	for _, host := range []string{"localhost", "127.0.0.1", "bad..example.test", "-invalid.example.test"} {
		if validPublicHost(host) {
			t.Errorf("validPublicHost(%q) = true", host)
		}
	}
	if !validPublicHost("news.example.test") {
		t.Fatal("valid public hostname was rejected")
	}
}

func TestDomainAllowListUsesRegistrableDomainsAndExplicitWildcardEvidence(t *testing.T) {
	if domainAllowed("reader.example.test", []string{"www.example.test"}) {
		t.Fatal("single explicit host unexpectedly allowed an inferred wildcard")
	}
	if !domainAllowed("reader.example.test", []string{"example.test", "www.example.test"}) {
		t.Fatal("explicit hosts sharing a registrable domain did not allow the inferred wildcard")
	}
	if domainAllowed("attacker.co.uk", []string{"news.example.co.uk", "www.example.co.uk"}) {
		t.Fatal("unrelated .co.uk host matched the registrable domain allow-list")
	}
	if base := domainWildcardBase([]string{"example.test", "www.example.test", "example.org", "www.example.org"}); base != "" {
		t.Fatalf("conflicting domains produced wildcard base %q", base)
	}
	if !trustedProxyCanLearnDomain("api.example.test", []string{"example.test"}) {
		t.Fatal("trusted proxy subdomain was not eligible for learning")
	}
	if trustedProxyCanLearnDomain("api.other.test", []string{"example.test"}) {
		t.Fatal("unrelated trusted proxy domain was eligible for learning")
	}
	if trustedProxyCanLearnDomain("api.example.test", []string{"example.test", "www.example.test"}) {
		t.Fatal("learning remained enabled with multiple explicit domains")
	}
}

func TestNormalizeDomainEntryCleansAndValidatesEnvironmentValues(t *testing.T) {
	for _, test := range []struct {
		value  string
		mode   string
		want   string
		change bool
	}{
		{value: "https://News.Example.test:8443/path?x=1#part", mode: "production", want: "news.example.test", change: true},
		{value: "news.example.test.", mode: "production", want: "news.example.test", change: true},
		{value: "usenexus", mode: "development", want: "usenexus"},
	} {
		got, changed, err := NormalizeDomainEntry(test.value, test.mode)
		if err != nil || got != test.want || changed != test.change {
			t.Errorf("NormalizeDomainEntry(%q, %q) = %q, %t, %v", test.value, test.mode, got, changed, err)
		}
	}
	for _, test := range []struct {
		value string
		mode  string
	}{
		{value: "ftp://news.example.test", mode: "production"},
		{value: "https://user@news.example.test", mode: "production"},
		{value: "127.0.0.1", mode: "production"},
		{value: "router.onion", mode: "production"},
		{value: "usenexus", mode: "production"},
		{value: "co.uk", mode: "production"},
	} {
		if got, changed, err := NormalizeDomainEntry(test.value, test.mode); err == nil {
			t.Errorf("NormalizeDomainEntry(%q, %q) = %q, %t, want an error", test.value, test.mode, got, changed)
		}
	}
}

func TestDomainEnvironmentNormalizationLogsChangesAndOneWarning(t *testing.T) {
	t.Setenv("DOMAIN", "https://News.Example.test:8443/path,ftp://bad.example.test,router.onion,news.example.test.")
	t.Setenv("HOSTNAME", "host.example.test")
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	_ = New(config.Default(), nil, logger, "", "", nil)
	if got := strings.Count(logs.String(), "normalized DOMAIN entry"); got != 2 {
		t.Fatalf("normalized DOMAIN info log count = %d, want 2: %s", got, logs.String())
	}
	if got := strings.Count(logs.String(), "invalid DOMAIN or HOSTNAME entries ignored"); got != 1 {
		t.Fatalf("invalid DOMAIN warning count = %d, want 1: %s", got, logs.String())
	}
	if got := domainListForMode(os.Getenv("DOMAIN"), "production"); len(got) != 1 || got[0] != "news.example.test" {
		t.Fatalf("normalized DOMAIN list = %v", got)
	}
}

func TestPublicURLUsesForwardedValuesOnlyFromTrustedPeers(t *testing.T) {
	t.Setenv("DOMAIN", "example.test,www.example.test")
	app := &App{Config: config.Default()}
	app.Config.Web.BaseURL = "/config"
	request := negotiatedTestRequest("GET", "http://internal/", nil)
	request.RemoteAddr = "10.0.0.1:8080"
	request.Header.Set("X-Forwarded-Host", "reader.example.test:8443")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Port", "9443")
	request.Header.Set("X-Forwarded-Prefix", "/news")
	if got := app.publicURL(request, "/groups"); got != "https://reader.example.test:9443/news/groups" {
		t.Fatalf("trusted proxy URL = %q", got)
	}

	request.Header.Set("X-Forwarded-Host", "attacker.invalid")
	request.Header.Set("X-Real-Host", "www.example.test")
	request.Header.Set("X-Forwarded-Proto", "invalid")
	request.Header.Set("X-Forwarded-Ssl", "on")
	request.Header.Set("X-Forwarded-Port", "70000")
	request.Header.Set("X-Forwarded-Prefix", "/../outside")
	request.Header.Set("X-Forwarded-Path", "/archive")
	if got := app.publicURL(request, "/groups"); got != "https://www.example.test/archive/groups" {
		t.Fatalf("trusted proxy fallback URL = %q", got)
	}

	request.RemoteAddr = "203.0.113.4:8080"
	request.Header.Set("X-Forwarded-Host", "reader.example.test")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Prefix", "/forged")
	request.Host = "www.example.test"
	if got := app.publicURL(request, "/groups"); got != "http://www.example.test/config/groups" {
		t.Fatalf("untrusted forwarding headers produced %q", got)
	}
}

func TestPublicURLRejectsIPLiteralRequestHostAndUsesSchemeFallbacks(t *testing.T) {
	t.Setenv("DOMAIN", "")
	t.Setenv("HOSTNAME", "api.example.test")
	app := &App{Config: config.Default()}
	request := negotiatedTestRequest("GET", "http://internal/", nil)
	request.RemoteAddr = "10.0.0.1:8080"
	request.Host = "[2001:db8::1]"
	request.Header.Set("X-Forwarded-Ssl", "on")
	if got := app.publicURL(request, "/groups"); got != "https://api.example.test/groups" {
		t.Fatalf("IP literal request host was not rejected: %q", got)
	}
	request.Header.Set("X-Forwarded-Ssl", "off")
	request.Header.Set("X-Url-Scheme", "https")
	if got := app.publicURL(request, "/groups"); got != "https://api.example.test/groups" {
		t.Fatalf("X-Url-Scheme fallback URL = %q", got)
	}
}
