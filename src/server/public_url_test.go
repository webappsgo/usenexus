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
	t.Setenv("DOMAIN", "example.com,www.example.com")
	app := &App{Config: config.Default()}
	app.Config.Web.BaseURL = "/prefix"
	request := negotiatedTestRequest("GET", "http://attacker.test/", nil)
	request.Header.Set("X-Forwarded-Host", "forged.example.test")
	request.Header.Set("X-Forwarded-Proto", "https")
	if got := app.publicURL(request, "/server/auth/verify/token"); got != "http://example.com/prefix/server/auth/verify/token" {
		t.Fatalf("untrusted request host produced %q", got)
	}
	request.Host = "reader.example.com:80"
	if got := app.publicURL(request, "/groups"); got != "http://reader.example.com/prefix/groups" {
		t.Fatalf("allowed wildcard host URL = %q", got)
	}
}

func TestBuildStartupURLUsesConfiguredSchemeAndDomain(t *testing.T) {
	t.Setenv("DOMAIN", "news.example.com")
	app := &App{Config: config.Default()}
	app.Config.Server.Port = 8080
	app.Config.Server.HTTPSPort = 0
	if got, ok := app.BuildStartupURL("/server/administration/setup"); !ok || got != "http://news.example.com:8080/server/administration/setup" {
		t.Fatalf("HTTP startup URL = %q, %t", got, ok)
	}
	app.Config.Server.HTTPSPort = 8443
	if got, ok := app.BuildStartupURL("/server/administration/setup"); !ok || got != "https://news.example.com:8443/server/administration/setup" {
		t.Fatalf("HTTPS startup URL = %q, %t", got, ok)
	}
	app.Config.Server.PublicOrigin = "https://canonical.example.com"
	app.Config.Web.BaseURL = "/prefix"
	if got, ok := app.BuildStartupURL("/server/administration/setup"); !ok || got != "https://canonical.example.com/prefix/server/administration/setup" {
		t.Fatalf("configured-origin startup URL = %q, %t", got, ok)
	}
}

func TestOutboundArchiveOriginUsesConfiguredOriginOrResolvedStartupURL(t *testing.T) {
	t.Setenv("DOMAIN", "news.example.com")
	app := &App{Config: config.Default()}
	app.Config.Server.Port = 8080
	app.Config.Server.HTTPSPort = 0
	app.Config.Web.BaseURL = "/prefix"
	if got, want := app.OutboundArchiveOrigin(), "http://news.example.com:8080/prefix"; got != want {
		t.Fatalf("resolved archive origin = %q, want %q", got, want)
	}
	app.Config.Server.PublicOrigin = "https://canonical.example.com/"
	if got, want := app.OutboundArchiveOrigin(), "https://canonical.example.com"; got != want {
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
	if !domainAllowed("reader.example.test", []string{"example.test:8080", "www.example.test:8443"}) {
		t.Fatal("ports on learned hosts prevented evidence-based wildcard inference")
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
		{value: "https://News.Example.com:8443/path?x=1#part", mode: "production", want: "news.example.com", change: true},
		{value: "news.example.com.", mode: "production", want: "news.example.com", change: true},
		{value: "news.example.test", mode: "development", want: "news.example.test"},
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
		{value: "203.0.113.4", mode: "production"},
		{value: "router.onion", mode: "production"},
		{value: "usenexus", mode: "production"},
		{value: "co.uk", mode: "production"},
	} {
		if got, changed, err := NormalizeDomainEntry(test.value, test.mode); err == nil {
			t.Errorf("NormalizeDomainEntry(%q, %q) = %q, %t, want an error", test.value, test.mode, got, changed)
		}
	}
}

func TestEnvironmentHostnameUsesModeSpecificHostRules(t *testing.T) {
	if validEnvironmentHostname("news.example.test", "production") {
		t.Fatal("production accepted a development-only TLD")
	}
	if !validEnvironmentHostname("news.example.test", "development") {
		t.Fatal("development rejected a dotted development hostname")
	}
	for _, host := range []string{"router.onion", "router.i2p", "router.exit", "192.168.1.1"} {
		if validEnvironmentHostname(host, "development") {
			t.Errorf("environment hostname %q was accepted", host)
		}
	}
}

func TestDomainEnvironmentNormalizationLogsChangesAndOneWarning(t *testing.T) {
	t.Setenv("DOMAIN", "https://News.Example.com:8443/path,ftp://bad.example.com,router.onion,news.example.com.")
	t.Setenv("HOSTNAME", "host.example.com")
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	_ = New(config.Default(), nil, logger, "", "", nil)
	if got := strings.Count(logs.String(), "normalized DOMAIN entry"); got != 2 {
		t.Fatalf("normalized DOMAIN info log count = %d, want 2: %s", got, logs.String())
	}
	if got := strings.Count(logs.String(), "invalid DOMAIN or HOSTNAME entries ignored"); got != 1 {
		t.Fatalf("invalid DOMAIN warning count = %d, want 1: %s", got, logs.String())
	}
	if got := domainListForMode(os.Getenv("DOMAIN"), "production"); len(got) != 1 || got[0] != "news.example.com" {
		t.Fatalf("normalized DOMAIN list = %v", got)
	}
}

func TestPublicURLUsesForwardedValuesOnlyFromTrustedPeers(t *testing.T) {
	t.Setenv("DOMAIN", "example.com,www.example.com")
	app := &App{Config: config.Default()}
	app.Config.Web.BaseURL = "/config"
	request := negotiatedTestRequest("GET", "http://internal/", nil)
	request.RemoteAddr = "10.0.0.1:8080"
	request.Header.Set("X-Forwarded-Host", "reader.example.com:8443")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Port", "9443")
	request.Header.Set("X-Forwarded-Prefix", "/news")
	if got := app.publicURL(request, "/groups"); got != "https://reader.example.com:9443/news/groups" {
		t.Fatalf("trusted proxy URL = %q", got)
	}

	request.Header.Set("X-Forwarded-Host", "attacker.invalid")
	request.Header.Set("X-Real-Host", "www.example.com")
	request.Header.Set("X-Forwarded-Proto", "invalid")
	request.Header.Set("X-Forwarded-Ssl", "on")
	request.Header.Set("X-Forwarded-Port", "70000")
	request.Header.Set("X-Real-Port", "9443")
	request.Header.Set("X-Forwarded-Prefix", "/../outside")
	request.Header.Set("X-Forwarded-Path", "/archive")
	if got := app.publicURL(request, "/groups"); got != "https://www.example.com:9443/archive/groups" {
		t.Fatalf("trusted proxy fallback URL = %q", got)
	}

	request.RemoteAddr = "203.0.113.4:8080"
	request.Header.Set("X-Forwarded-Host", "reader.example.com")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Prefix", "/forged")
	request.Host = "www.example.com"
	if got := app.publicURL(request, "/groups"); got != "http://www.example.com/config/groups" {
		t.Fatalf("untrusted forwarding headers produced %q", got)
	}
}

func TestPublicURLRejectsIPLiteralRequestHostAndUsesSchemeFallbacks(t *testing.T) {
	t.Setenv("DOMAIN", "")
	t.Setenv("HOSTNAME", "api.example.com")
	app := &App{Config: config.Default()}
	request := negotiatedTestRequest("GET", "http://internal/", nil)
	request.RemoteAddr = "10.0.0.1:8080"
	request.Host = "[2001:db8::1]"
	request.Header.Set("X-Forwarded-Ssl", "on")
	if got := app.publicURL(request, "/groups"); got != "https://api.example.com/groups" {
		t.Fatalf("IP literal request host was not rejected: %q", got)
	}
	request.Header.Set("X-Forwarded-Ssl", "off")
	request.Header.Set("X-Url-Scheme", "https")
	if got := app.publicURL(request, "/groups"); got != "https://api.example.com/groups" {
		t.Fatalf("X-Url-Scheme fallback URL = %q", got)
	}
	request.Header.Set("X-Url-Scheme", "invalid")
	request.Header.Set("Front-End-Https", "on")
	if got := app.publicURL(request, "/groups"); got != "https://api.example.com/groups" {
		t.Fatalf("Front-End-Https fallback URL = %q", got)
	}
}

func TestPublicURLUsesDetectedPublicIPv6BeforeIPv4(t *testing.T) {
	t.Setenv("DOMAIN", "")
	t.Setenv("HOSTNAME", "127.0.0.1")
	app := &App{Config: config.Default(), publicIPs: publicIPInfo{
		IPv4: "8.8.8.8", IPv6: "2001:4860:4860::8888",
	}}
	request := negotiatedTestRequest("GET", "http://internal/groups", nil)
	request.RemoteAddr = "198.51.100.10:8080"
	request.Host = "attacker.example"
	if got := app.publicURL(request, "/groups"); got != "http://[2001:4860:4860::8888]/groups" {
		t.Fatalf("public URL fallback = %q, want detected IPv6 before IPv4", got)
	}
}

func TestPublicURLDoesNotTrustRequestHostWithoutDomain(t *testing.T) {
	t.Setenv("DOMAIN", "")
	t.Setenv("HOSTNAME", "api.example.com")
	app := &App{Config: config.Default()}
	request := negotiatedTestRequest("GET", "http://attacker.example/groups", nil)
	request.Host = "attacker.example"
	if got := app.publicURL(request, "/groups"); got != "http://api.example.com/groups" {
		t.Fatalf("untrusted request Host became public URL: %q", got)
	}
}

func TestPublicURLNeverUsesLocalhostAsPublicOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "localhost")
	t.Setenv("HOSTNAME", "localhost")
	app := &App{Config: config.Default()}
	app.Config.Server.Mode = "development"
	request := negotiatedTestRequest("GET", "/groups", nil)
	request.Host = "localhost"
	if got := app.publicURL(request, "/groups"); got != "" {
		t.Fatalf("localhost became a public URL: %q", got)
	}
	if got := app.BuildURL(request, "/groups"); got != "/groups" {
		t.Fatalf("unresolved localhost URL fallback = %q", got)
	}
	if got, ok := app.BuildStartupURL("/groups"); ok || got != "" {
		t.Fatalf("startup localhost URL = %q, %t; want unresolved", got, ok)
	}
}

func TestURLBuilderRelativeAndAbsoluteFallbackContracts(t *testing.T) {
	if got := relativeURLWhenUnresolved("", "/groups"); got != "/groups" {
		t.Fatalf("relative URL fallback = %q, want /groups", got)
	}
	if got, ok := validatedAbsoluteURL(""); ok || got != "" {
		t.Fatalf("unresolved absolute URL = %q, %t; want empty and false", got, ok)
	}
	if got, ok := validatedAbsoluteURL("/groups"); ok || got != "" {
		t.Fatalf("relative URL accepted as absolute: %q, %t", got, ok)
	}
	if got, ok := validatedAbsoluteURL("https://news.example.test/groups"); !ok || got != "https://news.example.test/groups" {
		t.Fatalf("absolute URL validation = %q, %t", got, ok)
	}
}
