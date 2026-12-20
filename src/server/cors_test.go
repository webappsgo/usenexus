package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
)

func TestCORSExplicitOriginsAndPreflight(t *testing.T) {
	t.Setenv("DOMAIN", "")
	app := newPreferenceTestApp(t)
	app.Config.Web.CORS = "https://client.example.test"
	request := httptest.NewRequest(http.MethodGet, "http://service.example.test/api/v1/server/about", nil)
	request.Header.Set("Origin", "https://client.example.test")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Header().Get("Access-Control-Allow-Origin") != "https://client.example.test" || response.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("explicit CORS headers are incomplete: %v", response.Header())
	}
	if !strings.Contains(response.Header().Get("Content-Security-Policy"), "connect-src 'self' https://client.example.test") {
		t.Fatalf("CSP connect-src did not use the resolved CORS origin: %q", response.Header().Get("Content-Security-Policy"))
	}

	preflight := httptest.NewRequest(http.MethodOptions, "http://service.example.test/api/v1/server/mcp", nil)
	preflight.Header.Set("Origin", "https://client.example.test")
	preflight.Header.Set("Access-Control-Request-Method", "POST")
	preflightResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(preflightResponse, preflight)
	if preflightResponse.Code != http.StatusNoContent || preflightResponse.Header().Get("Access-Control-Allow-Methods") == "" || preflightResponse.Header().Get("Access-Control-Allow-Headers") != corsAllowedHeaders || preflightResponse.Header().Get("Access-Control-Max-Age") != "86400" {
		t.Fatalf("CORS preflight returned %d with headers %v", preflightResponse.Code, preflightResponse.Header())
	}

	disallowed := httptest.NewRequest(http.MethodGet, "http://service.example.test/api/v1/server/about", nil)
	disallowed.Header.Set("Origin", "https://attacker.example")
	disallowedResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(disallowedResponse, disallowed)
	if disallowedResponse.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("disallowed Origin received CORS access: %v", disallowedResponse.Header())
	}
}

func TestCORSDefaultDomainAndDisabledModes(t *testing.T) {
	app := newPreferenceTestApp(t)
	t.Setenv("DOMAIN", "")
	request := httptest.NewRequest(http.MethodGet, "http://service.example.test/api/v1/server/about", nil)
	request.Header.Set("Origin", "https://remote.example.test")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Header().Get("Access-Control-Allow-Origin") != "*" || response.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("wildcard fallback headers are wrong: %v", response.Header())
	}

	t.Setenv("DOMAIN", "service.example.com")
	domainRequest := httptest.NewRequest(http.MethodGet, "http://internal/api/v1/server/about", nil)
	domainRequest.Host = "service.example.com"
	domainRequest.Header.Set("Origin", "https://service.example.com")
	domainResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(domainResponse, domainRequest)
	if domainResponse.Header().Get("Access-Control-Allow-Origin") != "https://service.example.com" || domainResponse.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("DOMAIN-derived origin headers are wrong: %v", domainResponse.Header())
	}

	app.Config.Web.CORS = ""
	disabled := httptest.NewRequest(http.MethodOptions, "http://internal/api/v1/server/about", nil)
	disabled.Header.Set("Origin", "https://service.example.com")
	disabledResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(disabledResponse, disabled)
	if disabledResponse.Code != http.StatusNoContent || disabledResponse.Header().Get("Access-Control-Allow-Origin") != "" || disabledResponse.Header().Get("Access-Control-Allow-Methods") != "" {
		t.Fatalf("disabled CORS emitted headers or wrong status: %d %v", disabledResponse.Code, disabledResponse.Header())
	}
}

func TestCORSTrustedProxyOriginIsLearned(t *testing.T) {
	t.Setenv("DOMAIN", "")
	app := newPreferenceTestApp(t)
	app.Config.Server.TrustedProxies.Additional = []string{"127.0.0.1"}
	request := httptest.NewRequest(http.MethodGet, "http://internal/api/v1/server/about", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("X-Forwarded-Host", "public.example.com")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("Origin", "https://public.example.com")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Header().Get("Access-Control-Allow-Origin") != "https://public.example.com" {
		t.Fatalf("trusted proxy origin was not learned: %v", response.Header())
	}
	if hosts, err := app.Store.LearnedOrigins(request.Context(), time.Now()); err != nil || len(hosts) != 0 {
		t.Fatalf("trusted proxy origin persisted before its sample threshold: %v, %v", hosts, err)
	}
	for range 2 {
		sample := httptest.NewRequest(http.MethodGet, "http://internal/api/v1/server/about", nil)
		sample.RemoteAddr = "127.0.0.1:12345"
		sample.Header.Set("X-Forwarded-Host", "public.example.com")
		sample.Header.Set("X-Forwarded-Proto", "https")
		sample.Header.Set("Origin", "https://public.example.com")
		sampleResponse := httptest.NewRecorder()
		app.Handler().ServeHTTP(sampleResponse, sample)
	}
	if hosts, err := app.Store.LearnedOrigins(request.Context(), time.Now()); err != nil || len(hosts) != 1 || hosts[0] != "public.example.com" {
		t.Fatalf("trusted proxy origin was not persisted at its sample threshold: %v, %v", hosts, err)
	}

	repeat := httptest.NewRequest(http.MethodGet, "http://internal/api/v1/server/about", nil)
	repeat.Header.Set("Origin", "https://public.example.com")
	repeatResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(repeatResponse, repeat)
	if repeatResponse.Header().Get("Access-Control-Allow-Origin") != "https://public.example.com" {
		t.Fatalf("persisted trusted proxy origin was not reused: %v", repeatResponse.Header())
	}
}

func TestTrustedProxyLearnedHostUsesRealPortFallback(t *testing.T) {
	t.Setenv("DOMAIN", "")
	app := newPreferenceTestApp(t)
	app.Config.Server.TrustedProxies.Additional = []string{"127.0.0.1"}
	for _, test := range []struct {
		name  string
		port  string
		proto string
		want  string
	}{
		{name: "real port fallback", port: "9443", proto: "https", want: "public.example.com:9443"},
		{name: "https default port", port: "443", proto: "https", want: "public.example.com"},
		{name: "http default port", port: "80", proto: "http", want: "public.example.com"},
		{name: "https keeps http default", port: "80", proto: "https", want: "public.example.com:80"},
		{name: "http keeps https default", port: "443", proto: "http", want: "public.example.com:443"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://internal/api/v1/server/about", nil)
			request.RemoteAddr = "127.0.0.1:12345"
			request.Header.Set("X-Forwarded-Host", "public.example.com")
			request.Header.Set("X-Forwarded-Proto", test.proto)
			request.Header.Set("X-Real-Port", test.port)
			if got := app.trustedProxyLearnedHost(request); got != test.want {
				t.Fatalf("trusted proxy learned host = %q, want %q", got, test.want)
			}
		})
	}
}

func TestTrustedOriginSamplesRequireThresholdAndExpire(t *testing.T) {
	app := &App{Config: config.Default()}
	now := time.Now()
	for sample := 0; sample < 2; sample++ {
		if app.recordTrustedOriginSample("public.example.test", now) {
			t.Fatal("trusted origin reached the threshold too early")
		}
	}
	if !app.recordTrustedOriginSample("public.example.test", now) {
		t.Fatal("trusted origin did not reach the configured threshold")
	}
	if app.recordTrustedOriginSample("expired.example.test", now) {
		t.Fatal("new candidate unexpectedly reached threshold")
	}
	if app.recordTrustedOriginSample("expired.example.test", now.Add(6*time.Minute)) {
		t.Fatal("expired sample was counted inside the new sample window")
	}
}

func TestCORSTrustedProxyLearningCanBeDisabled(t *testing.T) {
	t.Setenv("DOMAIN", "")
	app := newPreferenceTestApp(t)
	app.Config.Server.TrustedProxies.Additional = []string{"127.0.0.1"}
	app.Config.Server.URLDetection.Learning = false
	request := httptest.NewRequest(http.MethodGet, "http://internal/api/v1/server/about", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("X-Forwarded-Host", "public.example.com")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("Origin", "https://public.example.com")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Header().Get("Access-Control-Allow-Origin") != "https://public.example.com" {
		t.Fatalf("trusted proxy request origin was rejected with learning disabled: %v", response.Header())
	}
	hosts, err := app.Store.LearnedOrigins(request.Context(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 0 {
		t.Fatalf("trusted proxy origins were persisted with learning disabled: %v", hosts)
	}
}

func TestExplicitDomainPersistsTrustedProxySchemeWithoutSamples(t *testing.T) {
	t.Setenv("DOMAIN", "public.example.com")
	app := newPreferenceTestApp(t)
	app.Config.Server.TrustedProxies.Additional = []string{"127.0.0.1"}
	request := httptest.NewRequest(http.MethodGet, "http://internal/", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("X-Forwarded-Host", "public.example.com")
	request.Header.Set("X-Forwarded-Proto", "https")
	if got := app.trustedProxyLearnedOrigin(request); got != "https://public.example.com" {
		t.Fatalf("trusted proxy origin = %q", got)
	}
	if got := app.schemeWithoutRequest(request.Context()); got != "https" {
		t.Fatalf("requestless scheme = %q, want trusted explicit-domain scheme", got)
	}
}
