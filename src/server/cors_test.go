package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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

	t.Setenv("DOMAIN", "service.example.test")
	domainRequest := httptest.NewRequest(http.MethodGet, "http://internal/api/v1/server/about", nil)
	domainRequest.Header.Set("Origin", "https://service.example.test")
	domainResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(domainResponse, domainRequest)
	if domainResponse.Header().Get("Access-Control-Allow-Origin") != "https://service.example.test" || domainResponse.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("DOMAIN-derived origin headers are wrong: %v", domainResponse.Header())
	}

	app.Config.Web.CORS = ""
	disabled := httptest.NewRequest(http.MethodOptions, "http://internal/api/v1/server/about", nil)
	disabled.Header.Set("Origin", "https://service.example.test")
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
	request.Header.Set("X-Forwarded-Host", "public.example.test")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("Origin", "https://public.example.test")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Header().Get("Access-Control-Allow-Origin") != "https://public.example.test" {
		t.Fatalf("trusted proxy origin was not learned: %v", response.Header())
	}

	repeat := httptest.NewRequest(http.MethodGet, "http://internal/api/v1/server/about", nil)
	repeat.Header.Set("Origin", "https://public.example.test")
	repeatResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(repeatResponse, repeat)
	if repeatResponse.Header().Get("Access-Control-Allow-Origin") != "https://public.example.test" {
		t.Fatalf("persisted trusted proxy origin was not reused: %v", repeatResponse.Header())
	}
}

func TestCORSTrustedProxyLearningCanBeDisabled(t *testing.T) {
	t.Setenv("DOMAIN", "")
	app := newPreferenceTestApp(t)
	app.Config.Server.TrustedProxies.Additional = []string{"127.0.0.1"}
	app.Config.Server.URLDetection.Learning = false
	request := httptest.NewRequest(http.MethodGet, "http://internal/api/v1/server/about", nil)
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("X-Forwarded-Host", "public.example.test")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("Origin", "https://public.example.test")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Header().Get("Access-Control-Allow-Origin") != "https://public.example.test" {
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
