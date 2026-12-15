package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestTrackingForGeneratesSameOriginBodiesSafely(t *testing.T) {
	tests := []struct {
		name     string
		cfg      config.TrackingConfig
		contains string
		body     bool
	}{
		{"Google GA4", config.TrackingConfig{Type: "google", ID: "G-ABC123"}, "googletagmanager.com", true},
		{"Matomo", config.TrackingConfig{Type: "matomo", ID: "1", URL: "https://analytics.example.test"}, "matomo.js", true},
		{"Fathom", config.TrackingConfig{Type: "fathom", ID: "ABCDEFGH"}, "cdn.usefathom.com", false},
		{"Simple", config.TrackingConfig{Type: "simple"}, "simpleanalyticscdn.com", false},
		{"Cloudflare", config.TrackingConfig{Type: "cloudflare", ID: `token\" onload="x`}, "onload=&#34;x", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			generated := trackingFor(test.cfg)
			if !strings.Contains(generated.tags+generated.body, test.contains) {
				t.Fatalf("tracker output does not contain %q", test.contains)
			}
			if (generated.body != "") != test.body {
				t.Fatalf("body present = %v, want %v", generated.body != "", test.body)
			}
			if strings.Contains(generated.tags, "<script>") {
				t.Fatal("provider script unexpectedly inline")
			}
		})
	}
}

func TestTrackingCSPHostsForConfiguredProviders(t *testing.T) {
	tests := []struct {
		name        string
		settings    config.TrackingConfig
		wantScript  string
		wantConnect string
		wantImage   string
	}{
		{name: "disabled", settings: config.TrackingConfig{}},
		{name: "google analytics", settings: config.TrackingConfig{Type: "google", ID: "G-ABC"}, wantScript: "https://www.googletagmanager.com", wantConnect: "https://www.google-analytics.com"},
		{name: "matomo configured URL", settings: config.TrackingConfig{Type: "matomo", URL: "https://metrics.example.test/path/"}, wantScript: "https://metrics.example.test", wantConnect: "https://metrics.example.test"},
		{name: "simple", settings: config.TrackingConfig{Type: "simple"}, wantScript: "https://scripts.simpleanalyticscdn.com", wantConnect: "https://queue.simpleanalyticscdn.com", wantImage: "https://queue.simpleanalyticscdn.com"},
		{name: "plausible", settings: config.TrackingConfig{Type: "plausible"}, wantScript: "https://plausible.io", wantConnect: "https://plausible.io"},
		{name: "cloudflare", settings: config.TrackingConfig{Type: "cloudflare"}, wantScript: "https://static.cloudflareinsights.com", wantConnect: "https://cloudflareinsights.com"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			script, connect, image := trackingCSPHosts(test.settings)
			if script != test.wantScript || connect != test.wantConnect || image != test.wantImage {
				t.Fatalf("CSP hosts = (%q, %q, %q), want (%q, %q, %q)", script, connect, image, test.wantScript, test.wantConnect, test.wantImage)
			}
		})
	}
}

func TestTrackingTestRejectsUnconfiguredAndInvalidProviders(t *testing.T) {
	if err := trackingTest(context.Background(), config.TrackingConfig{Type: "simple"}); err == nil || !strings.Contains(err.Error(), "does not use a testable URL") {
		t.Fatalf("provider without URL test error = %v", err)
	}
	if err := trackingTest(context.Background(), config.TrackingConfig{Type: "unsupported"}); err == nil {
		t.Fatal("invalid tracking provider passed validation")
	}
}

func TestTrackingNoscriptMarkupRequiresSimpleProviderAndConsent(t *testing.T) {
	app := &App{Config: config.Default()}
	app.Config.Server.Tracking = config.TrackingConfig{Type: "simple"}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	if got := app.trackingNoscriptMarkup(request); got != "" {
		t.Fatalf("noscript tracker rendered without consent: %s", got)
	}
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: `%7B%22essential%22%3Atrue%2C%22analytics%22%3Atrue%7D`})
	if got := app.trackingNoscriptMarkup(request); !strings.Contains(string(got), "noscript.gif") {
		t.Fatalf("consented simple tracker noscript markup = %s", got)
	}
	app.Config.Server.Tracking.Type = "fathom"
	if got := app.trackingNoscriptMarkup(request); got != "" {
		t.Fatalf("provider without noscript pixel returned markup: %s", got)
	}
}

func TestTrackingScriptHandlerRequiresConsentAndConfiguredProvider(t *testing.T) {
	app := &App{Config: config.Default()}
	app.Config.Server.Tracking = config.TrackingConfig{Type: "matomo", ID: "1", URL: "https://analytics.example.test"}
	request := httptest.NewRequest("GET", "/server/tracking.js", nil)
	response := httptest.NewRecorder()
	app.trackingScriptHandler(response, request)
	if response.Code != 404 {
		t.Fatalf("without consent status = %d, want 404", response.Code)
	}
	request = httptest.NewRequest("GET", "/server/tracking.js", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: `%7B%22essential%22%3Atrue%2C%22analytics%22%3Atrue%7D`})
	response = httptest.NewRecorder()
	app.trackingScriptHandler(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), "matomo.js") || response.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("consented response status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
	}
}

func TestInfoPageRendersTrackingOnlyAfterConsent(t *testing.T) {
	app := &App{Config: config.Default()}
	app.Config.Server.Tracking = config.TrackingConfig{Type: "fathom", ID: "ABCDEFGH"}
	request := httptest.NewRequest("GET", "/server/about", nil)
	response := httptest.NewRecorder()
	writeInfoPage(response, request, infoPageData{Title: "About"}, app)
	if strings.Contains(response.Body.String(), "cdn.usefathom.com") {
		t.Fatal("tracker rendered without analytics consent")
	}
	request = httptest.NewRequest("GET", "/server/about", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: `%7B%22essential%22%3Atrue%2C%22analytics%22%3Atrue%7D`})
	response = httptest.NewRecorder()
	writeInfoPage(response, request, infoPageData{Title: "About"}, app)
	if !strings.Contains(response.Body.String(), "cdn.usefathom.com") {
		t.Fatal("consented info page omitted configured tracker")
	}
}
