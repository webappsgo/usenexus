package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestGeneratedRuntimeCSSUsesConfiguredToastDurationsAndConditionalRequests(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Notifications.WebUI.Duration = 11
	cfg.Server.Notifications.WebUI.WarningDuration = 17
	cfg.Server.Notifications.WebUI.Position = "bottom-left"
	app := &App{Config: cfg}

	request := httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil)
	response := httptest.NewRecorder()
	app.generatedRuntimeCSS(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/css; charset=utf-8" {
		t.Fatalf("runtime CSS response = %d, %q", response.Code, response.Header().Get("Content-Type"))
	}
	for _, expected := range []string{"--toast-duration: 11s", "--toast-duration-warning: 17s", "--toast-inset-block-end: var(--space-4)", "--toast-inset-inline-start: var(--space-4)"} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("runtime CSS missing %q: %s", expected, response.Body.String())
		}
	}
	etag := response.Header().Get("ETag")
	if etag == "" || response.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("runtime CSS cache headers = %#v", response.Header())
	}

	request = httptest.NewRequest(http.MethodGet, "/static/css/runtime.css", nil)
	request.Header.Set("If-None-Match", etag)
	response = httptest.NewRecorder()
	app.generatedRuntimeCSS(response, request)
	if response.Code != http.StatusNotModified || response.Body.Len() != 0 {
		t.Fatalf("conditional runtime CSS response = %d, body=%q", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodHead, "/static/css/runtime.css", nil)
	response = httptest.NewRecorder()
	app.generatedRuntimeCSS(response, request)
	if response.Code != http.StatusOK || response.Body.Len() != 0 {
		t.Fatalf("HEAD runtime CSS response = %d, body=%q", response.Code, response.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/static/css/runtime.css", nil)
	response = httptest.NewRecorder()
	app.generatedRuntimeCSS(response, request)
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("unsupported runtime CSS method response = %d, Allow=%q", response.Code, response.Header().Get("Allow"))
	}
}

func TestRuntimeCSSVersionChangesWithConfiguredToastDurations(t *testing.T) {
	defaults := config.Default()
	changed := defaults
	changed.Server.Notifications.WebUI.Duration++
	if first, second := runtimeCSSVersion(defaults), runtimeCSSVersion(changed); first == second {
		t.Fatalf("runtime CSS version did not change: %q", first)
	}
	changed = defaults
	changed.Server.Notifications.WebUI.Position = "top-left"
	if first, second := runtimeCSSVersion(defaults), runtimeCSSVersion(changed); first == second {
		t.Fatalf("runtime CSS version ignored position: %q", first)
	}
}

func TestRuntimeCSSDerivesAccessibleAccentForBothThemes(t *testing.T) {
	cfg := config.Default()
	cfg.Web.UI.Accent = "#663399"
	css := string(runtimeCSS(cfg))
	dark := contrastAccent(cfg.Web.UI.Accent, "#282a36", true)
	light := contrastAccent(cfg.Web.UI.Accent, "#ffffff", false)
	dr, dg, db := colorChannels(dark)
	br, bg, bb := colorChannels("#282a36")
	if contrastRatio(dr, dg, db, br, bg, bb) < 4.5 {
		t.Fatalf("dark accent %s does not meet contrast", dark)
	}
	lr, lg, lb := colorChannels(light)
	wr, wg, wb := colorChannels("#ffffff")
	if contrastRatio(lr, lg, lb, wr, wg, wb) < 4.5 {
		t.Fatalf("light accent %s does not meet contrast", light)
	}
	for _, expected := range []string{"--color-primary: " + dark, "--color-primary-bg: " + rgba(dark, .15), "html.theme-light { --color-primary: " + light, "html.theme-auto { --color-primary: " + light} {
		if !strings.Contains(css, expected) {
			t.Errorf("runtime CSS missing %q: %s", expected, css)
		}
	}
}

func TestRuntimeCSSOmitsAccentRulesWhenUnsetOrInvalid(t *testing.T) {
	for _, accent := range []string{"", "not-a-color"} {
		cfg := config.Default()
		cfg.Web.UI.Accent = accent
		if css := string(runtimeCSS(cfg)); strings.Contains(css, "--color-primary:") {
			t.Errorf("runtime CSS unexpectedly contains accent rules for %q: %s", accent, css)
		}
	}
}
