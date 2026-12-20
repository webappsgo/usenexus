package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestManifestAndServiceWorkerUseBuildStampETags(t *testing.T) {
	app := &App{Config: config.Default(), version: "1.2.3", commitID: "abcdef012345"}
	for _, test := range []struct {
		path    string
		handler http.HandlerFunc
		content string
	}{{"/manifest.json", app.manifestHandler, "application/manifest+json"}, {"/sw.js", app.serviceWorkerHandler, "application/javascript"}} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		test.handler(response, request)
		cacheControl := "no-cache"
		if test.path == "/sw.js" {
			cacheControl = "no-store"
		}
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != cacheControl || !strings.Contains(response.Header().Get("Content-Type"), test.content) {
			t.Fatalf("%s response headers are incorrect: status=%d headers=%v", test.path, response.Code, response.Header())
		}
		conditional := httptest.NewRecorder()
		conditionalRequest := httptest.NewRequest(http.MethodGet, test.path, nil)
		conditionalRequest.Header.Set("If-None-Match", `"1.2.3-abcdef0"`)
		test.handler(conditional, conditionalRequest)
		wantConditionalStatus := http.StatusNotModified
		if test.path == "/sw.js" {
			wantConditionalStatus = http.StatusOK
		}
		if conditional.Code != wantConditionalStatus {
			t.Errorf("%s conditional response status = %d, want %d", test.path, conditional.Code, wantConditionalStatus)
		}
		if test.path == "/manifest.json" {
			var manifest pwaManifest
			if err := json.Unmarshal(response.Body.Bytes(), &manifest); err != nil {
				t.Fatal(err)
			}
			if manifest.StartURL != "/?source=pwa" || manifest.Scope != "/" || manifest.Display != "standalone" || len(manifest.Icons) != 11 || manifest.Shortcuts[0].URL != "/server/preferences?source=shortcut" {
				t.Fatalf("manifest does not satisfy the PWA contract: %+v", manifest)
			}
		} else {
			body := response.Body.String()
			for _, required := range []string{`const BUILD_STAMP = '1.2.3-abcdef0'`, `fetch(request.clone())`, `const deadline = Date.now() + NAV_TIMEOUT_MS`, `if (remaining <= 0) throw error`, `self.navigator.onLine === false`, `<meta http-equiv="refresh" content="10">`} {
				if !strings.Contains(body, required) {
					t.Errorf("worker script does not contain %q", required)
				}
			}
		}
	}
}

func TestPageChromeLoadsPWAClientScriptOnce(t *testing.T) {
	app := &App{Config: config.Default(), version: "1.2.3", commitID: "abcdef012345"}
	request := httptest.NewRequest(http.MethodGet, "/groups", nil)
	body := `<html><head></head><body><main></main></body></html>`
	updated := app.applyPWAMetadata(request, body, true)
	if strings.Count(updated, "/static/js/app.js") != 1 || !strings.Contains(updated, `<script defer src="/static/js/app.js?v=1.2.3-abcdef0"></script>`) {
		t.Fatalf("PWA page did not load the stamped client script exactly once: %s", updated)
	}
	updated = app.applyPWAMetadata(request, updated, true)
	if strings.Count(updated, "/static/js/app.js") != 1 {
		t.Fatalf("PWA page duplicated the client script: %s", updated)
	}
}

func TestStaticAssetsAreImmutableOnlyForMatchingBuildStamp(t *testing.T) {
	app := &App{Config: config.Default(), version: "1.2.3", commitID: "abcdef012345"}
	for _, test := range []struct {
		query string
		want  string
	}{{"?v=1.2.3-abcdef0", "public, max-age=31536000, immutable"}, {"", "no-cache"}, {"?v=old", "no-cache"}} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, "/static/icons/icon-192.png"+test.query, nil)
		app.swaggerStatic(response, request)
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != test.want {
			t.Errorf("query %q: status=%d cache-control=%q", test.query, response.Code, response.Header().Get("Cache-Control"))
		}
		if test.want == "no-cache" && response.Header().Get("ETag") == "" {
			t.Errorf("query %q did not receive an ETag", test.query)
		}
	}
}

func TestPageChromeMarksOnlyPublicAnonymousNavigationsOfflineEligible(t *testing.T) {
	app := &App{Config: config.Default(), version: "1.2.3", commitID: "abcdef012345"}
	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>Home</title></head><body><main><h1>Home</h1></main></body></html>`))
	})
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	app.pageChromeMiddleware(page).ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("X-Offline-Cache") != "public" || response.Header().Get("X-Offline-Variant") != "dark.en.e0p0a0" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("anonymous public response missing offline contract: status=%d headers=%v", response.Code, response.Header())
	}
	if !strings.Contains(response.Body.String(), `name="offline-variant" content="dark.en.e0p0a0"`) || !strings.Contains(response.Body.String(), `name="build-stamp" content="1.2.3-abcdef0"`) {
		t.Fatal("public page omitted the build or offline variant metadata")
	}
	if response.Header().Get("Set-Cookie") == "" {
		t.Fatal("successful top-level document did not set the build cookie")
	}
	csrfRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	csrfRequest.Header.Set("Accept", "text/html")
	csrfRequest.AddCookie(&http.Cookie{Name: "csrf_token", Value: strings.Repeat("a", 64)})
	csrfResponse := httptest.NewRecorder()
	app.pageChromeMiddleware(page).ServeHTTP(csrfResponse, csrfRequest)
	if csrfResponse.Header().Get("X-Offline-Cache") != "public" {
		t.Fatalf("shared CSRF cookie incorrectly made public page ineligible for offline cache: headers=%v", csrfResponse.Header())
	}

	for _, test := range []struct {
		name   string
		url    string
		cookie *http.Cookie
	}{
		{name: "session", url: "/", cookie: &http.Cookie{Name: "usenexus_admin_session", Value: "private"}},
		{name: "flash query", url: "/?status=private"},
		{name: "non-page", url: "/server/auth/login"},
	} {
		request := httptest.NewRequest(http.MethodGet, test.url, nil)
		request.Header.Set("Accept", "text/html")
		if test.cookie != nil {
			request.AddCookie(test.cookie)
		}
		response := httptest.NewRecorder()
		app.pageChromeMiddleware(page).ServeHTTP(response, request)
		if response.Header().Get("X-Offline-Cache") != "" {
			t.Errorf("%s response was marked cacheable", test.name)
		}
	}
}

func TestTopLevelNavigationRejectsPrefetchAndRange(t *testing.T) {
	for _, test := range []struct {
		name   string
		method string
		header string
		value  string
	}{
		{name: "head", method: http.MethodHead},
		{name: "range", method: http.MethodGet, header: "Range", value: "bytes=0-10"},
		{name: "prefetch", method: http.MethodGet, header: "Purpose", value: "prefetch"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, "/", nil)
			if test.header != "" {
				request.Header.Set(test.header, test.value)
			}
			if isTopLevelDocumentNavigation(request) {
				t.Fatal("request was incorrectly classified as a top-level navigation")
			}
		})
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Sec-Fetch-Dest", "empty")
	request.Header.Set("Sec-Fetch-Mode", "navigate")
	if !isTopLevelDocumentNavigation(request) {
		t.Fatal("service-worker-forwarded document navigation was not recognized")
	}
}

func TestPWATranslationsExistForEveryLocale(t *testing.T) {
	type translation struct {
		Offline map[string]string `json:"offline"`
		Update  map[string]string `json:"update"`
		PWA     struct {
			Install map[string]string `json:"install"`
		} `json:"pwa"`
	}
	for _, locale := range []string{"ar", "de", "en", "es", "fr", "it", "ja", "zh"} {
		data, err := os.ReadFile(filepath.Join("..", "common", "i18n", "locales", locale+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var values translation
		if err := json.Unmarshal(data, &values); err != nil {
			t.Fatalf("locale %s JSON: %v", locale, err)
		}
		for _, key := range []string{"title", "heading", "message", "reload"} {
			if strings.TrimSpace(values.Offline[key]) == "" {
				t.Errorf("locale %s is missing offline.%s", locale, key)
			}
		}
		for _, key := range []string{"available", "now", "later"} {
			if strings.TrimSpace(values.Update[key]) == "" {
				t.Errorf("locale %s is missing update.%s", locale, key)
			}
		}
		if strings.TrimSpace(values.PWA.Install["button"]) == "" {
			t.Errorf("locale %s is missing pwa.install.button", locale)
		}
	}
}
