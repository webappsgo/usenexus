package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestPageChromeMiddlewareAddsRuntimeStylesAndToastOnce(t *testing.T) {
	app := &App{Config: config.Default()}
	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("ETag", `"stale"`)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>Page</title></head><body><main>Page</main></body></html>`))
	})
	handler := app.pageChromeMiddleware(page)
	request := httptest.NewRequest(http.MethodGet, "/server/page", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusCreated || !strings.Contains(body, `href="/static/css/runtime.css?v=`) {
		t.Fatalf("page response omitted the runtime stylesheet: status=%d body=%s", response.Code, body)
	}
	if strings.Count(body, `id="toast-container"`) != 1 || !strings.Contains(body, `data-toast-duration="3"`) {
		t.Fatalf("page response omitted its configured toast region: %s", body)
	}
	if response.Header().Get("ETag") != `"devel-N/A"` || response.Header().Get("Content-Length") != "" {
		t.Fatalf("HTML response did not receive the build ETag or retained stale content length: %v", response.Header())
	}
}

func TestPageChromeRendersOnlyValidatedSiteVerificationTags(t *testing.T) {
	cfg := config.Default()
	cfg.Server.SEO.Verification = config.VerificationConfig{
		Google: "abc_123", Bing: "lowercase-is-invalid",
		Custom: []config.VerificationMetaTag{
			{Property: "fb:app_id", Content: "<script>&"},
			{Name: `bad" name`, Content: "should-not-render"},
		},
	}
	app := &App{Config: cfg}
	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>Page</title></head><body><main>Page</main></body></html>`))
	})
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	app.pageChromeMiddleware(page).ServeHTTP(response, request)
	body := response.Body.String()
	for _, expected := range []string{
		`<meta name="google-site-verification" content="abc_123">`,
		`<meta property="fb:app_id" content="&lt;script&gt;&amp;">`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("page omitted escaped verification metadata %q: %s", expected, body)
		}
	}
	for _, rejected := range []string{"msvalidate.01", "should-not-render", `bad" name`} {
		if strings.Contains(body, rejected) {
			t.Errorf("page rendered invalid verification data %q: %s", rejected, body)
		}
	}
	if strings.Index(body, `<meta name="google-site-verification"`) > strings.Index(body, `</head>`) {
		t.Fatalf("verification metadata was inserted outside the head: %s", body)
	}
}

func TestPageChromeMiddlewareDoesNotAddSiteBannersToDebugPages(t *testing.T) {
	app := &App{Config: config.Default()}
	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head></head><body><main>Debug gallery</main></body></html>`))
	})
	request := httptest.NewRequest(http.MethodGet, "/debug/components", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	app.pageChromeMiddleware(page).ServeHTTP(response, request)
	if strings.Contains(response.Body.String(), `id="cookie-consent"`) || strings.Contains(response.Body.String(), `class="site-banner`) {
		t.Fatalf("debug page included site banners: %s", response.Body.String())
	}
}

func TestPageChromeMiddlewareAddsAndOrdersSiteBanners(t *testing.T) {
	cfg := config.Default()
	cfg.Web.Announcements = config.WebAnnouncementsConfig{Enabled: true, Messages: []config.AnnouncementMessage{{ID: "maintenance", Type: "warning", Title: "Maintenance", Message: "Scheduled work", Dismissible: true}}}
	app := newPreferenceTestApp(t)
	app.Config = cfg
	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head></head><body><a class="skip-link" href="#main-content">Skip</a><a class="skip-link" href="#navigation">Skip navigation</a><input id="nav-toggle"><header class="site-header"></header><main><h1>Home</h1></main><footer class="site-footer"></footer></body></html>`))
	})
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	app.pageChromeMiddleware(page).ServeHTTP(response, request)
	body := response.Body.String()
	positions := []int{
		strings.Index(body, `href="#main-content"`),
		strings.Index(body, `href="#navigation"`),
		strings.Index(body, `class="site-banner site-banner-warning"`),
		strings.Index(body, `class="banner-dock"`),
		strings.Index(body, `id="nav-toggle"`),
	}
	for index := 1; index < len(positions); index++ {
		if positions[index-1] < 0 || positions[index] <= positions[index-1] {
			t.Fatalf("page banner order is invalid: positions=%v body=%s", positions, body)
		}
	}
	if strings.Count(body, `data-announcement-id="maintenance"`) != 1 || strings.Count(body, `id="cookie-consent"`) != 1 || strings.Count(body, `id="banner-dock"`) != 1 || strings.Count(body, `class="banner-dock"`) != 1 {
		t.Fatalf("page did not receive exactly one announcement and consent dock: %s", body)
	}
	for _, attribute := range []string{`data-update-available="`, `data-update-now="`, `data-update-later="`} {
		if !strings.Contains(body, attribute) {
			t.Errorf("banner dock is missing translated update label %s: %s", attribute, body)
		}
	}
	consent := strings.Index(body, `id="cookie-consent"`)
	consentEnd := strings.Index(body[consent:], `</section>`)
	if consentEnd < 0 {
		t.Fatalf("consent banner section did not close: %s", body)
	}
	consentEnd += consent + len(`</section>`)
	dockClose := strings.Index(body[consentEnd:], `</div>`)
	if consent < positions[3] || dockClose < 0 {
		t.Fatalf("consent banner is not inside the banner dock: %s", body)
	}
	dockClose += consentEnd
	if dockClose < consentEnd {
		t.Fatalf("consent banner closes after the banner dock: %s", body)
	}
	csrf := ""
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "csrf_token" {
			csrf = cookie.Value
		}
	}
	if len(csrf) < 100 || !strings.Contains(body, `name="csrf_token" value="`+csrf+`"`) || !app.validSignedCSRF(request.Context(), csrf) {
		t.Fatalf("banner forms do not share the response CSRF cookie: cookie length=%d", len(csrf))
	}
}

func TestPageChromeMiddlewareKeepsConsentOffAdminAndPreferences(t *testing.T) {
	app := &App{Config: config.Default()}
	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head></head><body><a href="#main-content">Skip</a><a href="#navigation">Skip navigation</a><main><h1>Page</h1></main></body></html>`))
	})
	for _, path := range []string{"/server/administration/settings", "/server/preferences", "/server/preferences/sync"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Accept", "text/html")
		response := httptest.NewRecorder()
		app.pageChromeMiddleware(page).ServeHTTP(response, request)
		if strings.Contains(response.Body.String(), `id="cookie-consent"`) {
			t.Errorf("consent banner appeared on %s", path)
		}
		if !strings.Contains(response.Body.String(), `id="banner-dock"`) || !strings.Contains(response.Body.String(), `class="banner-dock"`) {
			t.Errorf("banner dock was absent on %s", path)
		}
	}
}

func TestPageChromeMiddlewareRendersEscapedNoJavaScriptFlash(t *testing.T) {
	app := &App{Config: config.Default()}
	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head></head><body><main><h1>Settings</h1><p class="alert alert-info">Unrelated information</p></main></body></html>`))
	})
	request := httptest.NewRequest(http.MethodGet, "/server/preferences?status=Saved+%3Cscript%3E", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	app.pageChromeMiddleware(page).ServeHTTP(response, request)
	body := response.Body.String()
	if !strings.Contains(body, `<div class="alert alert-success" role="status">Saved &lt;script&gt;</div>`) {
		t.Fatalf("server-rendered flash was absent or not escaped: %s", body)
	}
	if !strings.Contains(body, `href="/static/css/runtime.css?v=`) || strings.Contains(body, "<script>Saved") {
		t.Fatalf("flash response is missing page chrome or contains executable markup: %s", body)
	}
}

func TestPageChromeMiddlewareThemesPlainHTMLServiceErrors(t *testing.T) {
	app := &App{Config: config.Default()}
	page := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal detail that must not be shown", http.StatusServiceUnavailable)
	})
	request := httptest.NewRequest(http.MethodGet, "/server/unavailable", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	app.pageChromeMiddleware(page).ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("service error status = %d, want 503", response.Code)
	}
	for _, marker := range []string{`class="theme-dark"`, `class="site-header"`, `class="site-main"`, `class="site-footer"`, `href="/static/css/runtime.css?v=`, "Service Unavailable"} {
		if !strings.Contains(body, marker) {
			t.Errorf("themed service error omitted %q: %s", marker, body)
		}
	}
	if strings.Contains(body, "internal detail") {
		t.Fatalf("service error exposed internal response text: %s", body)
	}
}

func TestPageChromeMiddlewarePreservesExistingChromeAndNonHTML(t *testing.T) {
	app := &App{Config: config.Default()}
	markup := `<!doctype html><html><head><link rel="stylesheet" href="/static/css/runtime.css?v=test"></head><body><div id="toast-container"></div></body></html>`
	page := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "plain") {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("plain"))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(markup))
	})
	handler := app.pageChromeMiddleware(page)
	request := httptest.NewRequest(http.MethodGet, "/server/page", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if strings.Count(response.Body.String(), `id="toast-container"`) != 1 || strings.Count(response.Body.String(), "/static/css/runtime.css") != 1 {
		t.Fatalf("existing page chrome was duplicated: %s", response.Body.String())
	}
	plainRequest := httptest.NewRequest(http.MethodGet, "/server/plain", nil)
	plainRequest.Header.Set("Accept", "text/html")
	plainResponse := httptest.NewRecorder()
	handler.ServeHTTP(plainResponse, plainRequest)
	if plainResponse.Body.String() != "plain" || strings.Contains(plainResponse.Body.String(), "toast-container") {
		t.Fatalf("non-HTML response was changed: %q", plainResponse.Body.String())
	}
}

func TestPageChromeMiddlewareBoundsBufferedResponses(t *testing.T) {
	app := &App{Config: config.Default()}
	content := `<!doctype html><html><head></head><body>` + strings.Repeat("x", maxBufferedPageResponseBytes+1)
	page := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(content))
	})
	request := httptest.NewRequest(http.MethodGet, "/server/large", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	app.pageChromeMiddleware(page).ServeHTTP(response, request)
	if response.Body.String() != content {
		t.Fatalf("oversized response was altered or truncated: got %d bytes, want %d", response.Body.Len(), len(content))
	}
}
