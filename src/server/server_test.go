package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	articleservice "github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestPublicGroupPageHidesPrivateGroups(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	for _, group := range []store.Group{
		{Name: "comp.public", Description: "Public group", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"},
		{Name: "comp.private", Description: "Private group", Visibility: "private", Posting: "open", NonMemberPolicy: "accept"},
	} {
		if err := database.CreateGroup(context.Background(), group); err != nil {
			t.Fatal(err)
		}
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request := negotiatedTestRequest(http.MethodGet, "/groups", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET /groups returned %d", response.Code)
	}
	if !strings.Contains(response.Body.String(), "comp.public") || strings.Contains(response.Body.String(), "comp.private") {
		t.Fatalf("public group page leaked or omitted a group: %s", response.Body.String())
	}
	home := httptest.NewRecorder()
	app.Handler().ServeHTTP(home, negotiatedTestRequest(http.MethodGet, "/", nil))
	for _, expected := range []string{"<main id=\"main-content\" class=\"site-main page-home\">", `<header class="page-header page-header--hero text-center stack">`, "<h1 class=\"page-title\">usenexus</h1>", "Bridge Usenet and mailing-list workflows.", `<section class="stack" id="homepage-section-groups"`, `id="homepage-item-groups-636f6d702e7075626c6963"`, "Browse public groups at /groups.", "comp.public"} {
		if !strings.Contains(home.Body.String(), expected) {
			t.Errorf("homepage is missing %q: %s", expected, home.Body.String())
		}
	}
	if strings.Contains(home.Body.String(), "comp.private") {
		t.Fatal("homepage exposed a private group")
	}
	if strings.Contains(home.Body.String(), `<section class="section-card stack" id="homepage-section-groups"`) {
		t.Fatal("homepage wrapped its declared group section in a generic card")
	}
	if strings.Count(home.Body.String(), `<h1 `) != 1 || strings.Count(home.Body.String(), `aria-current="page"`) != 2 {
		t.Fatalf("homepage heading or active navigation structure is invalid: %s", home.Body.String())
	}
	groups := httptest.NewRecorder()
	app.Handler().ServeHTTP(groups, negotiatedTestRequest(http.MethodGet, "/groups", nil))
	if strings.Contains(groups.Body.String(), `<a class="nav-link" href="/" aria-current="page">`) || strings.Count(groups.Body.String(), `href="/groups" aria-current="page"`) != 2 {
		t.Fatalf("group page active navigation is invalid: %s", groups.Body.String())
	}
}

func TestUnavailableCustomDomainUsesPublicPageShell(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, store.User{Username: "domain-owner", Email: "domain-owner@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	owner, err := database.UserByUsername(ctx, "domain-owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateCustomDomain(ctx, store.CustomDomain{OwnerType: "user", OwnerID: owner.ID, Domain: "pending.example.test", VerificationToken: "verification-token"}, "user", owner.ID); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.FQDN = "usenexus.example.test"
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request := httptest.NewRequest(http.MethodGet, "http://pending.example.test/", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET pending custom domain returned %d, want 503", response.Code)
	}
	for _, marker := range []string{`class="site-header"`, `class="site-main page-home"`, `class="site-footer"`, "Domain is pending", "pending.example.test is not currently available."} {
		if !strings.Contains(body, marker) {
			t.Errorf("custom-domain 503 page missing %q", marker)
		}
	}
}

func TestNewRecoveryKeysUseRequiredFormatAndUniqueHashes(t *testing.T) {
	keys, hashes, err := newRecoveryKeys()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 10 || len(hashes) != 10 {
		t.Fatalf("newRecoveryKeys returned %d keys and %d hashes, want 10 each", len(keys), len(hashes))
	}
	pattern := regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}$`)
	seen := make(map[string]struct{}, len(keys))
	for i, key := range keys {
		if !pattern.MatchString(key) {
			t.Errorf("recovery key %q does not match required format", key)
		}
		if _, exists := seen[key]; exists {
			t.Errorf("duplicate recovery key %q", key)
		}
		seen[key] = struct{}{}
		if hashes[i] != articleservice.HashToken(strings.ToUpper(key)) {
			t.Errorf("recovery key %q hash does not use case-insensitive SHA-256 token hashing", key)
		}
	}
}

func TestAdminLoginDashboardAndLogout(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	passwordHash, err := articleservice.HashPassword("CorrectHorseBattery9")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreatePrimaryAdmin(ctx, store.Admin{Username: "steward", Email: "admin@example.test", PasswordHash: passwordHash}); err != nil {
		t.Fatal(err)
	}
	if err := database.SaveSchedulerTask(ctx, store.SchedulerTask{ID: "healthcheck_self", Name: "Health check", TaskType: "local", Enabled: true, Schedule: "@every 5m", NextRun: time.Now().Add(time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))

	loginPage := httptest.NewRecorder()
	app.Handler().ServeHTTP(loginPage, negotiatedTestRequest(http.MethodGet, "/server/auth/login?admin=1", nil))
	if strings.Contains(loginPage.Body.String(), `Return to usenexus`) {
		t.Fatal("login card contains a public-site link outside the shared chrome")
	}
	csrfCookie := findCookie(t, loginPage.Result().Cookies(), csrfCookieName)
	csrfMatches := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindAllStringSubmatch(loginPage.Body.String(), -1)
	if len(csrfMatches) == 0 || csrfCookie.Value != csrfMatches[len(csrfMatches)-1][1] {
		t.Fatal("login form CSRF token does not match its cookie")
	}
	csrf := csrfMatches[len(csrfMatches)-1][1]
	badForm := url.Values{"csrf_token": {csrf}, "username": {"steward"}, "password": {"wrong"}}
	badLogin := negotiatedTestRequest(http.MethodPost, "/server/auth/login?admin=1", strings.NewReader(badForm.Encode()))
	badLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badLogin.AddCookie(csrfCookie)
	badResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(badResponse, badLogin)
	if badResponse.Code != http.StatusUnauthorized {
		t.Fatalf("invalid login returned %d", badResponse.Code)
	}
	form := url.Values{"csrf_token": {csrf}, "username": {"steward"}, "password": {"CorrectHorseBattery9"}}
	login := negotiatedTestRequest(http.MethodPost, "/server/auth/login?admin=1", strings.NewReader(form.Encode()))
	login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	login.AddCookie(csrfCookie)
	loginResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(loginResponse, login)
	if loginResponse.Code != http.StatusSeeOther {
		t.Fatalf("valid login returned %d: %s", loginResponse.Code, loginResponse.Body.String())
	}
	sessionCookie := findCookie(t, loginResponse.Result().Cookies(), "admin_session")
	csrfCookie = findCookie(t, loginResponse.Result().Cookies(), csrfCookieName)
	dashboard := httptest.NewRecorder()
	dashboardRequest := negotiatedTestRequest(http.MethodGet, "/server/administration", nil)
	dashboardRequest.AddCookie(sessionCookie)
	dashboardRequest.AddCookie(csrfCookie)
	app.Handler().ServeHTTP(dashboard, dashboardRequest)
	if dashboard.Code != http.StatusOK || !strings.Contains(dashboard.Body.String(), "Server administration") {
		t.Fatalf("admin dashboard returned %d: %s", dashboard.Code, dashboard.Body.String())
	}
	for _, expected := range []string{"/server/administration/scheduler", "NNTPS:", "Server status", "HTTP requests in the last 24 hours", "HTTP 5xx responses in the last 24 hours", "Scheduled tasks", "Health Check"} {
		if !strings.Contains(dashboard.Body.String(), expected) {
			t.Fatalf("admin dashboard is missing %q", expected)
		}
	}
	if strings.Contains(dashboard.Body.String(), `href="/metrics"`) {
		t.Fatal("admin dashboard advertises the internal metrics endpoint")
	}
	adminInfoRequest := negotiatedTestRequest(http.MethodGet, "/server/administration/info", nil)
	adminInfoRequest.AddCookie(sessionCookie)
	adminInfoRequest.AddCookie(csrfCookie)
	adminInfo := httptest.NewRecorder()
	app.Handler().ServeHTTP(adminInfo, adminInfoRequest)
	logoutTokens := regexp.MustCompile(`action="/server/auth/logout"><input type="hidden" name="csrf_token" value="([^"]+)"`).FindStringSubmatch(adminInfo.Body.String())
	if adminInfo.Code != http.StatusOK || len(logoutTokens) != 2 || logoutTokens[1] != csrfCookie.Value {
		t.Fatalf("admin info page did not render the session CSRF token: status=%d body=%s", adminInfo.Code, adminInfo.Body.String())
	}
	getLogout := httptest.NewRecorder()
	app.Handler().ServeHTTP(getLogout, negotiatedTestRequest(http.MethodGet, "/server/auth/logout", nil))
	if getLogout.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET logout returned %d, want %d", getLogout.Code, http.StatusMethodNotAllowed)
	}
	logoutForm := url.Values{"csrf_token": {csrfCookie.Value}}
	logout := negotiatedTestRequest(http.MethodPost, "/server/auth/logout", strings.NewReader(logoutForm.Encode()))
	logout.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	logout.AddCookie(sessionCookie)
	logout.AddCookie(csrfCookie)
	logoutResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(logoutResponse, logout)
	if logoutResponse.Code != http.StatusSeeOther {
		t.Fatalf("logout returned %d: %s", logoutResponse.Code, logoutResponse.Body.String())
	}
	if logoutResponse.Header().Get("Clear-Site-Data") != `"cache", "storage"` {
		t.Fatalf("logout Clear-Site-Data = %q", logoutResponse.Header().Get("Clear-Site-Data"))
	}
}

func findCookie(t *testing.T, cookies []*http.Cookie, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("cookie %q not found", name)
	return nil
}

func TestHealthJSONChecksDatabase(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request := negotiatedTestRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"degraded"`) || !strings.Contains(response.Body.String(), `"geoip_country":"error"`) || !strings.Contains(response.Body.String(), `"geoip_city":"error"`) || !strings.Contains(response.Body.String(), `"geoip_asn":"error"`) {
		t.Fatalf("unexpected health response: %d %s", response.Code, response.Body.String())
	}
}

func TestHealthReportsInvalidOperatorTokenAsDegraded(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	cfg := config.Default()
	cfg.Server.OperatorTokenInvalid = true
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request := negotiatedTestRequest(http.MethodGet, "/api/v1/server/healthz", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"degraded"`) || !strings.Contains(response.Body.String(), `"server_token":"degraded"`) || !strings.Contains(response.Body.String(), `"degraded_reasons":["server_token_invalid"]`) {
		t.Fatalf("invalid operator token was not exposed as a degraded health condition: %d %s", response.Code, response.Body.String())
	}
}

func TestHealthFrontendNegotiatesHTMLTextAndJSON(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	cfg := config.Default()
	cfg.Healthz.Root.Enabled = true
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	for _, test := range []struct {
		path        string
		accept      string
		contentType string
		contains    string
	}{
		{path: "/server/healthz", accept: "text/html", contentType: "text/html", contains: "Component checks"},
		{path: "/server/healthz", accept: "text/plain", contentType: "text/plain", contains: "Component checks"},
		{path: "/healthz", accept: "text/plain", contentType: "text/plain", contains: "Component checks"},
		{path: "/api/healthz", accept: "application/json", contentType: "application/json", contains: `"project"`},
		{path: "/api/v1/server/healthz", accept: "application/json", contentType: "application/json", contains: `"project"`},
	} {
		request := negotiatedTestRequest(http.MethodGet, test.path, nil)
		request.Header.Set("Accept", test.accept)
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), test.contentType) || !strings.Contains(response.Body.String(), test.contains) {
			t.Errorf("GET %s Accept %q: got %d %q %s", test.path, test.accept, response.Code, response.Header().Get("Content-Type"), response.Body.String())
		}
	}
}

func TestEmbeddedLocaleRoute(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	for _, path := range []string{"/locales/en.json", "/locales/ar.json"} {
		request := negotiatedTestRequest(http.MethodGet, path, nil)
		request.Header.Set("Accept", "application/json")
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "application/json") || !strings.Contains(response.Header().Get("Cache-Control"), "immutable") || !json.Valid(response.Body.Bytes()) {
			t.Errorf("GET %s returned %d %q: %s", path, response.Code, response.Header().Get("Content-Type"), response.Body.String())
		}
	}
	request := negotiatedTestRequest(http.MethodGet, "/locales/unsupported.json", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Errorf("unsupported locale returned HTTP %d", response.Code)
	}
}

func TestHealthRegistryAggregationFilteringAndStableOrder(t *testing.T) {
	registry := newHealthRegistry()
	registry.register("database", true, func(context.Context) string { return "ok" })
	registry.register("disk", true, func(context.Context) string { return "ok" })
	registry.register("blocklist_ads", false, func(context.Context) string { return "degraded" })
	registry.register("geoip_country", false, func(context.Context) string { return "error" })
	registry.refresh(context.Background())
	checks, status := registry.snapshot(map[string]bool{"geoip_country": false})
	if status != "degraded" {
		t.Fatalf("unexpected status with optional degraded data: %q", status)
	}
	if _, exists := checks["geoip_country"]; exists {
		t.Fatal("disabled dataset check was emitted")
	}
	encoded, err := json.Marshal(registry.ordered(checks))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"database":"ok","disk":"ok","blocklist_ads":"degraded"}`
	if string(encoded) != want {
		t.Fatalf("health checks are not in stable order: got %s want %s", encoded, want)
	}
	critical := newHealthRegistry()
	critical.register("database", true, func(context.Context) string { return "error" })
	critical.refresh(context.Background())
	_, status = critical.snapshot(nil)
	if status != "unhealthy" {
		t.Fatalf("critical error must make health unhealthy, got %q", status)
	}
}

func TestMetricsRequestStatsTracksLifetimeAndRecentRequests(t *testing.T) {
	now := time.Now().UTC()
	metrics := &metricsState{requestBuckets: map[int64]int64{
		now.Truncate(time.Minute).Unix():                      4,
		now.Add(-23 * time.Hour).Truncate(time.Minute).Unix(): 3,
		now.Add(-25 * time.Hour).Truncate(time.Minute).Unix(): 9,
	}, errorBuckets: map[int64]int64{
		now.Truncate(time.Minute).Unix():                      2,
		now.Add(-23 * time.Hour).Truncate(time.Minute).Unix(): 1,
		now.Add(-25 * time.Hour).Truncate(time.Minute).Unix(): 7,
	}}
	metrics.requestTotal.Store(16)
	metrics.activeConnections.Store(2)
	total, lastDay, active := metrics.requestStats(now)
	if total != 16 || lastDay != 7 || active != 2 {
		t.Fatalf("unexpected request statistics: total=%d 24h=%d active=%d", total, lastDay, active)
	}
	if errors := metrics.requestErrorStats(now); errors != 3 {
		t.Fatalf("unexpected 24-hour server error count: got %d want 3", errors)
	}
}

func TestTrackedListenerCountsLiveConnections(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close tracked listener test listener: %v", err)
		}
	})
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	tracked := app.TrackListener(listener)
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := client.Close(); err != nil {
			t.Errorf("close tracked listener client: %v", err)
		}
	})
	connection, err := tracked.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if active := app.metricsState.activeConnections.Load(); active != 1 {
		t.Fatalf("active connections = %d, want 1", active)
	}
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	_ = connection.Close()
	if active := app.metricsState.activeConnections.Load(); active != 0 {
		t.Fatalf("active connections after close = %d, want 0", active)
	}
}

func TestMetricsRequireHeaderTokenAndExcludePrivateGroups(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	for _, group := range []store.Group{
		{Name: "comp.public", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"},
		{Name: "comp.private", Visibility: "private", Posting: "open", NonMemberPolicy: "accept"},
	} {
		if err := database.CreateGroup(context.Background(), group); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Default()
	cfg.Server.Metrics.Auth.Tokens["prometheus"] = "mtr_test_token_for_metrics"
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.RecordPeerConnection(2)
	app.RecordPeerArticle("in")
	app.RecordPeerArticle("out")
	request := negotiatedTestRequest(http.MethodGet, "/metrics", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated metrics request returned %d", response.Code)
	}
	queryToken := negotiatedTestRequest(http.MethodGet, "/metrics?token=mtr_test_token_for_metrics", nil)
	queryResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(queryResponse, queryToken)
	if queryResponse.Code != http.StatusUnauthorized {
		t.Fatalf("query-string metrics token returned %d", queryResponse.Code)
	}
	request = negotiatedTestRequest(http.MethodGet, "/metrics", nil)
	request.Header.Set("Authorization", "Bearer wrong-token")
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid metrics token returned %d", response.Code)
	}
	request = negotiatedTestRequest(http.MethodGet, "/metrics", nil)
	request.Header.Set("Authorization", "Bearer mtr_test_token_for_metrics")
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "usenexus_groups_total 1") || !strings.Contains(response.Body.String(), "usenexus_subscriptions_total 0") || !strings.Contains(response.Body.String(), "usenexus_delivery_queue_depth 0") || !strings.Contains(response.Body.String(), "usenexus_peer_connections 2") || !strings.Contains(response.Body.String(), `usenexus_peer_articles_total{direction="in"} 1`) || !strings.Contains(response.Body.String(), `usenexus_peer_articles_total{direction="out"} 1`) || !strings.Contains(response.Body.String(), "usenexus_peer_delivery_queue_depth 0") || !strings.Contains(response.Body.String(), "usenexus_system_cpu_usage_percent") || !strings.Contains(response.Body.String(), "usenexus_system_memory_usage_percent") || !strings.Contains(response.Body.String(), "usenexus_system_disk_usage_percent") || !strings.Contains(response.Body.String(), "usenexus_go_goroutines") || !strings.Contains(response.Body.String(), "usenexus_go_mem_alloc_bytes") || strings.Contains(response.Body.String(), "usenexus_groups_total 2") {
		t.Fatalf("public metrics include private groups: %d %s", response.Code, response.Body.String())
	}
}

func TestDatabaseMetricsObserveQueriesThroughTheSQLDriver(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	cfg := config.Default()
	cfg.Server.Metrics.Auth.Tokens["prometheus"] = "metrics-database-token"
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	var users int
	if err := database.Read(context.Background(), store.UsersOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&users)
	}); err != nil {
		t.Fatal(err)
	}
	request := negotiatedTestRequest(http.MethodGet, "/server/metrics", nil)
	request.Header.Set("Authorization", "Bearer metrics-database-token")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `usenexus_db_queries_total{operation="select",table="users"}`) || !strings.Contains(response.Body.String(), "usenexus_db_query_duration_seconds") {
		t.Fatalf("database metrics were not exported: %d %s", response.Code, response.Body.String())
	}
}

func TestMetricsUnauthenticatedOverrideIsOptIn(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	cfg := config.Default()
	cfg.Server.Metrics.Auth.AllowUnauthenticated = true
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, negotiatedTestRequest(http.MethodGet, "/metrics", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("explicit unauthenticated override returned %d: %s", response.Code, response.Body.String())
	}
}

func TestMetricsServicesUseSeparateTokensAndReturnTheirFormats(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	cfg := config.Default()
	cfg.Server.Metrics.Auth.Tokens["prometheus"] = "metrics-prom-token"
	cfg.Server.Metrics.Auth.Tokens["grafana"] = "metrics-grafana-token"
	cfg.Server.Metrics.Auth.Tokens["loki"] = "metrics-loki-token"
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.Logger.Info("metrics service test token=hidden-value")

	for _, path := range []string{"/server/metrics", "/server/metrics/prometheus", "/api/v1/server/metrics", "/api/v1/server/metrics/prometheus", "/api/metrics", "/metrics/prometheus"} {
		request := negotiatedTestRequest(http.MethodGet, path, nil)
		request.Header.Set("Authorization", "Bearer metrics-prom-token")
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "usenexus_app_info") {
			t.Fatalf("Prometheus route %s returned %d: %s", path, response.Code, response.Body.String())
		}
	}

	wrongServiceToken := negotiatedTestRequest(http.MethodGet, "/server/metrics/grafana", nil)
	wrongServiceToken.Header.Set("Authorization", "Bearer metrics-prom-token")
	wrongServiceResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(wrongServiceResponse, wrongServiceToken)
	if wrongServiceResponse.Code != http.StatusUnauthorized {
		t.Fatalf("Grafana accepted Prometheus token: %d", wrongServiceResponse.Code)
	}

	grafanaRequest := negotiatedTestRequest(http.MethodGet, "/server/metrics/grafana", nil)
	grafanaRequest.Header.Set("Authorization", "Bearer metrics-grafana-token")
	grafanaResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(grafanaResponse, grafanaRequest)
	var dashboard map[string]any
	if grafanaResponse.Code != http.StatusOK || json.Unmarshal(grafanaResponse.Body.Bytes(), &dashboard) != nil || dashboard["kind"] != "Dashboard" || dashboard["apiVersion"] != "dashboard.grafana.app/v2" {
		t.Fatalf("Grafana dashboard response = %d %s", grafanaResponse.Code, grafanaResponse.Body.String())
	}
	dashboardSpec, ok := dashboard["spec"].(map[string]any)
	if !ok || dashboardSpec["title"] != "usenexus" || len(dashboardSpec["elements"].(map[string]any)) < 5 || len(dashboardSpec["variables"].([]any)) == 0 {
		t.Fatalf("Grafana dashboard is missing V2 resources: %s", grafanaResponse.Body.String())
	}

	lokiRequest := negotiatedTestRequest(http.MethodGet, "/server/metrics/loki", nil)
	lokiRequest.Header.Set("Authorization", "Bearer metrics-loki-token")
	lokiResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(lokiResponse, lokiRequest)
	var lokiStatus map[string]any
	if lokiResponse.Code != http.StatusOK || json.Unmarshal(lokiResponse.Body.Bytes(), &lokiStatus) != nil || len(lokiStatus) != 5 || lokiStatus["enabled"] != false || lokiStatus["state"] != "disabled" || lokiStatus["queue_depth"] != float64(0) || lokiStatus["last_success_at"] != nil || lokiStatus["last_failure_code"] != nil || strings.Contains(lokiResponse.Body.String(), "hidden-value") || strings.Contains(lokiResponse.Body.String(), "streams") {
		t.Fatalf("Loki response was missing or exposed a secret: %d %s", lokiResponse.Code, lokiResponse.Body.String())
	}
	app.SetLokiStatusProvider(func() map[string]any {
		return map[string]any{"enabled": true, "state": "sending", "queue_depth": 3, "last_success_at": "2026-12-02T12:00:00Z", "last_failure_code": "http_5xx"}
	})
	lokiRequest = negotiatedTestRequest(http.MethodGet, "/server/metrics/loki", nil)
	lokiRequest.Header.Set("Authorization", "Bearer metrics-loki-token")
	lokiResponse = httptest.NewRecorder()
	app.Handler().ServeHTTP(lokiResponse, lokiRequest)
	if lokiResponse.Code != http.StatusOK || json.Unmarshal(lokiResponse.Body.Bytes(), &lokiStatus) != nil || lokiStatus["enabled"] != true || lokiStatus["state"] != "sending" || lokiStatus["queue_depth"] != float64(3) {
		t.Fatalf("Loki response did not use delivery status: %d %s", lokiResponse.Code, lokiResponse.Body.String())
	}
	app.SetRemoteLogDroppedProvider(func() uint64 { return 7 })
	request := negotiatedTestRequest(http.MethodGet, "/server/metrics/prometheus", nil)
	request.Header.Set("Authorization", "Bearer metrics-prom-token")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "usenexus_remote_log_dropped_events_total 7") {
		t.Fatalf("remote dropped-event metric missing: %d %s", response.Code, response.Body.String())
	}
}

func TestMetricsRootAliasCanBeDisabled(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	cfg := config.Default()
	cfg.Server.Metrics.Root.Enabled = false
	cfg.Server.Metrics.Auth.Tokens["prometheus"] = "mtr_test_token_for_metrics"
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request := negotiatedTestRequest(http.MethodGet, "/metrics", nil)
	request.Header.Set("Authorization", "Bearer mtr_test_token_for_metrics")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("disabled metrics root alias returned %d", response.Code)
	}
	request = negotiatedTestRequest(http.MethodGet, "/server/metrics", nil)
	request.Header.Set("Authorization", "Bearer mtr_test_token_for_metrics")
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("disabled root alias disabled internal metrics: %d", response.Code)
	}
}

func TestGraphQLReadsOnlyPublicGroups(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	for _, group := range []store.Group{
		{Name: "comp.public", Description: "Public group", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"},
		{Name: "comp.private", Description: "Private group", Visibility: "private", Posting: "open", NonMemberPolicy: "accept"},
	} {
		if err := database.CreateGroup(context.Background(), group); err != nil {
			t.Fatal(err)
		}
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/graphql", strings.NewReader(`{"query":"{ groups { name } }"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "comp.public") || strings.Contains(response.Body.String(), "comp.private") {
		t.Fatalf("unexpected GraphQL response: %d %s", response.Code, response.Body.String())
	}
	getURL := "/api/v1/server/graphql?query=" + url.QueryEscape("{ groups { name } }")
	getResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(getResponse, negotiatedTestRequest(http.MethodGet, getURL, nil))
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), "comp.public") || strings.Contains(getResponse.Body.String(), "comp.private") {
		t.Fatalf("unexpected no-JavaScript GraphQL response: %d %s", getResponse.Code, getResponse.Body.String())
	}
}

func TestArticleArchiveAndJSONEndpoint(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.archive", Description: "Archive", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"}); err != nil {
		t.Fatal(err)
	}
	article := []byte("From: User <user@example.test>\r\nSubject: Archive test\r\nMessage-ID: <archive-1@example.test>\r\nNewsgroups: comp.archive\r\n\r\nArticle body\r\n")
	ingest := articleservice.ArticleService{Store: database, SpoolDir: filepath.Join(t.TempDir(), "spool")}
	if _, err := ingest.Ingest(ctx, article, "nntp"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.PublicArticle(ctx, "<archive-1@example.test>"); err != nil {
		t.Fatalf("stored article is not publicly available: %v", err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	pageRequest := negotiatedTestRequest(http.MethodGet, "/articles/%3Carchive-1%40example.test%3E", nil)
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "Article body") || !strings.Contains(pageResponse.Body.String(), "user at example.test") || strings.Contains(pageResponse.Body.String(), "user@example.test") {
		t.Fatalf("unexpected article page: %d %s", pageResponse.Code, pageResponse.Body.String())
	}
	archiveRequest := negotiatedTestRequest(http.MethodGet, "/groups/comp.archive/articles", nil)
	archiveResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(archiveResponse, archiveRequest)
	if archiveResponse.Code != http.StatusOK || !strings.Contains(archiveResponse.Body.String(), `href="/articles/%3Carchive-1@example.test%3E"`) || !strings.Contains(archiveResponse.Body.String(), "user at example.test") || strings.Contains(archiveResponse.Body.String(), "user@example.test") {
		t.Fatalf("unexpected article list page: %d %s", archiveResponse.Code, archiveResponse.Body.String())
	}
	apiRequest := negotiatedTestRequest(http.MethodGet, "/api/v1/articles/%3Carchive-1%40example.test%3E", nil)
	apiResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || !strings.Contains(apiResponse.Body.String(), "archive-1@example.test") {
		t.Fatalf("unexpected article API response: %d %s", apiResponse.Code, apiResponse.Body.String())
	}
}

func TestHTTPRoutesAndSwaggerAssets(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.routes", Description: "Route test", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	routes := []struct {
		path string
		code int
	}{
		{path: "/", code: http.StatusOK},
		{path: "/groups", code: http.StatusOK},
		{path: "/groups/comp.routes", code: http.StatusOK},
		{path: "/groups/comp.routes/articles", code: http.StatusOK},
		{path: "/articles/%3Cmissing%40example.test%3E", code: http.StatusNotFound},
		{path: "/server/healthz", code: http.StatusOK},
		{path: "/metrics", code: http.StatusForbidden},
		{path: "/robots.txt", code: http.StatusOK},
		{path: "/sitemap.xml", code: http.StatusOK},
		{path: "/server/about", code: http.StatusOK},
		{path: "/server/help", code: http.StatusOK},
		{path: "/server/privacy", code: http.StatusOK},
		{path: "/server/terms", code: http.StatusOK},
		{path: "/server/docs/swagger", code: http.StatusOK},
		{path: "/server/docs/graphql", code: http.StatusOK},
		{path: "/server/administration/setup", code: http.StatusOK},
		{path: "/server/auth/login", code: http.StatusOK},
		{path: "/server/auth/totp", code: http.StatusNotFound},
		{path: "/server/auth/totp/qr", code: http.StatusNotFound},
		{path: "/server/administration/admin/profile/security", code: http.StatusSeeOther},
		{path: "/server/administration/admin/profile/security/totp/setup", code: http.StatusSeeOther},
		{path: "/server/administration", code: http.StatusSeeOther},
		{path: "/server/administration/", code: http.StatusSeeOther},
		{path: "/api/v1", code: http.StatusOK},
		{path: "/api/v1/", code: http.StatusMovedPermanently},
		{path: "/api/v1/server/healthz", code: http.StatusOK},
		{path: "/api/v1/server/healthz/", code: http.StatusMovedPermanently},
		{path: "/api/v1/server/privacy", code: http.StatusOK},
		{path: "/api/v1/server/terms", code: http.StatusOK},
		{path: "/api/v1/groups", code: http.StatusOK},
		{path: "/api/v1/groups/comp.routes", code: http.StatusOK},
		{path: "/api/v1/groups/comp.routes/articles", code: http.StatusOK},
		{path: "/api/v1/articles/%3Cmissing%40example.test%3E", code: http.StatusNotFound},
		{path: "/api/v1/server/swagger", code: http.StatusOK},
		{path: "/api/swagger", code: http.StatusOK},
		{path: "/api/v1/server/graphql?query=%7Bgroups%7Bname%7D%7D", code: http.StatusOK},
		{path: "/static/css/docs-swagger.css", code: http.StatusNotFound},
		{path: "/static/js/app.js", code: http.StatusOK},
		{path: "/static/vendor/swagger-ui/swagger-ui.css", code: http.StatusOK},
		{path: "/static/vendor/swagger-ui/LICENSE", code: http.StatusNotFound},
		{path: "/unknown-route", code: http.StatusNotFound},
	}
	for _, route := range routes {
		t.Run(route.path, func(t *testing.T) {
			request := negotiatedTestRequest(http.MethodGet, route.path, nil)
			response := httptest.NewRecorder()
			app.Handler().ServeHTTP(response, request)
			if response.Code != route.code {
				t.Fatalf("GET %s returned %d, want %d: %s", route.path, response.Code, route.code, response.Body.String())
			}
		})
	}
	about := httptest.NewRecorder()
	app.Handler().ServeHTTP(about, negotiatedTestRequest(http.MethodGet, "/server/about", nil))
	if !strings.Contains(about.Body.String(), `<a href="https://db-ip.com/">IP Geolocation by DB-IP</a>`) {
		t.Fatalf("about page is missing mandatory DB-IP attribution: %s", about.Body.String())
	}

	canonical := httptest.NewRecorder()
	app.Handler().ServeHTTP(canonical, negotiatedTestRequest(http.MethodGet, "/api/v1/server/swagger", nil))
	alias := httptest.NewRecorder()
	app.Handler().ServeHTTP(alias, negotiatedTestRequest(http.MethodGet, "/api/swagger", nil))
	if canonical.Code != alias.Code || canonical.Body.String() != alias.Body.String() {
		t.Fatalf("Swagger alias response differs from canonical response: %d vs %d", canonical.Code, alias.Code)
	}
	rootResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(rootResponse, negotiatedTestRequest(http.MethodGet, "/api/v1", nil))
	rootSlashResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(rootSlashResponse, negotiatedTestRequest(http.MethodGet, "/api/v1/", nil))
	if rootResponse.Code != http.StatusOK || rootSlashResponse.Code != http.StatusMovedPermanently || rootSlashResponse.Header().Get("Location") != "/api/v1" {
		t.Fatalf("API root slash did not redirect to the canonical route: root=%d slash=%d location=%q", rootResponse.Code, rootSlashResponse.Code, rootSlashResponse.Header().Get("Location"))
	}
	create := httptest.NewRecorder()
	app.Handler().ServeHTTP(create, negotiatedTestRequest(http.MethodPost, "/api/v1/groups", strings.NewReader(`{}`)))
	if create.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated group creation returned %d", create.Code)
	}
}

func TestGroupDetailPrivacyAndMutationAuthentication(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	for _, group := range []store.Group{
		{Name: "comp.visible", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"},
		{Name: "comp.hidden", Visibility: "private", Posting: "open", NonMemberPolicy: "accept"},
	} {
		if err := database.CreateGroup(context.Background(), group); err != nil {
			t.Fatal(err)
		}
	}
	messageID := "<private-article@example.test>"
	bodyPath := filepath.Join(t.TempDir(), "private-article.eml")
	if err := os.WriteFile(bodyPath, []byte("From: Reader <reader@example.test>\r\nSubject: Private article\r\nMessage-ID: "+messageID+"\r\n\r\nPrivate body\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := database.Write(context.Background(), store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO articles (message_id, subject, sender, body_path, headers, origin, state) VALUES (?, ?, ?, ?, ?, ?, ?)`), messageID, "Private article", "reader@example.test", bodyPath, "", "nntp", "active")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	group, err := database.GroupByName(context.Background(), "comp.hidden")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Write(context.Background(), store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind(`INSERT INTO group_articles (group_id, message_id, article_number) VALUES (?, ?, ?)`), group.ID, messageID, 1)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request := negotiatedTestRequest(http.MethodGet, "/api/v1/groups/comp.visible", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"ok":true`) {
		t.Fatalf("public group detail returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodGet, "/api/v1/groups/comp.hidden", nil)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), `"error":"NOT_FOUND"`) {
		t.Fatalf("private group detail returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodGet, "/api/v1/groups", nil)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "comp.hidden") {
		t.Fatalf("anonymous group list leaked private group: %d %s", response.Code, response.Body.String())
	}
	privateArticlePath := "/articles/" + url.PathEscape(messageID)
	request = negotiatedTestRequest(http.MethodGet, privateArticlePath, nil)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("anonymous private article request returned %d", response.Code)
	}
	for _, method := range []string{http.MethodPatch, http.MethodDelete} {
		request = negotiatedTestRequest(method, "/api/v1/groups/comp.visible", strings.NewReader(`{"description":"updated"}`))
		response = httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s returned %d: %s", method, response.Code, response.Body.String())
		}
	}
	passwordHash, err := articleservice.HashPassword("CorrectHorseBattery9")
	if err != nil {
		t.Fatal(err)
	}
	admin := store.Admin{Username: "group-admin", Email: "group-admin@example.test", PasswordHash: passwordHash}
	if err := database.CreateAdmin(context.Background(), admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(context.Background(), admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrfToken := "admin-session-token", "admin-csrf-token"
	if err := database.CreateSession(context.Background(), store.Session{TokenHash: articleservice.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: articleservice.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/groups", "/api/v1/groups", "/groups/comp.hidden", "/groups/comp.hidden/articles", "/api/v1/groups/comp.hidden", "/api/v1/groups/comp.hidden/articles", privateArticlePath} {
		request = negotiatedTestRequest(http.MethodGet, path, nil)
		request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
		response = httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("authenticated GET %s returned %d: %s", path, response.Code, response.Body.String())
		}
		if path == privateArticlePath && !strings.Contains(response.Body.String(), "Private body") {
			t.Fatalf("authenticated private article body missing from SSR page: %s", response.Body.String())
		}
		if path == "/groups" || path == "/api/v1/groups" {
			if !strings.Contains(response.Body.String(), "comp.hidden") {
				t.Fatalf("authenticated group list omitted private group at %s: %s", path, response.Body.String())
			}
		}
	}
	request = negotiatedTestRequest(http.MethodPost, "/api/v1/groups", strings.NewReader(`{"name":"comp.created","description":"Created group","visibility":"public","posting_policy":"open","id":"forged"}`))
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	request.Header.Set("X-CSRF-Token", csrfToken)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("group creation accepted an unknown ID field: %d %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPost, "/api/v1/groups", strings.NewReader(`{"name":"comp.created","description":"Created group","visibility":"public","posting_policy":"open"}`))
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	request.Header.Set("X-CSRF-Token", csrfToken)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"ok":true`) || !strings.Contains(response.Body.String(), `"id":"`) {
		t.Fatalf("authenticated group creation returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPatch, "/api/v1/groups/comp.visible", strings.NewReader(`{"name":"comp.renamed","visibility":"private","peering_enabled":false}`))
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	request.Header.Set("X-CSRF-Token", csrfToken)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Location") != "/api/v1/groups/comp.renamed" || !strings.Contains(response.Body.String(), `"name":"comp.renamed"`) || !strings.Contains(response.Body.String(), `"visibility":"private"`) || !strings.Contains(response.Body.String(), `"peering_enabled":false`) {
		t.Fatalf("authenticated group update returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodDelete, "/api/v1/groups/comp.renamed", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	request.Header.Set("X-CSRF-Token", csrfToken)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"ok":true`) {
		t.Fatalf("authenticated group deletion returned %d: %s", response.Code, response.Body.String())
	}
}

func TestUserPrivacySettingsSSRAndAPI(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, store.User{Username: "privacy-user", Email: "privacy@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "privacy-user")
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrfToken := "privacy-session-token", signedTestCSRF(t, database)
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: articleservice.HashToken(sessionToken), CSRFHash: articleservice.HashToken(csrfToken), UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	get := negotiatedTestRequest(http.MethodGet, "/users/settings/privacy", nil)
	get.AddCookie(&http.Cookie{Name: "user_session", Value: sessionToken})
	get.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	page := httptest.NewRecorder()
	app.Handler().ServeHTTP(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="visibility" value="public" checked="checked"`) || !strings.Contains(page.Body.String(), `name="show_activity" value="on" checked="checked"`) {
		t.Fatalf("privacy settings SSR page returned %d: %s", page.Code, page.Body.String())
	}
	form := url.Values{"csrf_token": {csrfToken}, "visibility": {"private"}, "show_email": {"on"}, "show_orgs": {"on"}}
	post := negotiatedTestRequest(http.MethodPost, "/users/settings/privacy", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: "user_session", Value: sessionToken})
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	updated := httptest.NewRecorder()
	app.Handler().ServeHTTP(updated, post)
	if updated.Code != http.StatusSeeOther {
		t.Fatalf("privacy settings form returned %d: %s", updated.Code, updated.Body.String())
	}
	for _, endpoint := range []struct {
		path  string
		patch string
		want  string
	}{{"/api/v1/users/settings/privacy", `{"visibility":"private","show_email":true}`, `"visibility":"private"`}, {"/api/v1/users/settings/appearance", `{"theme":"light","reduce_motion":true}`, `"theme":"light"`}} {
		apiRequest := negotiatedTestRequest(http.MethodGet, endpoint.path, nil)
		apiRequest.Header.Set("Authorization", "Bearer "+sessionToken)
		apiResponse := httptest.NewRecorder()
		app.Handler().ServeHTTP(apiResponse, apiRequest)
		if apiResponse.Code != http.StatusOK || !strings.Contains(apiResponse.Body.String(), `"ok":true`) {
			t.Fatalf("settings GET %s returned %d: %s", endpoint.path, apiResponse.Code, apiResponse.Body.String())
		}
		apiRequest = negotiatedTestRequest(http.MethodPatch, endpoint.path, strings.NewReader(endpoint.patch))
		apiRequest.Header.Set("Authorization", "Bearer "+sessionToken)
		apiRequest.Header.Set("Content-Type", "application/json")
		apiResponse = httptest.NewRecorder()
		app.Handler().ServeHTTP(apiResponse, apiRequest)
		if apiResponse.Code != http.StatusOK || !strings.Contains(apiResponse.Body.String(), endpoint.want) {
			t.Fatalf("settings PATCH %s returned %d: %s", endpoint.path, apiResponse.Code, apiResponse.Body.String())
		}
	}
	privateSSR := httptest.NewRecorder()
	app.Handler().ServeHTTP(privateSSR, negotiatedTestRequest(http.MethodGet, "/users/privacy-user", nil))
	privateAPI := httptest.NewRecorder()
	app.Handler().ServeHTTP(privateAPI, negotiatedTestRequest(http.MethodGet, "/api/v1/users/privacy-user", nil))
	if privateSSR.Code != http.StatusNotFound || privateAPI.Code != http.StatusNotFound {
		t.Fatalf("private profile visibility returned SSR/API statuses %d/%d", privateSSR.Code, privateAPI.Code)
	}
	selfProfile := negotiatedTestRequest(http.MethodGet, "/users/privacy-user", nil)
	selfProfile.AddCookie(&http.Cookie{Name: "user_session", Value: sessionToken})
	selfResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(selfResponse, selfProfile)
	if selfResponse.Code != http.StatusOK || !strings.Contains(selfResponse.Body.String(), "privacy@example.test") {
		t.Fatalf("owner could not view private profile: %d %s", selfResponse.Code, selfResponse.Body.String())
	}
	profileRequest := negotiatedTestRequest(http.MethodGet, "/api/v1/users", nil)
	profileRequest.Header.Set("Authorization", "Bearer "+sessionToken)
	profileResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(profileResponse, profileRequest)
	if profileResponse.Code != http.StatusOK || !strings.Contains(profileResponse.Body.String(), `"username":"privacy-user"`) || strings.Contains(profileResponse.Body.String(), `"password_hash"`) {
		t.Fatalf("current user profile API returned %d: %s", profileResponse.Code, profileResponse.Body.String())
	}
	profileRequest = negotiatedTestRequest(http.MethodPatch, "/api/v1/users", strings.NewReader(`{"display_name":"Updated Privacy User","bio":"New profile text"}`))
	profileRequest.Header.Set("Authorization", "Bearer "+sessionToken)
	profileRequest.Header.Set("Content-Type", "application/json")
	profileResponse = httptest.NewRecorder()
	app.Handler().ServeHTTP(profileResponse, profileRequest)
	if profileResponse.Code != http.StatusOK || !strings.Contains(profileResponse.Body.String(), `"display_name":"Updated Privacy User"`) {
		t.Fatalf("current user profile API PATCH returned %d: %s", profileResponse.Code, profileResponse.Body.String())
	}
	request := negotiatedTestRequest(http.MethodGet, "/api/v1/users/settings", nil)
	request.Header.Set("Authorization", "Bearer "+sessionToken)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"timezone":null`) || strings.Contains(response.Body.String(), `date_format`) || strings.Contains(response.Body.String(), `time_format`) {
		t.Fatalf("account settings API GET violated its field/default contract: %d %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPatch, "/api/v1/users/settings", strings.NewReader(`{"display_name":"Privacy User","bio":"News reader","website":"https://example.test","timezone":"America/New_York"}`))
	request.Header.Set("Authorization", "Bearer "+sessionToken)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"display_name":"Privacy User"`) || !strings.Contains(response.Body.String(), `"timezone":"America/New_York"`) {
		t.Fatalf("account settings API PATCH returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPatch, "/api/v1/users/settings", strings.NewReader(`{"timezone":null}`))
	request.Header.Set("Authorization", "Bearer "+sessionToken)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"timezone":null`) {
		t.Fatalf("account timezone reset returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPatch, "/api/v1/users/settings", strings.NewReader(`{"privacy":{"visibility":"private"}}`))
	request.Header.Set("Authorization", "Bearer "+sessionToken)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("account settings API accepted an out-of-contract field: %d %s", response.Code, response.Body.String())
	}
	profile := httptest.NewRecorder()
	app.Handler().ServeHTTP(profile, negotiatedTestRequest(http.MethodGet, "/api/v1/users/privacy-user", nil))
	if profile.Code != http.StatusNotFound {
		t.Fatalf("private profile became public through account settings: %d %s", profile.Code, profile.Body.String())
	}
	for _, path := range []string{"/users/settings", "/users/settings/notifications", "/users/settings/appearance"} {
		request = negotiatedTestRequest(http.MethodGet, path, nil)
		request.AddCookie(&http.Cookie{Name: "user_session", Value: sessionToken})
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
		response = httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "<form") {
			t.Fatalf("SSR settings page %s returned %d: %s", path, response.Code, response.Body.String())
		}
	}
}

func TestOrganizationAPIVisibilityAndMembership(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	for _, user := range []store.User{{Username: "team-owner", Email: "team-owner@example.test", PasswordHash: "hash", Verified: true}, {Username: "team-member", Email: "team-member@example.test", PasswordHash: "hash", Verified: true}} {
		if err := database.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
	}
	owner, err := database.UserByUsername(ctx, "team-owner")
	if err != nil {
		t.Fatal(err)
	}
	member, err := database.UserByUsername(ctx, "team-member")
	if err != nil {
		t.Fatal(err)
	}
	token := "organization-api-session"
	csrf := signedTestCSRF(t, database)
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: articleservice.HashToken(token), CSRFHash: articleservice.HashToken(csrf), UserID: owner.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	memberToken := "organization-member-session"
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: articleservice.HashToken(memberToken), CSRFHash: articleservice.HashToken("member-csrf"), UserID: member.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/orgs", strings.NewReader(`{"slug":"news-team","name":"News Team","description":"A community team"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"your_role":"owner"`) {
		t.Fatalf("organization create API returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPost, "/api/v1/orgs/news-team/members", strings.NewReader(`{"username":"team-member","role":"member"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("organization member add API returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodGet, "/api/v1/orgs/news-team/members", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"username":"team-member"`) {
		t.Fatalf("organization member list API returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodGet, "/api/v1/orgs/news-team/members/"+member.ID, nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"username":"team-member"`) {
		t.Fatalf("organization member detail API returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPatch, "/api/v1/orgs/news-team/settings", strings.NewReader(`{"visibility":"private"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("organization settings API returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPatch, "/api/v1/orgs/news-team", strings.NewReader(`{"description":"Updated through canonical profile route"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"description":"Updated through canonical profile route"`) {
		t.Fatalf("organization profile PATCH returned %d: %s", response.Code, response.Body.String())
	}
	private := httptest.NewRecorder()
	app.Handler().ServeHTTP(private, negotiatedTestRequest(http.MethodGet, "/api/v1/orgs/news-team", nil))
	if private.Code != http.StatusNotFound {
		t.Fatalf("private organization visible publicly: %d %s", private.Code, private.Body.String())
	}
	memberRequest := negotiatedTestRequest(http.MethodGet, "/api/v1/orgs/news-team", nil)
	memberRequest.Header.Set("Authorization", "Bearer "+memberToken)
	private = httptest.NewRecorder()
	app.Handler().ServeHTTP(private, memberRequest)
	if private.Code != http.StatusOK || !strings.Contains(private.Body.String(), `"your_role":"member"`) {
		t.Fatalf("private organization member access returned %d: %s", private.Code, private.Body.String())
	}
	request = negotiatedTestRequest(http.MethodGet, "/api/v1/orgs/news-team/email", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"email":""`) || strings.Contains(response.Body.String(), `"notify_security"`) {
		t.Fatalf("organization email API returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodGet, "/api/v1/orgs/news-team/email/preferences", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"notify_new_member":true`) {
		t.Fatalf("organization notification preferences API returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPut, "/api/v1/orgs/news-team/email/preferences", strings.NewReader(`{"use_owner_email":true,"notify_new_member":false,"notify_member_leave":true,"notify_role_change":true,"notify_token_activity":true,"notify_activity_summary":false,"notify_billing":true}`))
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"notify_new_member":false`) {
		t.Fatalf("organization notification preferences update returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPut, "/api/v1/orgs/news-team/email/preferences", strings.NewReader(`{"use_owner_email":true,"notify_new_member":true,"notify_member_leave":true,"notify_role_change":true,"notify_token_activity":true,"notify_activity_summary":false,"notify_billing":true,"notify_security":false}`))
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("organization security preference update returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPut, "/api/v1/orgs/news-team/email", strings.NewReader(`{"email":"invalid"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid organization email update returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPost, "/api/v1/orgs/news-team/transfer", strings.NewReader(`{"user_id":"`+member.ID+`","password":"incorrect"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("unconfirmed organization transfer returned %d: %s", response.Code, response.Body.String())
	}
	for _, path := range []string{"/orgs/news-team", "/orgs/news-team/settings", "/orgs/news-team/members", "/orgs/news-team/email"} {
		request = negotiatedTestRequest(http.MethodGet, path, nil)
		request.AddCookie(&http.Cookie{Name: "user_session", Value: token})
		response = httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("organization SSR GET %s returned %d: %s", path, response.Code, response.Body.String())
		}
	}
	preferencesForm := url.Values{"csrf_token": {csrf}, "show_members": {"on"}, "show_activity": {"on"}, "notify_member_joined": {"on"}, "notify_member_left": {"on"}, "notify_role_changed": {"on"}, "notify_token_activity": {"on"}, "notify_activity_summary": {"on"}, "notify_billing": {"on"}}
	request = negotiatedTestRequest(http.MethodPost, "/orgs/news-team/email", strings.NewReader(preferencesForm.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "user_session", Value: token})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("organization preferences SSR POST returned %d: %s", response.Code, response.Body.String())
	}
}

func TestOrganizationCreationModesAndInvites(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, store.User{Username: "policy-owner", Email: "policy-owner@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "policy-owner")
	if err != nil {
		t.Fatal(err)
	}
	userToken := "org-policy-user-session"
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: articleservice.HashToken(userToken), CSRFHash: articleservice.HashToken("user-csrf"), UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	admin := store.Admin{Username: "org-policy-admin", Email: "org-policy-admin@example.test", PasswordHash: "hash"}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	adminToken, adminCSRF := "org-policy-admin-session", "org-policy-csrf"
	if err := database.CreateSession(ctx, store.Session{TokenHash: articleservice.HashToken(adminToken), AdminID: admin.ID, CSRFHash: articleservice.HashToken(adminCSRF), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	const inviteCode = "org-creation-code-once"
	if err := database.CreateOrganizationCreationInvite(ctx, articleservice.HashToken(inviteCode), admin.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.Orgs.Creation.Mode = "invite"
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/orgs", strings.NewReader(`{"slug":"invited-team","name":"Invited team","creation_invite":"`+inviteCode+`"}`))
	request.Header.Set("Authorization", "Bearer "+userToken)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("invite-mode organization creation returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPost, "/api/v1/orgs", strings.NewReader(`{"slug":"reused-team","name":"Reused team","creation_invite":"`+inviteCode+`"}`))
	request.Header.Set("Authorization", "Bearer "+userToken)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("reused organization invite returned %d: %s", response.Code, response.Body.String())
	}
	cfg.Server.Orgs.Creation.Mode = "admin_only"
	adminApp := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request = negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/orgs", strings.NewReader(`{"slug":"admin-team","name":"Admin team","owner_username":"policy-owner"}`))
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: adminToken})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: adminCSRF})
	request.Header.Set("X-CSRF-Token", adminCSRF)
	response = httptest.NewRecorder()
	adminApp.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("admin-only organization creation returned %d: %s", response.Code, response.Body.String())
	}
}

func TestSchedulerTaskPanicIsRecordedWithoutEscaping(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	task := store.SchedulerTask{ID: "panic_test@test-node", Name: "Panic test", TaskType: "local", Enabled: true, Schedule: "@every 1h"}
	if err := database.SaveSchedulerTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	err = app.runScheduledTaskAttempt(ctx, "test-node", scheduledTask{name: "panic_test", typeID: task.TaskType, run: func(context.Context) error { panic("isolated") }})
	if err == nil || !strings.Contains(err.Error(), "task panic: isolated") {
		t.Fatalf("panic error = %v", err)
	}
	stored, err := database.SchedulerTasks(ctx)
	if err != nil || len(stored) != 1 || stored[0].LastStatus != "failed" || stored[0].FailCount != 1 || stored[0].LockedBy != "" {
		t.Fatalf("panic task state = %+v, %v", stored, err)
	}
}
