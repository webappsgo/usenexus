package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminRateLimitSettingsPagePersistsSettings(t *testing.T) {
	app, database, configPath, sessionToken, csrfToken, _ := newRateLimitAdminApp(t)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	get := negotiatedTestRequest(http.MethodGet, "/server/administration/security/ratelimit", nil)
	get.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	get.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	getResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), "Security and rate limits") || !strings.Contains(getResponse.Body.String(), `action="/server/administration/security/ratelimit"`) {
		t.Fatalf("security page returned %d: %s", getResponse.Code, getResponse.Body.String())
	}
	for _, markup := range []string{
		`<form class="stack" method="post"`,
		`class="input" id="global_burst"`,
		`class="input" id="read_requests"`,
		`class="btn btn-primary" type="submit">Save settings</button>`,
	} {
		if !strings.Contains(getResponse.Body.String(), markup) {
			t.Errorf("rate-limit settings page is missing shared form markup %q", markup)
		}
	}

	form := url.Values{"csrf_token": {csrfToken}}
	for _, row := range rateLimitFormRows(app.Config.Server.RateLimit) {
		form.Set(row.Name+"_requests", "11")
		form.Set(row.Name+"_window", "60")
	}
	form.Set("global_burst", "240")
	post := negotiatedTestRequest(http.MethodPost, "/server/administration/security/ratelimit", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	postResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(postResponse, post)
	if postResponse.Code != http.StatusOK || !strings.Contains(postResponse.Body.String(), "Rate limit settings saved and applied.") {
		t.Fatalf("security settings POST returned %d: %s", postResponse.Code, postResponse.Body.String())
	}
	if app.Config.Server.RateLimit.Write.Requests != 11 {
		t.Fatalf("runtime write limit = %d, want 11", app.Config.Server.RateLimit.Write.Requests)
	}
	contents, err := os.ReadFile(configPath)
	if err != nil || !strings.Contains(string(contents), "requests: 11") {
		t.Fatalf("security.yml did not persist changed limit: %s (%v)", contents, err)
	}
}

func TestAdminRateLimitSettingsAPIRequiresBearerAndPersists(t *testing.T) {
	app, database, _, sessionToken, _, adminToken := newRateLimitAdminApp(t)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	path := "/api/v1/server/administration/security/ratelimit"
	settings := config.DefaultRateLimitConfig()
	settings.Read = config.RateLimitClassConfig{Requests: 77, Window: 90}
	body, err := json.Marshal(map[string]any{"rate_limit": settings})
	if err != nil {
		t.Fatal(err)
	}
	withoutBearer := negotiatedTestRequest(http.MethodGet, path, nil)
	withoutBearer.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	blocked := httptest.NewRecorder()
	app.Handler().ServeHTTP(blocked, withoutBearer)
	if blocked.Code != http.StatusUnauthorized {
		t.Fatalf("rate limit API accepted a browser session without bearer auth: %d", blocked.Code)
	}
	if got := blocked.Header().Get("WWW-Authenticate"); got != `Bearer realm="usenexus"` {
		t.Fatalf("missing bearer challenge = %q", got)
	}
	request := negotiatedTestRequest(http.MethodPatch, path, strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+adminToken)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || app.Config.Server.RateLimit.Read.Requests != 77 {
		t.Fatalf("rate limit API returned %d: %s", response.Code, response.Body.String())
	}
	readToken := "adm_rate-limit-read-only"
	admin, err := database.AdminByUsername(context.Background(), "rate-admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateAdminAPIToken(context.Background(), store.AdminAPIToken{AdminID: admin.ID, Name: "read-only", TokenHash: service.HashToken(readToken), TokenPrefix: "adm_rate", Scope: "read"}); err != nil {
		t.Fatal(err)
	}
	readOnlyRequest := negotiatedTestRequest(http.MethodPatch, path, strings.NewReader(string(body)))
	readOnlyRequest.Header.Set("Authorization", "Bearer "+readToken)
	readOnly := httptest.NewRecorder()
	app.Handler().ServeHTTP(readOnly, readOnlyRequest)
	if readOnly.Code != http.StatusForbidden {
		t.Fatalf("read-only administrator token write returned %d", readOnly.Code)
	}
	if got := readOnly.Header().Get("WWW-Authenticate"); got != `Bearer error="insufficient_scope"` {
		t.Fatalf("read-only bearer challenge = %q", got)
	}
	spec := httptest.NewRecorder()
	app.Handler().ServeHTTP(spec, negotiatedTestRequest(http.MethodGet, "/api/v1/server/swagger", nil))
	if spec.Code != http.StatusOK || !strings.Contains(spec.Body.String(), "/server/administration/security/ratelimit") || !strings.Contains(spec.Body.String(), "adminBearer") {
		t.Fatalf("OpenAPI document omits the rate limit settings route: %d", spec.Code)
	}
}

func TestStrictRateLimitIdentityUsesSessionOwner(t *testing.T) {
	app, database, _, firstSession, _, _ := newRateLimitAdminApp(t)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	admin, err := database.AdminByUsername(context.Background(), "rate-admin")
	if err != nil {
		t.Fatal(err)
	}
	secondSession := "rate-admin-session-second"
	if err := database.CreateSession(context.Background(), store.Session{TokenHash: service.HashToken(secondSession), AdminID: admin.ID, CSRFHash: service.HashToken("second-csrf"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	firstRequest := negotiatedTestRequest(http.MethodPost, "/users/tokens", nil)
	firstRequest.AddCookie(&http.Cookie{Name: "admin_session", Value: firstSession})
	secondRequest := negotiatedTestRequest(http.MethodPost, "/users/tokens", nil)
	secondRequest.AddCookie(&http.Cookie{Name: "admin_session", Value: secondSession})
	firstIP, secondIP := "198.51.100.30", "198.51.100.31"
	firstIdentity := app.rateLimitOwnerIdentity(firstRequest, firstIP, app.rateLimitIdentity(firstRequest, firstIP))
	secondIdentity := app.rateLimitOwnerIdentity(secondRequest, secondIP, app.rateLimitIdentity(secondRequest, secondIP))
	wantIdentity := "owner:admin:" + admin.ID
	if firstIdentity != wantIdentity || secondIdentity != firstIdentity {
		t.Fatalf("strict identities = %q and %q, want one admin owner", firstIdentity, secondIdentity)
	}
}

func newRateLimitAdminApp(t *testing.T) (*App, *store.Store, string, string, string, string) {
	t.Helper()
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	admin := store.Admin{ID: "rate-admin", Username: "rate-admin", Email: "rate-admin@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(context.Background(), admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(context.Background(), admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrfToken := "rate-admin-session", signedTestCSRF(t, database)
	if err := database.CreateSession(context.Background(), store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	adminToken := "adm_rate-limit-admin"
	if err := database.CreateAdminAPIToken(context.Background(), store.AdminAPIToken{AdminID: admin.ID, Name: "rate-limit test", TokenHash: service.HashToken(adminToken), TokenPrefix: "adm_rate", Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("database:\n  driver: sqlite\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.SetSMTPConfigPath(configPath)
	return app, database, configPath, sessionToken, csrfToken, adminToken
}
