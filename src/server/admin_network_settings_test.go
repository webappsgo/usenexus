package server

import (
	"context"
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

func TestAdminNetworkSettingsFormAndAPI(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	admin := store.Admin{Username: "network-admin", Email: "network-admin@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	apiToken := "adm_network-settings-token"
	if err := database.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: admin.ID, Name: "network settings", TokenHash: service.HashToken(apiToken), TokenPrefix: apiToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	csrf, sessionToken := signedTestCSRF(t, database), "network-session-token"
	if err := database.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\nproxy:\n  trusted: []\n  ip_header: x-forwarded-for\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.ConfigPath = configPath

	page := negotiatedTestRequest(http.MethodGet, "/server/administration/network", nil)
	page.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), `name="address"`) || !strings.Contains(pageResponse.Body.String(), `name="port"`) || !strings.Contains(pageResponse.Body.String(), `name="proxy.trusted"`) || !strings.Contains(pageResponse.Body.String(), `name="proxy.ip_header"`) || strings.Contains(pageResponse.Body.String(), "<script") {
		t.Fatalf("network settings page = %d: %s", pageResponse.Code, pageResponse.Body.String())
	}

	form := url.Values{"csrf_token": {csrf}, "address": {"127.0.0.1"}, "port": {"8088"}, "proxy.trusted": {"192.0.2.0/24\n198.51.100.0/24"}, "proxy.ip_header": {"x-forwarded-for"}}
	post := negotiatedTestRequest(http.MethodPost, "/server/administration/network", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	posted := httptest.NewRecorder()
	app.Handler().ServeHTTP(posted, post)
	if posted.Code != http.StatusSeeOther || !strings.Contains(posted.Header().Get("Location"), "status=") {
		t.Fatalf("network settings POST = %d, location %q: %s", posted.Code, posted.Header().Get("Location"), posted.Body.String())
	}
	saved, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Server.Address != "127.0.0.1" || saved.Server.Port != 8088 || strings.Join(saved.Server.TrustedProxies.Additional, ",") != "192.0.2.0/24,198.51.100.0/24" {
		t.Fatalf("saved network settings = address %q, port %d, proxies %v", saved.Server.Address, saved.Server.Port, saved.Server.TrustedProxies.Additional)
	}
	pending, reasons := app.pendingRestartState()
	if !pending || len(reasons) == 0 {
		t.Fatalf("listener changes should require restart; pending=%v reasons=%v", pending, reasons)
	}

	patch := negotiatedTestRequest(http.MethodPatch, "/api/v1/server/administration/network", strings.NewReader(`{"address":"127.0.0.2","port":8089,"trusted_proxies":{"additional":["198.51.100.0/24"],"client_ip_header":"cf-connecting-ip"}}`))
	patch.Header.Set("Authorization", "Bearer "+apiToken)
	patch.Header.Set("Content-Type", "application/json")
	patched := httptest.NewRecorder()
	app.Handler().ServeHTTP(patched, patch)
	if patched.Code != http.StatusOK || !strings.Contains(patched.Body.String(), `"restart_required":true`) {
		t.Fatalf("network API patch = %d: %s", patched.Code, patched.Body.String())
	}

	get := negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/network", nil)
	get.Header.Set("Authorization", "Bearer "+apiToken)
	got := httptest.NewRecorder()
	app.Handler().ServeHTTP(got, get)
	if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"protocol":"http"`) || !strings.Contains(got.Body.String(), `"trusted_proxies":{"additional":["198.51.100.0/24"],"client_ip_header":"cf-connecting-ip"}`) {
		t.Fatalf("network API GET = %d: %s", got.Code, got.Body.String())
	}
	proxies := make([]string, 257)
	for index := range proxies {
		proxies[index] = `"192.0.2.1"`
	}
	tooMany := negotiatedTestRequest(http.MethodPatch, "/api/v1/server/administration/network", strings.NewReader(`{"trusted_proxies":{"additional":[`+strings.Join(proxies, ",")+`]}}`))
	tooMany.Header.Set("Authorization", "Bearer "+apiToken)
	tooMany.Header.Set("Content-Type", "application/json")
	tooManyResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(tooManyResponse, tooMany)
	if tooManyResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("257 trusted proxies returned %d, want 422: %s", tooManyResponse.Code, tooManyResponse.Body.String())
	}
}

func TestAdminNetworkSettingsRejectsMissingCSRFAndInvalidProxy(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	admin := store.Admin{Username: "network-csrf-admin", Email: "network-csrf-admin@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	csrf, sessionToken := signedTestCSRF(t, database), "network-session-token-2"
	if err := database.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "server.yml")
	original := []byte("server:\n  mode: production\n  address: 127.0.0.1\n  port: 8080\nproxy:\n  trusted: []\n  ip_header: auto\n")
	if err := os.WriteFile(configPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.ConfigPath = configPath
	form := url.Values{"csrf_token": {csrf}, "address": {"127.0.0.2"}, "port": {"8081"}, "proxy.trusted": {"https://not-a-proxy.example"}, "proxy.ip_header": {"auto"}}
	post := negotiatedTestRequest(http.MethodPost, "/server/administration/network", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "wrong-csrf-token"})
	denied := httptest.NewRecorder()
	app.Handler().ServeHTTP(denied, post)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF response = %d", denied.Code)
	}
	post = negotiatedTestRequest(http.MethodPost, "/server/administration/network", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	invalid := httptest.NewRecorder()
	app.Handler().ServeHTTP(invalid, post)
	if invalid.Code != http.StatusUnprocessableEntity || !strings.Contains(invalid.Body.String(), "Network settings are invalid") {
		t.Fatalf("invalid proxy response = %d: %s", invalid.Code, invalid.Body.String())
	}
	actual, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(actual) != string(original) {
		t.Fatalf("invalid settings changed the configuration: %q", actual)
	}
}
