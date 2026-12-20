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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestRegisteredServerPagesHandleAuthenticatedRequests(t *testing.T) {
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
	if err := database.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id TEXT NOT NULL DEFAULT '', event TEXT NOT NULL, resource_type TEXT NOT NULL DEFAULT '', resource_id TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	admin := store.Admin{Username: "route-admin", Email: "route-admin@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	user := store.User{Username: "route-user", Email: "route-user@example.test", PasswordHash: "unused", Verified: true}
	if err := database.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err = database.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.LogDir = t.TempDir()
	configPath, err := config.EnsureFile(filepath.Join(t.TempDir(), "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	app.ConfigPath = configPath
	adminLogin := httptest.NewRecorder()
	if err := app.startSession(adminLogin, negotiatedTestRequest(http.MethodPost, "/", nil), admin); err != nil {
		t.Fatal(err)
	}
	adminCookies := adminLogin.Result().Cookies()
	userSession, userCSRF := "route-user-session", "route-user-csrf"
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(userSession), CSRFHash: service.HashToken(userCSRF), UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	pages, err := pageRegistry(app.router)
	if err != nil {
		t.Fatal(err)
	}
	paths := make([]string, 0, len(pages))
	for route := range pages {
		method, path, _ := strings.Cut(route, " ")
		if method == http.MethodGet {
			paths = append(paths, concretePageRoute(path, cfg.Server.AdminPath, admin.Username, user.Username, user.ID))
		}
	}
	if len(paths) == 0 {
		t.Fatal("page registry has no GET routes")
	}
	for index, path := range paths {
		adminPage := path == "/server/"+cfg.Server.AdminPath || strings.HasPrefix(path, "/server/"+cfg.Server.AdminPath+"/")
		request := negotiatedTestRequest(http.MethodGet, path, nil)
		request.Header.Set("Accept", "text/html")
		request.Header.Set("User-Agent", "usenexusPageCoverage/1.0")
		request.RemoteAddr = "192.0.2." + strconv.Itoa(index%254+1) + ":4321"
		for _, cookie := range adminCookies {
			request.AddCookie(cookie)
		}
		request.AddCookie(&http.Cookie{Name: "user_session", Value: userSession})
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: userCSRF})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code >= http.StatusInternalServerError && response.Code != http.StatusServiceUnavailable {
			t.Errorf("registered page GET %s returned %d: %s", path, response.Code, response.Body.String())
			continue
		}
		if !strings.Contains(response.Header().Get("Content-Type"), "text/html") {
			continue
		}
		if response.Code >= 300 && response.Code < 400 {
			continue
		}
		t.Run(path, func(t *testing.T) {
			if response.Code >= http.StatusBadRequest {
				checkThemedErrorPageConformance(t, response.Body.String())
				return
			}
			if adminPage {
				checkAdminPageConformance(t, path, response.Body.String())
				return
			}
			checkPublicPageConformance(t, app.router, path, response.Body.String())
		})
	}
	adminCSRF := ""
	for _, cookie := range adminCookies {
		if cookie.Name == csrfCookieName {
			adminCSRF = cookie.Value
		}
	}
	var actions []string
	if err := chi.Walk(app.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		method = strings.ToUpper(method)
		if strings.HasPrefix(route, "/api/") || method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions || strings.Contains(route, "logout") {
			return nil
		}
		actions = append(actions, method+" "+concretePageRoute(route, cfg.Server.AdminPath, admin.Username, user.Username, user.ID))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for index, action := range actions {
		method, path, _ := strings.Cut(action, " ")
		csrf := adminCSRF
		if strings.HasPrefix(path, "/users/") || strings.HasPrefix(path, "/orgs/") || strings.HasPrefix(path, "/groups/") {
			csrf = userCSRF
		}
		form := url.Values{"csrf_token": {csrf}}
		request := negotiatedTestRequest(method, path, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.RemoteAddr = "203.0.113." + strconv.Itoa(index%254+1) + ":4321"
		for _, cookie := range adminCookies {
			request.AddCookie(cookie)
		}
		request.AddCookie(&http.Cookie{Name: "user_session", Value: userSession})
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: userCSRF})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code >= http.StatusInternalServerError && response.Code != http.StatusServiceUnavailable {
			t.Errorf("registered page action %s %s returned %d: %s", method, path, response.Code, response.Body.String())
		}
	}
}

func checkThemedErrorPageConformance(t *testing.T, body string) {
	t.Helper()
	for _, marker := range []string{`class="site-header"`, `class="site-main"`, `class="site-footer"`, `id="navigation"`, `href="/static/css/runtime.css?v=`, `id="toast-container"`, `href="/"`} {
		if !strings.Contains(body, marker) {
			t.Errorf("themed error page omitted %q", marker)
		}
	}
	if strings.Count(body, "<main") != 1 || strings.Count(body, "<h1") != 1 {
		t.Errorf("themed error page has %d main landmarks and %d h1 headings", strings.Count(body, "<main"), strings.Count(body, "<h1"))
	}
}

func TestRegisteredAPIEndpointsHandleAllDeclaredMethods(t *testing.T) {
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
	admin := store.Admin{Username: "api-route-admin", Email: "api-route-admin@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	user := store.User{Username: "api-route-user", Email: "api-route-user@example.test", PasswordHash: "unused", Verified: true}
	if err := database.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err = database.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	adminToken := "adm_route-smoke-token"
	if err := database.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: admin.ID, Name: "route smoke", TokenHash: service.HashToken(adminToken), TokenPrefix: adminToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	userToken := "usr_route-smoke-token"
	if err := database.CreateUserAPIToken(ctx, store.UserAPIToken{UserID: user.ID, Name: "route smoke", TokenHash: service.HashToken(userToken), TokenPrefix: userToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.PublicOrigin = "https://usenexus.example.com"
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	configRoot := t.TempDir()
	configPath, err := config.EnsureFile(filepath.Join(configRoot, "config"))
	if err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(configRoot, "data")
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		t.Fatal(err)
	}
	app.SetBackupOptions(configPath, filepath.Join(configRoot, "backups"), dataDir)
	app.SetSMTPConfigPath(configPath)
	app.LogDir = t.TempDir()
	if err := database.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id TEXT NOT NULL DEFAULT '', event TEXT NOT NULL, resource_type TEXT NOT NULL DEFAULT '', resource_id TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	paths := make(map[string]struct{})
	if err := chi.Walk(app.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		method = strings.ToUpper(method)
		if !strings.HasPrefix(route, "/api/") || method == http.MethodOptions {
			return nil
		}
		paths[method+" "+route] = struct{}{}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("router has no versioned API routes")
	}
	index := 0
	for route := range paths {
		method, pattern, _ := strings.Cut(route, " ")
		path := concretePageRoute(pattern, cfg.Server.AdminPath, admin.Username, user.Username, user.ID)
		request := negotiatedTestRequest(method, path, nil)
		if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch {
			request.Body = io.NopCloser(strings.NewReader(`{}`))
			request.ContentLength = 2
			request.Header.Set("Content-Type", "application/json")
		}
		if strings.HasPrefix(path, "/api/"+cfg.Server.APIVersion+"/server/"+cfg.Server.AdminPath+"/") {
			request.Header.Set("Authorization", "Bearer "+adminToken)
		} else {
			request.Header.Set("Authorization", "Bearer "+userToken)
		}
		request.RemoteAddr = "198.51.100." + strconv.Itoa(index%254+1) + ":4321"
		index++
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code >= http.StatusInternalServerError && response.Code != http.StatusServiceUnavailable {
			t.Errorf("registered API endpoint %s %s returned %d: %s", method, path, response.Code, response.Body.String())
		}
	}
}

func concretePageRoute(path, adminPath, adminUsername, username, userID string) string {
	for placeholder, value := range map[string]string{
		"{admin_path}":         adminPath,
		"{admin_username}":     adminUsername,
		"{username}":           username,
		"{user_id}":            userID,
		"{slug}":               "missing-route-org",
		"{id}":                 "99999999",
		"{member_id}":          "99999999",
		"{notification_id}":    "missing-notification",
		"{request_id}":         "missing-request",
		"{session_id}":         "missing-session",
		"{token_id}":           "missing-token",
		"{tracking_id}":        "missing-report",
		"{messageID}":          "missing@example.test",
		"{group}":              "missing-group",
		"{page}":               "about",
		"{type}":               "application",
		"{node}":               "missing-node",
		"{domain}":             "missing.example.test",
		"{provider}":           "missing-provider",
		"{token}":              "invalid-token",
		"{code}":               "invalid-code",
		"{inviteID}":           "missing-invite",
		"{invite_id}":          "missing-invite",
		"{export_id}":          "missing-export",
		"{action}":             "status",
		"{decision}":           "reject",
		"{admin_username2}":    adminUsername,
		"{target_username}":    username,
		"{fingerprint}":        "missing-fingerprint",
		"{key_id}":             "missing-key",
		"{service}":            "missing-service",
		"{category}":           "security",
		"{section}":            "general",
		"{setting}":            "missing-setting",
		"{resource_id}":        "missing-resource",
		"{task_id}":            "missing-task",
		"{task}":               "missing-task",
		"{language}":           "en",
		"{locale}":             "en",
		"{key}":                "missing-key",
		"{param}":              "missing-param",
		"{name}":               "missing-name",
		"{index}":              "0",
		"{number}":             "1",
		"{email}":              "missing@example.test",
		"{path}":               "missing-path",
		"{filename}":           "missing.txt",
		"{file}":               "missing.txt",
		"{host}":               "missing.example.test",
		"{address}":            "127.0.0.1",
		"{method}":             "GET",
		"{query}":              "test",
		"{cursor}":             "missing-cursor",
		"{version}":            "v1",
		"{api_version}":        "v1",
		"{org_id}":             "99999999",
		"{domain_id}":          "missing-domain",
		"{invite_token}":       "invalid-token",
		"{verification_token}": "invalid-token",
	} {
		path = strings.ReplaceAll(path, placeholder, value)
	}
	for strings.Contains(path, "{") {
		start := strings.IndexByte(path, '{')
		end := strings.IndexByte(path[start:], '}')
		if end < 0 {
			break
		}
		path = path[:start] + "missing" + path[start+end+1:]
	}
	return path
}
