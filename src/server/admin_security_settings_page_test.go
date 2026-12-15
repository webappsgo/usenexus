package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminSecuritySettingsPageSavesSettingsWithoutJavaScript(t *testing.T) {
	app := newPreferenceTestApp(t)
	admin := store.Admin{Username: "security-settings-admin", Email: "security-settings-admin@example.test", PasswordHash: "unused"}
	if err := app.Store.CreateAdmin(t.Context(), admin); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(t.Context(), admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app.ConfigPath = configPath
	const sessionToken, csrf = "security-settings-session", "security-settings-csrf"
	if err := app.Store.CreateSession(t.Context(), store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	request := func(method string, values url.Values) *httptest.ResponseRecorder {
		body := strings.NewReader("")
		if values != nil {
			body = strings.NewReader(values.Encode())
		}
		req := negotiatedTestRequest(method, "/server/administration/security/settings", body)
		req.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
		if method == http.MethodPost {
			req.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrf})
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, req)
		return response
	}

	page := request(http.MethodGet, nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="csrf_token"`) || !strings.Contains(page.Body.String(), `name="ip_block.enabled"`) {
		t.Fatalf("settings page returned %d or omitted its no-JavaScript form: %s", page.Code, page.Body.String())
	}
	withoutCSRF := request(http.MethodPost, url.Values{})
	if withoutCSRF.Code != http.StatusForbidden {
		t.Fatalf("settings POST without CSRF returned %d", withoutCSRF.Code)
	}
	values := url.Values{
		"csrf_token":                {csrf},
		"soft_lock_attempts":        {"5"},
		"soft_lock_window":          {"15m"},
		"soft_lock_duration":        {"10m"},
		"hard_lock_attempts":        {"10"},
		"hard_lock_window":          {"1h"},
		"hard_lock_duration":        {"1h"},
		"permanent_lock_attempts":   {"15"},
		"permanent_lock_window":     {"24h"},
		"ip_block.enabled":          {"0", "1"},
		"ip_block.escalation":       {"0", "1"},
		"ip_block.first_duration":   {"1h"},
		"ip_block.max_duration":     {"168h"},
		"allowlist":                 {"192.0.2.0/24 | monitor range"},
		"blocklists.enabled":        {"0", "1"},
		"blocklists.auto_update":    {"0", "1"},
		"blocklists.action":         {"reject"},
		"blocklists.reject_message": {"Request blocked"},
		"blocklists.log_blocked":    {"0", "1"},
	}
	saved := request(http.MethodPost, values)
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != "/server/administration/security/settings?status=Security+settings+saved." {
		t.Fatalf("valid settings POST returned %d and %q: %s", saved.Code, saved.Header().Get("Location"), saved.Body.String())
	}
	settings := app.configSnapshot().Server.Security
	if !settings.IPBlock.Enabled || !settings.Blocklists.Enabled || settings.AccountLockout.SoftLockAttempts != 5 || len(settings.Allowlist) != 1 || settings.Allowlist[0].CIDR != "192.0.2.0/24" || settings.Allowlist[0].Description != "monitor range" {
		t.Fatalf("saved security settings do not reflect form values: %+v", settings)
	}

	invalid := values.Clone()
	invalid.Set("soft_lock_attempts", "not-a-number")
	bad := request(http.MethodPost, invalid)
	if bad.Code != http.StatusUnprocessableEntity || !strings.Contains(bad.Body.String(), "whole-number") {
		t.Fatalf("invalid thresholds returned %d: %s", bad.Code, bad.Body.String())
	}
}

func TestAdminSecuritySettingsPageRequiresSessionAndCSRF(t *testing.T) {
	app := newPreferenceTestApp(t)
	unauthorized := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthorized, negotiatedTestRequest(http.MethodGet, "/server/administration/security/settings", nil))
	if unauthorized.Code != http.StatusSeeOther {
		t.Fatalf("unauthenticated GET returned %d", unauthorized.Code)
	}
}
