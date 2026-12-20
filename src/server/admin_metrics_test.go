package server

import (
	"encoding/json"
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
)

func TestAdminMetricsPageSavesSettingsAndKeepsTokensWriteOnly(t *testing.T) {
	app := newPrivacyTestApp(t)
	csrf := signedTestCSRF(t, app.Store)
	if err := app.Store.UpdateSessionCSRF(t.Context(), service.HashToken("privacy-session"), service.HashToken(csrf), time.Now()); err != nil {
		t.Fatal(err)
	}
	get := httptest.NewRequest(http.MethodGet, "/server/administration/metrics", nil)
	get.AddCookie(&http.Cookie{Name: "admin_session", Value: "privacy-session"})
	get.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	response := httptest.NewRecorder()
	app.adminMetricsPage(response, get)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `name="prometheus_token"`) || !strings.Contains(response.Body.String(), "currently xxxxx") {
		t.Fatalf("metrics page did not render masked credential controls: %d %s", response.Code, response.Body.String())
	}
	form := url.Values{
		"csrf_token":            {csrf},
		"enabled":               {"1"},
		"root_enabled":          {"0"},
		"include_system":        {"1"},
		"include_runtime":       {"1"},
		"allow_unauthenticated": {"0"},
		"prometheus_token":      {""},
		"grafana_token":         {""},
		"loki_token":            {""},
	}
	post := httptest.NewRequest(http.MethodPost, "/server/administration/metrics", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: "admin_session", Value: "privacy-session"})
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	response = httptest.NewRecorder()
	app.adminMetricsPage(response, post)
	if response.Code != http.StatusSeeOther || !app.configSnapshot().Server.Metrics.Enabled || app.configSnapshot().Server.Metrics.Root.Enabled {
		t.Fatalf("metrics page save returned %d with settings %+v: %s", response.Code, app.configSnapshot().Server.Metrics, response.Body.String())
	}
	for name, token := range app.configSnapshot().Server.Metrics.Auth.Tokens {
		if !strings.HasPrefix(token, "mtr_") || len(token) != 36 {
			t.Errorf("%s token was not regenerated: %q", name, token)
		}
	}
	secretFile, err := os.Stat(filepath.Join(filepath.Dir(app.ConfigPath), "secrets.yml"))
	if err != nil || secretFile.Mode().Perm() != 0600 {
		t.Fatalf("metrics secrets file is not protected: info=%v err=%v", secretFile, err)
	}
}

func TestAdminMetricsAPIPatchesSettingsAndMasksTokens(t *testing.T) {
	app := newPrivacyTestApp(t)
	app.operatorToken = "adm_metrics-test-token"
	get := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/metrics", nil)
	get.Header.Set("Authorization", "Bearer "+app.operatorToken)
	response := httptest.NewRecorder()
	app.adminMetricsAPI(response, get)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"prometheus":"xxxxx"`) {
		t.Fatalf("metrics GET returned %d with unmasked data: %s", response.Code, response.Body.String())
	}
	patch, err := json.Marshal(map[string]any{"enabled": false, "root_enabled": false, "include_runtime": false, "prometheus_token": ""})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/metrics", strings.NewReader(string(patch)))
	request.Header.Set("Authorization", "Bearer "+app.operatorToken)
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	app.adminMetricsAPI(response, request)
	settings := app.configSnapshot().Server.Metrics
	if response.Code != http.StatusOK || settings.Enabled || settings.Root.Enabled || settings.IncludeRuntime {
		t.Fatalf("metrics PATCH returned %d with settings %+v: %s", response.Code, settings, response.Body.String())
	}
	if !strings.HasPrefix(settings.Auth.Tokens["prometheus"], "mtr_") || strings.Contains(response.Body.String(), settings.Auth.Tokens["prometheus"]) {
		t.Fatalf("metrics PATCH exposed or failed to rotate the token: %s", response.Body.String())
	}
	if err := config.ValidateMetricsSettings(settings); err != nil {
		t.Fatalf("saved metrics settings are invalid: %v", err)
	}
}
