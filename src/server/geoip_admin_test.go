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

func TestAdminGeoIPPageSettingsPresetsAndAPI(t *testing.T) {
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
	admin := store.Admin{Username: "geoip-admin", Email: "geoip-admin@example.test", PasswordHash: "hash"}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	token, csrf := "geoip-admin-session", signedTestCSRF(t, database)
	if err := database.CreateSession(ctx, store.Session{TokenHash: service.HashToken(token), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  geoip: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.SetSMTPConfigPath(configPath)
	request := negotiatedTestRequest(http.MethodGet, "/server/administration/network/geoip", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: token})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Country presets") {
		t.Fatalf("GeoIP settings page returned %d: %s", response.Code, response.Body.String())
	}
	for _, markup := range []string{
		`<form class="stack" method="post">`,
		`<label class="check">`,
		`class="input" id="preset"`,
		`class="input" id="target"`,
		`class="btn btn-primary" type="submit">Save country settings</button>`,
		`class="btn btn-secondary" type="submit">Update GeoIP databases now</button>`,
	} {
		if !strings.Contains(response.Body.String(), markup) {
			t.Errorf("GeoIP settings page is missing shared form markup %q", markup)
		}
	}

	post := func(path string, values url.Values) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("X-CSRF-Token", csrf)
		request.AddCookie(&http.Cookie{Name: "admin_session", Value: token})
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	settingsForm := url.Values{
		"csrf_token": {csrf}, "action": {"save_settings"}, "enabled": {"1"},
		"deny_countries": {"cn, RU"}, "allow_countries": {""},
	}
	response = post("/server/administration/network/geoip", settingsForm)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "GeoIP settings saved and applied") {
		t.Fatalf("save GeoIP settings returned %d: %s", response.Code, response.Body.String())
	}
	if settings := app.geoIPSettings(); !settings.Enabled || strings.Join(settings.DenyCountries, ",") != "CN,RU" {
		t.Fatalf("applied GeoIP settings = %+v", settings)
	}

	presetForm := url.Values{
		"csrf_token": {csrf}, "action": {"save_preset"}, "preset_name": {"reviewed"},
		"preset_source": {"deny"}, "enabled": {"1"}, "deny_countries": {"CN, RU"}, "allow_countries": {""},
	}
	response = post("/server/administration/network/geoip", presetForm)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Country preset saved") {
		t.Fatalf("save GeoIP preset returned %d: %s", response.Code, response.Body.String())
	}

	applyForm := url.Values{
		"csrf_token": {csrf}, "action": {"apply_preset"}, "preset": {"reviewed"},
		"target": {"allow"}, "enabled": {"1"}, "deny_countries": {"CN, RU"}, "allow_countries": {""},
	}
	response = post("/server/administration/network/geoip", applyForm)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "value=\"CN, RU\"") {
		t.Fatalf("apply preset did not prefill the form: %d: %s", response.Code, response.Body.String())
	}
	if settings := app.geoIPSettings(); len(settings.AllowCountries) != 0 || len(settings.Presets["reviewed"]) != 2 {
		t.Fatalf("applying a preset changed active countries: %+v", settings)
	}

	apiRequest := negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/network/geoip", nil)
	apiRequest.AddCookie(&http.Cookie{Name: "admin_session", Value: token})
	apiResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || !strings.Contains(apiResponse.Body.String(), `"deny_countries":["CN","RU"]`) {
		t.Fatalf("GeoIP settings API returned %d: %s", apiResponse.Code, apiResponse.Body.String())
	}
}
