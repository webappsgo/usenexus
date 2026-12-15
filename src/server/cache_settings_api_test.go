package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestAdminCacheSettingsAPIRedactsCredentialsAndSavesSettings(t *testing.T) {
	t.Setenv("CACHE_URL", "")
	t.Setenv("CACHE_PASSWORD", "")
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := config.Default()
	settings.Server.Cache.Type = "redis"
	settings.Server.Cache.URL = "rediss://cache-user:private-url-secret@cache.example.test:6379/2"
	settings.Server.Cache.Password = "private-password-secret"
	app := &App{Config: settings, ConfigPath: configPath, operatorToken: "adm_cache-settings-test-token"}

	get := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/settings/cache", nil)
	get.Header.Set("Authorization", "Bearer "+app.operatorToken)
	getResponse := httptest.NewRecorder()
	app.adminCacheSettingsAPI(getResponse, get)
	if getResponse.Code != http.StatusOK {
		t.Fatalf("GET cache settings status = %d, body %s", getResponse.Code, getResponse.Body.String())
	}
	for _, secret := range []string{"private-url-secret", "private-password-secret", "cache-user"} {
		if strings.Contains(getResponse.Body.String(), secret) {
			t.Fatalf("GET cache settings exposed saved credential %q", secret)
		}
	}
	if !strings.Contains(getResponse.Body.String(), `"password_set":true`) || !strings.Contains(getResponse.Body.String(), `"url_set":true`) {
		t.Fatalf("GET cache settings omitted credential state: %s", getResponse.Body.String())
	}
	app.Config.Server.Cache.URL = ""
	app.Config.Server.Cache.Password = ""

	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/settings/cache", strings.NewReader(`{"cache":{"type":"redis","prefix":"usenexus-api:","cluster":true,"cluster_nodes":["cache.example.test:6379"]}}`))
	patch.Header.Set("Authorization", "Bearer "+app.operatorToken)
	patch.Header.Set("Content-Type", "application/json")
	patchResponse := httptest.NewRecorder()
	app.adminCacheSettingsAPI(patchResponse, patch)
	if patchResponse.Code != http.StatusOK {
		t.Fatalf("PATCH cache settings status = %d, body %s", patchResponse.Code, patchResponse.Body.String())
	}
	if !strings.Contains(patchResponse.Body.String(), `"restart_required":true`) {
		t.Fatalf("PATCH response omitted restart requirement: %s", patchResponse.Body.String())
	}
	if app.configSnapshot().Server.Cache.Type != "redis" || app.configSnapshot().Server.Cache.Prefix != "usenexus-api:" || !app.configSnapshot().Server.Cache.Cluster || len(app.configSnapshot().Server.Cache.ClusterNodes) != 1 {
		t.Fatalf("updated pending cache settings = %+v", app.configSnapshot().Server.Cache)
	}
	loaded, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Cache.Type != "redis" || loaded.Server.Cache.Prefix != "usenexus-api:" || !loaded.Server.Cache.Cluster || len(loaded.Server.Cache.ClusterNodes) != 1 {
		t.Fatalf("persisted cache settings = %+v", loaded.Server.Cache)
	}
}

func TestAdminCacheSettingsAPIRejectsUnknownAndNullSettings(t *testing.T) {
	app := &App{Config: config.Default(), operatorToken: "adm_cache-settings-test-token"}
	for _, test := range []struct {
		name string
		body string
		want int
	}{
		{name: "unknown top-level", body: `{"password":"secret"}`, want: http.StatusBadRequest},
		{name: "unknown cache key", body: `{"cache":{"unknown":true}}`, want: http.StatusBadRequest},
		{name: "null cache value", body: `{"cache":{"type":null}}`, want: http.StatusBadRequest},
		{name: "invalid clear flag", body: `{"cache":{"clear_url":"yes"}}`, want: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/settings/cache", strings.NewReader(test.body))
			request.Header.Set("Authorization", "Bearer "+app.operatorToken)
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			app.adminCacheSettingsAPI(response, request)
			if response.Code != test.want {
				t.Fatalf("PATCH status = %d, want %d: %s", response.Code, test.want, response.Body.String())
			}
		})
	}
}
