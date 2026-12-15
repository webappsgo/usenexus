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

func TestAdminURLSettingsAPIReadsUpdatesAndPersistsSettings(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app := &App{Config: config.Default(), ConfigPath: configPath, operatorToken: "adm_url-settings-test-token"}
	t.Setenv("DOMAIN", "news.example.test,www.news.example.test")
	get := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/url/settings", nil)
	get.Header.Set("Authorization", "Bearer "+app.operatorToken)
	getResponse := httptest.NewRecorder()
	app.adminURLSettingsAPI(getResponse, get)
	if getResponse.Code != http.StatusOK {
		t.Fatalf("GET URL settings status = %d, body %s", getResponse.Code, getResponse.Body.String())
	}
	var initial struct {
		OK   bool `json:"ok"`
		Data struct {
			Settings map[string]any `json:"settings"`
		} `json:"data"`
	}
	if err := json.Unmarshal(getResponse.Body.Bytes(), &initial); err != nil {
		t.Fatal(err)
	}
	if !initial.OK || initial.Data.Settings["inferred_wildcard"] != "*.example.test" {
		t.Fatalf("GET URL settings response = %+v", initial)
	}
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/url/settings", strings.NewReader(`{"url_detection":{"learning":false,"min_samples":4},"public_origin":"https://news.example.test"}`))
	patch.Header.Set("Authorization", "Bearer "+app.operatorToken)
	patch.Header.Set("Content-Type", "application/json")
	patchResponse := httptest.NewRecorder()
	app.adminURLSettingsAPI(patchResponse, patch)
	if patchResponse.Code != http.StatusOK {
		t.Fatalf("PATCH URL settings status = %d, body %s", patchResponse.Code, patchResponse.Body.String())
	}
	if app.Config.Server.URLDetection.Learning || app.Config.Server.URLDetection.MinSamples != 4 || app.Config.Server.URLDetection.SampleWindow != "5m" || app.Config.Server.PublicOrigin != "https://news.example.test" {
		t.Fatalf("updated runtime URL settings = %+v, public origin %q", app.Config.Server.URLDetection, app.Config.Server.PublicOrigin)
	}
	loaded, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.URLDetection != app.Config.Server.URLDetection || loaded.Server.PublicOrigin != app.Config.Server.PublicOrigin {
		t.Fatalf("persisted URL settings = %+v, public origin %q", loaded.Server.URLDetection, loaded.Server.PublicOrigin)
	}
}

func TestAdminURLSettingsAPIRejectsReadonlyAndInvalidValues(t *testing.T) {
	app := &App{Config: config.Default(), operatorToken: "adm_url-settings-test-token"}
	for _, test := range []struct {
		name string
		body string
		want int
	}{
		{name: "readonly", body: `{"detected_domains":[]}`, want: http.StatusBadRequest},
		{name: "null body", body: `null`, want: http.StatusBadRequest},
		{name: "unknown nested setting", body: `{"url_detection":{"unknown":true}}`, want: http.StatusBadRequest},
		{name: "null nested setting", body: `{"url_detection":{"learning":null}}`, want: http.StatusBadRequest},
		{name: "null public origin", body: `{"public_origin":null}`, want: http.StatusBadRequest},
		{name: "invalid duration", body: `{"url_detection":{"sample_window":"0s"}}`, want: http.StatusUnprocessableEntity},
		{name: "insecure public origin", body: `{"public_origin":"http://news.example.test"}`, want: http.StatusUnprocessableEntity},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/url/settings", strings.NewReader(test.body))
			request.Header.Set("Authorization", "Bearer "+app.operatorToken)
			request.Header.Set("Content-Type", "application/json")
			response := httptest.NewRecorder()
			app.adminURLSettingsAPI(response, request)
			if response.Code != test.want {
				t.Fatalf("PATCH status = %d, want %d: %s", response.Code, test.want, response.Body.String())
			}
		})
	}
}

func TestChangedURLSettingKeysNamesOnlyUpdatedValues(t *testing.T) {
	before := config.DefaultURLDetectionConfig()
	after := before
	after.MinSamples++
	after.SampleWindow = "10m"
	keys := changedURLSettingKeys(before, "", after, "https://news.example.test")
	if got, want := strings.Join(keys, ","), "server.public_origin,server.url_detection.min_samples,server.url_detection.sample_window"; got != want {
		t.Fatalf("changed URL settings = %q, want %q", got, want)
	}
}
