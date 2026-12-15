package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestFrontendNegotiationUsesPairedAPIRoute(t *testing.T) {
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
	cfg.Server.Metrics.Enabled = false
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))

	frontend := negotiatedTestRequest(http.MethodGet, "/server/healthz", nil)
	frontend.Header.Set("Accept", "application/json")
	frontendResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(frontendResponse, frontend)

	api := negotiatedTestRequest(http.MethodGet, "/api/"+app.Config.Server.APIVersion+"/server/healthz", nil)
	api.Header.Set("Accept", "application/json")
	apiResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(apiResponse, api)
	if frontendResponse.Code != http.StatusOK || frontendResponse.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("frontend JSON response = %d %q", frontendResponse.Code, frontendResponse.Header().Get("Content-Type"))
	}
	var frontendJSON, apiJSON map[string]any
	if err := json.Unmarshal(frontendResponse.Body.Bytes(), &frontendJSON); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(apiResponse.Body.Bytes(), &apiJSON); err != nil {
		t.Fatal(err)
	}
	delete(frontendJSON, "timestamp")
	delete(apiJSON, "timestamp")
	frontendData, err := json.Marshal(frontendJSON)
	if err != nil {
		t.Fatal(err)
	}
	apiData, err := json.Marshal(apiJSON)
	if err != nil {
		t.Fatal(err)
	}
	if string(frontendData) != string(apiData) {
		t.Fatalf("frontend health JSON differs from paired API response:\nfrontend: %s\napi: %s", frontendResponse.Body.String(), apiResponse.Body.String())
	}
}

func TestFrontendRootJSONUsesVersionedAPIRoot(t *testing.T) {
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

	frontend := negotiatedTestRequest(http.MethodGet, "/", nil)
	frontend.Header.Set("Accept", "application/json")
	frontendResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(frontendResponse, frontend)
	api := negotiatedTestRequest(http.MethodGet, "/api/"+app.Config.Server.APIVersion, nil)
	api.Header.Set("Accept", "application/json")
	apiResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(apiResponse, api)
	if frontendResponse.Code != http.StatusOK || frontendResponse.Body.String() != apiResponse.Body.String() {
		t.Fatalf("frontend root JSON differs from paired API root: frontend=%d %s api=%d %s", frontendResponse.Code, frontendResponse.Body.String(), apiResponse.Code, apiResponse.Body.String())
	}
}

func TestFrontendPagesUsePairedAPIs(t *testing.T) {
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
	for _, path := range []string{"/server/about", "/server/help", "/server/privacy", "/server/terms", "/server/auth/login", "/server/auth/register"} {
		t.Run(path, func(t *testing.T) {
			frontend := negotiatedTestRequest(http.MethodGet, path, nil)
			frontend.Header.Set("Accept", "application/json")
			frontendResponse := httptest.NewRecorder()
			app.Handler().ServeHTTP(frontendResponse, frontend)

			apiPath := "/api/" + app.Config.Server.APIVersion + path
			api := negotiatedTestRequest(http.MethodGet, apiPath, nil)
			api.Header.Set("Accept", "application/json")
			apiResponse := httptest.NewRecorder()
			app.Handler().ServeHTTP(apiResponse, api)
			if frontendResponse.Code != http.StatusOK || frontendResponse.Body.String() != apiResponse.Body.String() {
				t.Fatalf("frontend response differs from %s: frontend=%d %s api=%d %s", apiPath, frontendResponse.Code, frontendResponse.Body.String(), apiResponse.Code, apiResponse.Body.String())
			}
		})
	}
}

func TestAPINegotiationSupportsTextAndJSONPriority(t *testing.T) {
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

	request := negotiatedTestRequest(http.MethodGet, "/api/"+app.Config.Server.APIVersion+"/server/healthz.txt", nil)
	request.Header.Set("User-Agent", "curl/8.9.0")
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("text API response = %d %q", response.Code, response.Header().Get("Content-Type"))
	}
	if !strings.Contains(response.Body.String(), "status:") || strings.Contains(response.Body.String(), `"status"`) {
		t.Fatalf("health text response is not flat plain text: %s", response.Body.String())
	}

	jsonRequest := negotiatedTestRequest(http.MethodGet, "/api/"+app.Config.Server.APIVersion+"/server/healthz", nil)
	jsonRequest.Header.Set("User-Agent", "curl/8.9.0")
	jsonRequest.Header.Set("Accept", "application/json")
	jsonResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(jsonResponse, jsonRequest)
	if jsonResponse.Code != http.StatusOK || jsonResponse.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("explicit JSON response = %d %q", jsonResponse.Code, jsonResponse.Header().Get("Content-Type"))
	}
}

func TestFrontendHTTPToolGetsFormattedText(t *testing.T) {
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

	request := negotiatedTestRequest(http.MethodGet, "/", nil)
	request.Header.Set("User-Agent", "curl/8.9.0")
	request.Header.Del("Accept")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("frontend tool response = %d %q", response.Code, response.Header().Get("Content-Type"))
	}
	if strings.Contains(response.Body.String(), "<html") || !strings.Contains(response.Body.String(), "usenexus") {
		t.Fatalf("frontend HTTP tool response was not rendered as readable text: %s", response.Body.String())
	}
}

func TestTextBrowserReceivesServerRenderedNoJSHTML(t *testing.T) {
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

	request := negotiatedTestRequest(http.MethodGet, "/", nil)
	request.Header.Set("User-Agent", "Lynx/2.9.0")
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("text browser response = %d %q", response.Code, response.Header().Get("Content-Type"))
	}
	if strings.Contains(strings.ToLower(response.Body.String()), "<script") {
		t.Fatalf("text browser response contains JavaScript: %s", response.Body.String())
	}
}

func TestMissingUserAgentUsesBrowserHTMLDefaults(t *testing.T) {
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
	request := negotiatedTestRequest(http.MethodGet, "/", nil)
	request.Header.Del("User-Agent")
	request.Header.Del("Accept")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "text/html") || !strings.Contains(response.Body.String(), "<html") {
		t.Fatalf("missing User-Agent response = %d %q %s, want browser HTML", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
}

func TestAPITextSerializerShapes(t *testing.T) {
	tests := []struct {
		name   string
		path   string
		status int
		json   string
		want   string
	}{
		{name: "scalar list", path: "/api/v1/groups", status: http.StatusOK, json: `{"ok":true,"data":["one","two"],"count":2}`, want: "OK: 2 items found\none\ntwo\n"},
		{name: "object with nested fields", path: "/api/v1/groups/comp.test", status: http.StatusOK, json: `{"ok":true,"message":"Retrieved successfully","data":{"name":"comp.test","stats":{"members":3}}}`, want: "OK: Retrieved successfully\nname: comp.test\nstats.members: 3\n"},
		{name: "error", path: "/api/v1/groups/missing", status: http.StatusNotFound, json: `{"ok":false,"error":"NOT_FOUND","message":"Missing group."}`, want: "ERROR: NOT_FOUND: Missing group.\n"},
		{name: "health on service unavailable", path: "/api/v1/server/healthz", status: http.StatusServiceUnavailable, json: `{"status":"unhealthy","checks":{"database":"error"}}`, want: "status: unhealthy\nchecks.database: error\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := string(apiJSONToText(test.path, test.status, []byte(test.json)))
			if got != test.want {
				t.Fatalf("apiJSONToText() = %q, want %q", got, test.want)
			}
		})
	}
}
