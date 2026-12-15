package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestDebugEndpointsRequireOperatorTokenAndRenderErrors(t *testing.T) {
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
	cfg.Server.DebugEnabled = true
	cfg.Server.OperatorToken = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	cfg.Server.RateLimit.AuthFailures.Requests = 100
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))

	for _, path := range []string{"/debug", "/debug/vars", "/debug/config", "/debug/routes", "/debug/cache", "/debug/db", "/debug/scheduler", "/debug/memory", "/debug/goroutines", "/debug/components", "/debug/error500", "/debug/pprof", "/debug/pprof/heap", "/debug/pprof/cmdline"} {
		t.Run(path, func(t *testing.T) {
			request := negotiatedTestRequest(http.MethodGet, path, nil)
			response := httptest.NewRecorder()
			app.Handler().ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("unauthenticated GET %s returned %d", path, response.Code)
			}
		})
	}

	for _, header := range []string{"Bearer wrong-token", "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV", ""} {
		request := negotiatedTestRequest(http.MethodGet, "/debug/error500?token="+cfg.Server.OperatorToken, nil)
		if header != "" {
			request.Header.Set("Authorization", header)
		}
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("invalid operator credential %q returned %d", header, response.Code)
		}
	}
	request := negotiatedTestRequest(http.MethodGet, "/debug/config", nil)
	request.Header.Set("Authorization", "Bearer own_test_owner_token")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("owner token returned %d, want %d", response.Code, http.StatusForbidden)
	}

	request = negotiatedTestRequest(http.MethodGet, "/debug/error500", nil)
	request.Header.Set("Authorization", "Bearer "+cfg.Server.OperatorToken)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), "<!doctype html>") || strings.Contains(response.Body.String(), "goroutine ") {
		t.Fatalf("authenticated error route returned %d: %s", response.Code, response.Body.String())
	}

	request = negotiatedTestRequest(http.MethodGet, "/debug/config", nil)
	request.Header.Set("Authorization", "Bearer "+cfg.Server.OperatorToken)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), cfg.Server.OperatorToken) {
		t.Fatalf("sanitized debug configuration leaked credentials: %d %s", response.Code, response.Body.String())
	}

	for _, path := range []string{"/debug/vars", "/debug/routes", "/debug/cache", "/debug/db", "/debug/scheduler", "/debug/memory", "/debug/goroutines", "/debug/components", "/debug/pprof", "/debug/pprof/heap", "/debug/pprof/cmdline"} {
		request := negotiatedTestRequest(http.MethodGet, path, nil)
		request.Header.Set("Authorization", "Bearer "+cfg.Server.OperatorToken)
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Errorf("authenticated GET %s returned %d: %s", path, response.Code, response.Body.String())
		}
		if path == "/debug/routes" && (!strings.Contains(response.Body.String(), `"path":"/debug/config"`) || !strings.Contains(response.Body.String(), `"path":"/debug/pprof/trace"`)) {
			t.Errorf("debug route inventory omitted wrapper routes: %s", response.Body.String())
		}
		if path == "/debug/components" {
			for _, marker := range []string{`title="Component gallery: dark theme, ltr"`, `title="Component gallery: dark theme, rtl"`, `title="Component gallery: light theme, ltr"`, `title="Component gallery: light theme, rtl"`, `srcdoc=`, `Component State Matrix`} {
				if !strings.Contains(response.Body.String(), marker) {
					t.Errorf("component gallery missing %q", marker)
				}
			}
		}
	}
	request = negotiatedTestRequest(http.MethodPost, "/debug/config", nil)
	request.Header.Set("Authorization", "Bearer "+cfg.Server.OperatorToken)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unsupported debug method returned %d, want %d", response.Code, http.StatusMethodNotAllowed)
	}
}

func TestMalformedOperatorTokenFailsDebugAuthenticationClosed(t *testing.T) {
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
	cfg.Server.DebugEnabled = true
	cfg.Server.OperatorTokenInvalid = true
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	for _, request := range []*http.Request{
		negotiatedTestRequest(http.MethodGet, "/debug/config", nil),
		negotiatedTestRequest(http.MethodGet, "/debug/config?token=malformed-token", nil),
	} {
		request.Header.Set("Authorization", "Bearer malformed-token")
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Errorf("malformed operator token allowed debug access: HTTP %d", response.Code)
		}
	}
}

func TestDebugEndpointsAreAbsentWhenDisabled(t *testing.T) {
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
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, negotiatedTestRequest(http.MethodGet, "/debug/error500", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("debug endpoint was exposed while disabled: HTTP %d", response.Code)
	}
}
