package server

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestRecoverMiddlewareReturnsSafeHTMLFallback(t *testing.T) {
	handler := RecoverMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Request-ID", "550e8400-e29b-41d4-a716-446655440000")
		panic("sensitive internal detail")
	}))
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusInternalServerError || response.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("panic response = %d %q", response.Code, response.Header().Get("Content-Type"))
	}
	for _, marker := range []string{"<!doctype html>", "<main>", "<h1>500 Internal Server Error</h1>", "Request ID: 550e8400-e29b-41d4-a716-446655440000", `href="/">Home</a>`} {
		if !strings.Contains(body, marker) {
			t.Errorf("fallback error omitted %q: %s", marker, body)
		}
	}
	if strings.Contains(body, "sensitive internal detail") {
		t.Fatalf("fallback error exposed panic content: %s", body)
	}
}

func TestRecoverMiddlewareWritesStackOnlyForDevelopment(t *testing.T) {
	for _, test := range []struct {
		mode      string
		wantStack bool
	}{
		{mode: "production"},
		{mode: "development", wantStack: true},
		{mode: "debug", wantStack: true},
	} {
		t.Run(test.mode, func(t *testing.T) {
			var logs bytes.Buffer
			var stack, requestID string
			cfg := config.Default()
			cfg.Server.Mode = test.mode
			app := &App{Config: cfg, Logger: slog.New(slog.NewTextHandler(&logs, nil)), PanicStackLogger: func(id, value string) { requestID, stack = id, value }}
			handler := app.recoverMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Request-ID", "550e8400-e29b-41d4-a716-446655440000")
				panic("sensitive panic value")
			}))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
			if response.Code != http.StatusInternalServerError {
				t.Fatalf("panic response = %d, want 500", response.Code)
			}
			if !strings.Contains(response.Body.String(), `class="theme-dark"`) || !strings.Contains(response.Body.String(), "Request ID: 550e8400-e29b-41d4-a716-446655440000") {
				t.Fatalf("panic response is not themed or lacks the request ID: %s", response.Body.String())
			}
			if (stack != "") != test.wantStack {
				t.Fatalf("stack logger called = %t, want %t", stack != "", test.wantStack)
			}
			if requestID != "" && requestID != "550e8400-e29b-41d4-a716-446655440000" {
				t.Fatalf("stack request ID = %q", requestID)
			}
			if test.wantStack && requestID != "550e8400-e29b-41d4-a716-446655440000" {
				t.Fatalf("stack request ID = %q, want propagated request ID", requestID)
			}
			if strings.Contains(logs.String(), "sensitive panic value") || strings.Contains(logs.String(), "stack=") {
				t.Fatalf("panic log leaked the value or stack: %s", logs.String())
			}
		})
	}
}

func TestRecoverMiddlewareReturnsCanonicalJSONFallback(t *testing.T) {
	handler := RecoverMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Request-ID", "550e8400-e29b-41d4-a716-446655440000")
		panic("failure")
	}))
	request := httptest.NewRequest(http.MethodGet, "/api/v1/resource", nil)
	request.Header.Set("Accept", "*/*")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusInternalServerError || response.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("panic JSON response = %d %q", response.Code, response.Header().Get("Content-Type"))
	}
	if !strings.Contains(body, `"ok":false`) || !strings.Contains(body, `"error":"SERVER_ERROR"`) || !strings.Contains(body, "Request ID: 550e8400-e29b-41d4-a716-446655440000") || strings.Contains(body, `"status"`) {
		t.Fatalf("panic response is not the canonical error envelope: %s", body)
	}
}
