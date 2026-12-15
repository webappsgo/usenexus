package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRecoverMiddlewareReturnsSafeHTMLFallback(t *testing.T) {
	handler := RecoverMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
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
	for _, marker := range []string{"<!doctype html>", "<main>", "<h1>500 Internal Server Error</h1>", `href="/">Home</a>`} {
		if !strings.Contains(body, marker) {
			t.Errorf("fallback error omitted %q: %s", marker, body)
		}
	}
	if strings.Contains(body, "sensitive internal detail") {
		t.Fatalf("fallback error exposed panic content: %s", body)
	}
}

func TestRecoverMiddlewareReturnsCanonicalJSONFallback(t *testing.T) {
	handler := RecoverMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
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
	if !strings.Contains(body, `"ok":false`) || !strings.Contains(body, `"error":"SERVER_ERROR"`) || strings.Contains(body, `"status"`) {
		t.Fatalf("panic response is not the canonical error envelope: %s", body)
	}
}
