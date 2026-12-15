package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestAPITextFallbackTransformsErrorsAndPreservesHealthPayloads(t *testing.T) {
	app := &App{Config: config.Default()}
	for _, test := range []struct {
		name        string
		path        string
		status      int
		contentType string
		body        string
		wantType    string
		wantBody    string
	}{
		{name: "API error", path: "/api/v1/groups", status: http.StatusUnprocessableEntity, contentType: "application/json", body: `{"error":"INVALID","message":"bad group"}`, wantType: "text/plain; charset=utf-8", wantBody: "ERROR:"},
		{name: "plain API error", path: "/api/v1/groups", status: http.StatusServiceUnavailable, contentType: "text/plain", body: "backend detail", wantType: "text/plain; charset=utf-8", wantBody: "INTERNAL_ERROR"},
		{name: "health error", path: "/api/v1/server/healthz", status: http.StatusServiceUnavailable, contentType: "text/html", body: "maintenance", wantType: "text/html", wantBody: "maintenance"},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", test.contentType)
				w.Header().Set("Content-Length", "999")
				w.Header().Set("ETag", `"before"`)
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			})
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Header.Set("Accept", "text/plain")
			response := httptest.NewRecorder()
			app.apiTextFallbackMiddleware(handler).ServeHTTP(response, request)
			if response.Code != test.status || response.Header().Get("Content-Type") != test.wantType || !strings.Contains(response.Body.String(), test.wantBody) {
				t.Fatalf("text fallback response = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
			}
			vary := strings.ToLower(strings.Join(response.Header().Values("Vary"), ","))
			if !strings.Contains(vary, "accept") || !strings.Contains(vary, "user-agent") {
				t.Fatalf("Vary header = %q", vary)
			}
			if test.name == "API error" && (response.Header().Get("Content-Length") != "" || response.Header().Get("ETag") != "") {
				t.Fatal("transformed response retained stale representation headers")
			}
		})
	}
}
