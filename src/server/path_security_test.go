package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPathSecurityMiddlewareRejectsTraversalAndNormalizesSlashes(t *testing.T) {
	for _, test := range []struct {
		name       string
		path       string
		rawPath    string
		wantStatus int
		wantPath   string
	}{
		{name: "normalizes repeated slashes", path: "/server//admin/", wantStatus: http.StatusNoContent, wantPath: "/server/admin/"},
		{name: "rejects decoded traversal", path: "/server/../secret", wantStatus: http.StatusBadRequest},
		{name: "rejects encoded traversal", path: "/files/../secret", rawPath: "/files/%2e%2e/secret", wantStatus: http.StatusBadRequest},
		{name: "normalizes root", path: "///", wantStatus: http.StatusNoContent, wantPath: "/"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
			request.URL.Path = test.path
			request.URL.RawPath = test.rawPath
			var gotPath string
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath = r.URL.Path
				w.WriteHeader(http.StatusNoContent)
			})
			response := httptest.NewRecorder()
			PathSecurityMiddleware(next).ServeHTTP(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d; body=%q", response.Code, test.wantStatus, strings.TrimSpace(response.Body.String()))
			}
			if test.wantPath != "" && gotPath != test.wantPath {
				t.Fatalf("normalized path = %q, want %q", gotPath, test.wantPath)
			}
		})
	}
}
