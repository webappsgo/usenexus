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

func TestWellKnownAndRobotsPagesUseConfiguredValues(t *testing.T) {
	t.Setenv("DOMAIN", "usenexus.example.com")
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	cfg := config.Default()
	cfg.Web.Robots = config.RobotsConfig{Allow: []string{"/", "/api"}, Deny: []string{"/private"}}
	cfg.Web.Security.Expires = "2030-01-01"
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	for _, testCase := range []struct {
		path     string
		contains []string
	}{
		{path: "/robots.txt", contains: []string{"Allow: /", "Allow: /api", "Disallow: /private", "Sitemap:"}},
		{path: "/.well-known/security.txt", contains: []string{"Contact: https://github.com/webappsgo/usenexus/security/advisories/new", "Policy:", "Expires: 2030-01-01T00:00:00Z"}},
		{path: "/llms.txt", contains: []string{"## API", "## Endpoints", "POST /server/mcp", "## Capabilities", "## Contact"}},
		{path: "/.well-known/llms.txt", contains: []string{"# usenexus", "## Endpoints"}},
	} {
		request := negotiatedTestRequest(http.MethodGet, testCase.path, nil)
		request.Host = "usenexus.example.com"
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d: %s", testCase.path, response.Code, response.Body.String())
		}
		for _, expected := range testCase.contains {
			if !strings.Contains(response.Body.String(), expected) {
				t.Errorf("GET %s response omitted %q: %s", testCase.path, expected, response.Body.String())
			}
		}
	}
}

func TestAdminWebPagesRequireAdministratorSession(t *testing.T) {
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
	request := httptest.NewRequest(http.MethodGet, "/server/administration/web", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "/server/auth/login?admin=1") {
		t.Fatalf("unauthenticated administrator web settings returned %d and Location %q", response.Code, response.Header().Get("Location"))
	}
}
