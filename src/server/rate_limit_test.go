package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestHTTPRateLimitRejectsExcessWrites(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))

	for requestNumber := 1; requestNumber <= 11; requestNumber++ {
		request := negotiatedTestRequest(http.MethodPost, "/does-not-exist", nil)
		request.RemoteAddr = "198.51.100.24:45123"
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if requestNumber <= 10 && response.Code != http.StatusNotFound {
			t.Fatalf("write %d returned %d, expected 404", requestNumber, response.Code)
		}
		if requestNumber == 11 {
			if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" || response.Body.String() != "{\"ok\":false,\"error\":\"RATE_LIMITED\",\"message\":\"Too many requests\"}\n" {
				t.Fatalf("write 11 returned %d without retry timing", response.Code)
			}
		}
	}
}

func TestHTTPGlobalRateLimitIsPerClient(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	settings := config.Default()
	settings.Server.RateLimit.GlobalBurst = 1
	app := New(settings, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	for _, test := range []struct {
		ip   string
		want int
	}{{ip: "198.51.100.25:45123", want: http.StatusNotFound}, {ip: "198.51.100.25:45123", want: http.StatusTooManyRequests}, {ip: "198.51.100.26:45123", want: http.StatusNotFound}} {
		request := negotiatedTestRequest(http.MethodPost, "/does-not-exist", nil)
		request.RemoteAddr = test.ip
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != test.want {
			t.Fatalf("client %s returned %d, want %d", test.ip, response.Code, test.want)
		}
	}
}

func TestHTTPAuthenticationFailuresLockOutClient(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	for attempt := 0; attempt < 5; attempt++ {
		request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(`{"identifier":"missing@example.test","password":"wrong"}`))
		request.Header.Set("Content-Type", "application/json")
		request.RemoteAddr = "203.0.113.44:45123"
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("login failure %d returned %d: %s", attempt+1, response.Code, response.Body.String())
		}
	}
	request := negotiatedTestRequest(http.MethodGet, "/server/healthz", nil)
	request.RemoteAddr = "203.0.113.44:45123"
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("request after five authentication failures returned %d: %s", response.Code, response.Body.String())
	}
}

func TestLoginRateLimitIsPerIPAndIdentifier(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	settings := config.Default()
	settings.Server.RateLimit.Auth.Login.Requests = 2
	settings.Server.RateLimit.AuthFailures.Requests = 20
	app := New(settings, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	requestLogin := func(identifier string) int {
		raw := `{"identifier":"` + identifier + `","password":"wrong"}`
		request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(raw))
		request.Header.Set("Content-Type", "application/json")
		request.RemoteAddr = "203.0.113.45:45123"
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response.Code
	}
	for attempt := 0; attempt < 2; attempt++ {
		if got := requestLogin("first-user"); got != http.StatusUnauthorized {
			t.Fatalf("login attempt %d returned %d, want unauthorized", attempt+1, got)
		}
	}
	if got := requestLogin("first-user"); got != http.StatusTooManyRequests {
		t.Fatalf("third login attempt for one identifier returned %d, want rate limited", got)
	}
	if got := requestLogin("second-user"); got != http.StatusUnauthorized {
		t.Fatalf("login for another identifier on the same IP returned %d, want unauthorized", got)
	}
}

func TestAllowlistedAddressBypassesRateLimitButStillReachesRoutes(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	settings := config.Default()
	settings.Server.RateLimit.GlobalBurst = 1
	settings.Server.Security.Allowlist = []config.IPAllowlistEntry{{CIDR: "203.0.113.7/32", Description: "trusted monitor"}}
	app := New(settings, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	for attempt := 0; attempt < 2; attempt++ {
		request := negotiatedTestRequest(http.MethodPost, "/missing", nil)
		request.RemoteAddr = "203.0.113.7:1234"
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusNotFound {
			t.Fatalf("allowlisted request %d returned %d", attempt+1, response.Code)
		}
	}
}

func TestGeoIPLookupFailureDoesNotRejectRequest(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	settings := config.Default()
	settings.Server.GeoIP.AllowCountries = []string{"US"}
	app := New(settings, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request := negotiatedTestRequest(http.MethodGet, "/server/healthz", nil)
	request.RemoteAddr = "8.8.8.8:1234"
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("request with unavailable GeoIP data returned %d", response.Code)
	}
}
