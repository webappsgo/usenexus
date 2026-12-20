package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestHTTPRedirectHandlerUsesConfiguredHostsAndPreservesRequestTarget(t *testing.T) {
	cfg := config.Default()
	cfg.Server.FQDN = "stale.example.test"
	cfg.Server.HTTPSPort = 8443
	cfg.Server.SSL.LetsEncrypt.Domains = []string{"custom.example.test"}
	t.Setenv("DOMAIN", "public.example.com")
	app := New(cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", nil)
	request := httptest.NewRequest(http.MethodPost, "http://untrusted.invalid/path?q=one", strings.NewReader("value=two"))
	request.Host = "untrusted.invalid"
	request.RemoteAddr = "198.51.100.25:49152"
	response := httptest.NewRecorder()
	app.HTTPRedirectHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("ordinary HTTP request reached the application handler")
	})).ServeHTTP(response, request)
	if response.Code != http.StatusPermanentRedirect || response.Header().Get("Location") != "https://public.example.com:8443/path?q=one" {
		t.Fatalf("forged-host redirect = %d %q", response.Code, response.Header().Get("Location"))
	}

	request = httptest.NewRequest(http.MethodGet, "http://custom.example.test/path", nil)
	request.Host = "custom.example.test:80"
	request.RemoteAddr = "198.51.100.25:49152"
	response = httptest.NewRecorder()
	app.HTTPRedirectHandler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("configured domain request reached the application handler")
	})).ServeHTTP(response, request)
	if response.Code != http.StatusPermanentRedirect || response.Header().Get("Location") != "https://public.example.com:8443/path" {
		t.Fatalf("unlisted certificate-domain redirect = %d %q", response.Code, response.Header().Get("Location"))
	}

	cfg.Server.HTTPSPort = 443
	app = New(cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", nil)
	request = httptest.NewRequest(http.MethodGet, "http://example.test/path", nil)
	request.RemoteAddr = "198.51.100.25:49152"
	response = httptest.NewRecorder()
	app.HTTPRedirectHandler(http.NotFoundHandler()).ServeHTTP(response, request)
	if got := response.Header().Get("Location"); got != "https://public.example.com/path" {
		t.Fatalf("default HTTPS port was not omitted: %q", got)
	}
}

func TestHTTPRedirectHandlerServesACMEAndLoopbackRequestsOverHTTP(t *testing.T) {
	t.Setenv("DOMAIN", "")
	cfg := config.Default()
	cfg.Server.FQDN = "stale.example.test"
	cfg.Server.HTTPSPort = 8443
	app := New(cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", nil)
	handler := app.HTTPRedirectHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	for _, test := range []struct {
		name       string
		path       string
		remoteAddr string
	}{
		{name: "ACME HTTP-01", path: "/.well-known/acme-challenge/test-token", remoteAddr: "198.51.100.25:49152"},
		{name: "loopback health check", path: "/server/healthz", remoteAddr: "127.0.0.1:49152"},
		{name: "IPv6 loopback", path: "/server/healthz", remoteAddr: "[::1]:49152"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://untrusted.invalid"+test.path, nil)
			request.Host = "untrusted.invalid"
			request.RemoteAddr = test.remoteAddr
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusAccepted || response.Header().Get("Location") != "" {
				t.Fatalf("HTTP exception response = %d location %q", response.Code, response.Header().Get("Location"))
			}
		})
	}
}

func TestLoopbackPeerRecognizesOnlyLoopbackAddresses(t *testing.T) {
	for _, test := range []struct {
		remote string
		want   bool
	}{
		{remote: "127.0.0.1:8080", want: true},
		{remote: "[::1]:8080", want: true},
		{remote: "198.51.100.10:8080"},
		{remote: "invalid"},
	} {
		if got := loopbackPeer(test.remote); got != test.want {
			t.Errorf("loopbackPeer(%q) = %v, want %v", test.remote, got, test.want)
		}
	}
}
