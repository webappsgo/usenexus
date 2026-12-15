package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
)

func TestSessionDurationSupportsHumanReadableDays(t *testing.T) {
	for value, want := range map[string]time.Duration{"30d": 30 * 24 * time.Hour, "7d": 7 * 24 * time.Hour, "24h": 24 * time.Hour} {
		got, err := sessionDuration(value, 0)
		if err != nil || got != want {
			t.Errorf("sessionDuration(%q) = %v, %v; want %v", value, got, err, want)
		}
	}
	for _, value := range []string{"0d", "-1d", "3660d", "invalid"} {
		if _, err := sessionDuration(value, 0); err == nil {
			t.Errorf("sessionDuration(%q) accepted an invalid duration", value)
		}
	}
}

func TestSessionCookiePolicyUsesTLSAndTrustedForwardedHTTPS(t *testing.T) {
	app := &App{Config: config.Default()}
	request := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	if !app.sessionCookieSecure(request) {
		t.Fatal("direct TLS request did not set secure session cookies")
	}

	request = httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	request.RemoteAddr = "10.0.0.2:8080"
	request.Header.Set("X-Forwarded-Proto", "https")
	if !app.sessionCookieSecure(request) {
		t.Fatal("trusted TLS-terminating proxy did not set secure session cookies")
	}

	request.RemoteAddr = "198.51.100.2:8080"
	if app.sessionCookieSecure(request) {
		t.Fatal("untrusted forwarding header enabled secure cookie detection")
	}
}
