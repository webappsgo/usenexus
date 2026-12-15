package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestTorHostMatchesConfiguredOnionOnly(t *testing.T) {
	onion := "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwxyz2345.onion"
	for _, test := range []struct {
		host string
		want bool
	}{{onion, true}, {strings.ToUpper(onion) + ":80", true}, {onion + ".invalid", false}, {"other.onion", false}, {"example.test", false}} {
		if got := torHostMatches(test.host, onion); got != test.want {
			t.Errorf("torHostMatches(%q) = %t, want %t", test.host, got, test.want)
		}
	}
}

func TestTorResponseWriterSecuresCookiesAndAdvertisesHTMLOnly(t *testing.T) {
	header := make(http.Header)
	header.Add("Set-Cookie", "session=abc; Path=/; HttpOnly")
	header.Add("Set-Cookie", "theme=dark; Path=/; Secure")
	forceSecureCookies(header)
	cookies := header.Values("Set-Cookie")
	if len(cookies) != 2 || !strings.Contains(cookies[0], "; Secure") || strings.Count(cookies[1], "Secure") != 1 {
		t.Fatalf("secure cookies = %#v", cookies)
	}

	app := &App{Config: config.Default()}
	app.Config.Web.BaseURL = "/prefix"
	request := httptest.NewRequest(http.MethodGet, "http://example.test/groups?q=one", nil)
	request.Header.Set("Accept", "text/html,application/xhtml+xml")
	writer := &torResponseWriter{ResponseWriter: httptest.NewRecorder(), app: app, request: request, onionHost: "abc.onion"}
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.WriteHeader(http.StatusOK)
	if got := writer.Header().Get("Onion-Location"); got != "http://abc.onion/prefix/groups?q=one" {
		t.Fatalf("Onion-Location = %q", got)
	}
	redirect := &torResponseWriter{ResponseWriter: httptest.NewRecorder(), app: app, request: request, onionHost: "abc.onion"}
	redirect.Header().Set("Content-Type", "text/html")
	redirect.WriteHeader(http.StatusSeeOther)
	if got := redirect.Header().Get("Onion-Location"); got != "" {
		t.Fatalf("redirect received Onion-Location %q", got)
	}
	torResponse := &torResponseWriter{ResponseWriter: httptest.NewRecorder(), app: app, request: request, tor: true}
	torResponse.Header().Set("Strict-Transport-Security", "max-age=31536000")
	torResponse.Header().Set("Set-Cookie", "session=abc; Path=/; HttpOnly")
	torResponse.WriteHeader(http.StatusOK)
	if got := torResponse.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("Tor response retained HSTS %q", got)
	}
	if got := torResponse.Header().Get("Set-Cookie"); !strings.Contains(got, "; Secure") {
		t.Fatalf("Tor session cookie was not Secure: %q", got)
	}
	request.URL, _ = url.Parse("http://example.test/api/v1/server/healthz")
	apiWriter := &torResponseWriter{ResponseWriter: httptest.NewRecorder(), app: app, request: request, onionHost: "abc.onion"}
	apiWriter.Header().Set("Content-Type", "text/html")
	if got := apiWriter.onionLocation(http.StatusOK); got != "" {
		t.Fatalf("API response received Onion-Location %q", got)
	}
}

func TestI2PResponseWriterRemovesSecureCookies(t *testing.T) {
	response := httptest.NewRecorder()
	writer := &torResponseWriter{
		ResponseWriter: response,
		i2p:            true,
		secure:         true,
	}
	writer.Header().Add("Set-Cookie", "session=abc; Path=/; Secure; HttpOnly")
	writer.Header().Add("Set-Cookie", "theme=dark; Path=/; HttpOnly")
	writer.WriteHeader(http.StatusOK)
	for _, cookie := range response.Header().Values("Set-Cookie") {
		for _, attribute := range strings.Split(cookie, ";")[1:] {
			if strings.EqualFold(strings.TrimSpace(attribute), "secure") {
				t.Fatalf("I2P cookie retained Secure: %q", cookie)
			}
		}
	}
}
