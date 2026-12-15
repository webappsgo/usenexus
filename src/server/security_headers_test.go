package server

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
)

func TestSecurityHeadersUseConfiguredDefaultsAndRequireHTTPSForHSTS(t *testing.T) {
	app := &App{Config: config.Default()}
	app.Config.Web.CSP.ReportsEnabled = false
	for _, test := range []struct {
		name     string
		secure   bool
		wantHSTS string
	}{
		{name: "plain HTTP"},
		{name: "HTTPS", secure: true, wantHSTS: "max-age=63072000; includeSubDomains; preload"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
			if test.secure {
				request.TLS = &tls.ConnectionState{}
			}
			response := httptest.NewRecorder()
			app.securityHeaders(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(response, request)

			for name, want := range map[string]string{
				"X-Frame-Options":                   "SAMEORIGIN",
				"X-XSS-Protection":                  "1; mode=block",
				"Cross-Origin-Opener-Policy":        "unsafe-none",
				"Cross-Origin-Embedder-Policy":      "unsafe-none",
				"Cross-Origin-Resource-Policy":      "cross-origin",
				"X-Permitted-Cross-Domain-Policies": "none",
			} {
				if got := response.Header().Get(name); got != want {
					t.Errorf("%s = %q, want %q", name, got, want)
				}
			}
			if got := response.Header().Get("Strict-Transport-Security"); got != test.wantHSTS {
				t.Errorf("HSTS = %q, want %q", got, test.wantHSTS)
			}
			var nel map[string]any
			if err := json.Unmarshal([]byte(response.Header().Get("NEL")), &nel); err != nil {
				t.Fatalf("NEL header is invalid JSON: %v", err)
			}
			if nel["max_age"] != float64(2592000) || nel["include_subdomains"] != true || nel["failure_fraction"] != float64(1) {
				t.Errorf("NEL header = %#v", nel)
			}
			if response.Header().Get("Reporting-Endpoints") == "" || len(response.Header().Values("Report-To")) != 2 {
				t.Errorf("reporting endpoints missing with CSP reporting disabled: headers=%v", response.Header())
			}
		})
	}
}

func TestSecurityHeadersCanDisableNELAndHSTS(t *testing.T) {
	app := &App{Config: config.Default()}
	app.Config.Web.CSP.ReportsEnabled = false
	app.Config.Web.Headers.NEL.Enabled = false
	app.Config.Web.HSTS.Enabled = false
	request := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	response := httptest.NewRecorder()
	app.securityHeaders(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(response, request)
	if response.Header().Get("NEL") != "" {
		t.Fatalf("disabled NEL was emitted: %q", response.Header().Get("NEL"))
	}
	if response.Header().Get("Strict-Transport-Security") != "" {
		t.Fatalf("disabled HSTS was emitted: %q", response.Header().Get("Strict-Transport-Security"))
	}
}

func TestClearSiteDataHonorsLifecycleSettingsAndExecutionContextOption(t *testing.T) {
	app := &App{Config: config.Default()}
	app.Config.Web.Headers.ClearSiteData.OnLogout = false
	logout := httptest.NewRecorder()
	app.setClearSiteData(logout, "logout", "cache", "storage")
	if got := logout.Header().Get("Clear-Site-Data"); got != "" {
		t.Fatalf("disabled logout clearing emitted %q", got)
	}

	app.Config.Web.Headers.ClearSiteData.ExecutionContexts = true
	withdrawal := httptest.NewRecorder()
	app.setClearSiteData(withdrawal, "consent_withdrawal", "cache", "storage")
	if got, want := withdrawal.Header().Get("Clear-Site-Data"), `"cache", "storage", "executionContexts"`; got != want {
		t.Fatalf("consent withdrawal Clear-Site-Data = %q, want %q", got, want)
	}
}

func TestCSRFCookieSecureSettingControlsBothAuthenticationCookies(t *testing.T) {
	app := &App{Config: config.Default()}
	request := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	request.TLS = &tls.ConnectionState{}
	app.Config.Server.CSRF.Secure = "false"

	for _, setCookie := range []func(http.ResponseWriter){
		func(w http.ResponseWriter) { app.setCSRFCookie(w, request, "admin-token", time.Now().Add(time.Hour)) },
		func(w http.ResponseWriter) {
			app.setUserCSRFCookie(w, request, "user-token", time.Now().Add(time.Hour))
		},
	} {
		response := httptest.NewRecorder()
		setCookie(response)
		cookies := response.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Secure || cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
			t.Errorf("CSRF cookie attributes = %+v", cookies)
		}
	}
	app.Config.Server.CSRF.Secure = "true"
	response := httptest.NewRecorder()
	app.setUserCSRFCookie(response, httptest.NewRequest(http.MethodGet, "http://example.test/", nil), "user-token", time.Now().Add(time.Hour))
	if cookies := response.Result().Cookies(); len(cookies) != 1 || !cookies[0].Secure {
		t.Errorf("forced secure CSRF cookie = %+v", cookies)
	}
}

func TestCSRFEnablementAndExemptPathScopes(t *testing.T) {
	app := &App{Config: config.Default()}
	app.Config.Server.CSRF.ExemptPaths = []string{"/server/auth/callback/**"}
	for _, test := range []struct {
		path string
		want bool
	}{
		{path: "/server/groups", want: true},
		{path: "/server/auth/callback/oidc/complete", want: false},
		{path: "/api/v1/groups", want: false},
	} {
		request := httptest.NewRequest(http.MethodPost, test.path, nil)
		if got := app.csrfRequired(request); got != test.want {
			t.Errorf("CSRF required for %s = %t, want %t", test.path, got, test.want)
		}
	}
	app.Config.Server.CSRF.Enabled = false
	if app.csrfRequired(httptest.NewRequest(http.MethodPost, "/server/groups", nil)) {
		t.Fatal("disabled CSRF configuration still requires a token")
	}
}
