package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminOverlaySettingsFormsParseValidAndRejectInvalidValues(t *testing.T) {
	tests := []struct {
		name      string
		form      url.Values
		valid     bool
		wantField string
	}{
		{
			name:  "valid Tor values trim text and parse boundaries",
			form:  url.Values{"max_circuits": {"1"}, "circuit_timeout": {"10"}, "bootstrap_timeout": {"30"}, "max_streams_per_circuit": {"10"}, "num_intro_points": {"3"}, "virtual_port": {"65535"}, "bandwidth_rate": {" 1 MB "}, "bandwidth_burst": {"1 MB"}, "max_monthly_bandwidth": {"unlimited"}, "use_network": {"on"}, "safe_logging": {"on"}},
			valid: true,
		},
		{
			name:      "invalid Tor number and bandwidth",
			form:      url.Values{"max_circuits": {"0"}, "circuit_timeout": {"bad"}, "bootstrap_timeout": {"30"}, "max_streams_per_circuit": {"10"}, "num_intro_points": {"3"}, "virtual_port": {"65535"}, "bandwidth_rate": {"broken"}, "bandwidth_burst": {"1 MB"}, "max_monthly_bandwidth": {"unlimited"}},
			wantField: "circuit_timeout",
		},
		{
			name:  "valid I2P zero length boundary and checked toggle",
			form:  url.Values{"enabled": {"on"}, "binary": {" /usr/bin/i2pd "}, "sam_address": {" 127.0.0.1:7656 "}, "virtual_port": {"1"}, "inbound_length": {"0"}, "outbound_length": {"0"}, "inbound_quantity": {"1"}, "outbound_quantity": {"1"}, "signature_type": {"7"}, "bootstrap_timeout": {"30"}},
			valid: true,
		},
		{
			name:      "invalid I2P negative value",
			form:      url.Values{"enabled": {"on"}, "binary": {"i2pd"}, "sam_address": {"127.0.0.1:7656"}, "virtual_port": {"0"}, "inbound_length": {"-1"}, "outbound_length": {"0"}, "inbound_quantity": {"1"}, "outbound_quantity": {"1"}, "signature_type": {"7"}, "bootstrap_timeout": {"30"}},
			wantField: "virtual_port",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(test.form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			switch {
			case strings.Contains(test.name, "Tor"):
				settings, validation := parseAdminTorSettingsForm(r, config.Default().Server.Tor)
				if (len(validation) == 0) != test.valid {
					t.Fatalf("Tor validation = %+v, valid=%v", validation, test.valid)
				}
				if test.wantField != "" && !hasTorValidationField(validation, test.wantField) {
					t.Fatalf("Tor validation omitted %q: %+v", test.wantField, validation)
				}
				if test.valid && (!settings.UseNetwork || !settings.SafeLogging || settings.VirtualPort != 65535 && settings.VirtualPort != 1) {
					t.Fatalf("Tor settings were not parsed: %+v", settings)
				}
			default:
				settings, validation := parseAdminI2PSettingsForm(r, config.Default().Server.I2P)
				if (len(validation) == 0) != test.valid {
					t.Fatalf("I2P validation = %+v, valid=%v", validation, test.valid)
				}
				if test.wantField != "" && !hasI2PValidationField(validation, test.wantField) {
					t.Fatalf("I2P validation omitted %q: %+v", test.wantField, validation)
				}
				if test.valid && (!settings.Enabled || settings.Binary != "/usr/bin/i2pd" || settings.SAMAddress != "127.0.0.1:7656" || settings.InboundLength != 0) {
					t.Fatalf("I2P settings were not parsed: %+v", settings)
				}
			}
		})
	}
}

func hasTorValidationField(errors []config.TorValidationError, field string) bool {
	for _, err := range errors {
		if err.Field == field {
			return true
		}
	}
	return false
}

func hasI2PValidationField(errors []config.I2PValidationError, field string) bool {
	for _, err := range errors {
		if err.Field == field {
			return true
		}
	}
	return false
}

func TestAdminOverlayReadTokenCanReadButCannotChangeSettings(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "overlay-admin", Email: "overlay@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "overlay-admin")
	if err != nil {
		t.Fatal(err)
	}
	const token = "adm_overlay-read-token"
	if err := app.Store.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: admin.ID, Name: "overlay read", TokenHash: service.HashToken(token), TokenPrefix: token[:12], Scope: "read"}); err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"tor", "i2p"} {
		t.Run(network, func(t *testing.T) {
			path := "/api/v1/server/administration/network/" + network
			get := negotiatedTestRequest(http.MethodGet, path, nil)
			get.Header.Set("Authorization", "Bearer "+token)
			response := httptest.NewRecorder()
			app.Handler().ServeHTTP(response, get)
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"config"`) || !strings.Contains(response.Body.String(), `"status"`) {
				t.Fatalf("read-only GET returned %d: %s", response.Code, response.Body.String())
			}
			patch := negotiatedTestRequest(http.MethodPatch, path, strings.NewReader(`{"enabled":true}`))
			patch.Header.Set("Authorization", "Bearer "+token)
			patch.Header.Set("Content-Type", "application/json")
			blocked := httptest.NewRecorder()
			app.Handler().ServeHTTP(blocked, patch)
			if blocked.Code != http.StatusForbidden {
				t.Fatalf("read-only PATCH returned %d: %s", blocked.Code, blocked.Body.String())
			}
			validatePath := path + "/validate"
			for _, validationCase := range []struct {
				body       string
				wantStatus int
			}{
				{body: `{}`, wantStatus: http.StatusOK},
				{body: `{"virtual_port":0}`, wantStatus: http.StatusUnprocessableEntity},
			} {
				validate := negotiatedTestRequest(http.MethodPost, validatePath, strings.NewReader(validationCase.body))
				validate.Header.Set("Authorization", "Bearer "+token)
				validate.Header.Set("Content-Type", "application/json")
				validated := httptest.NewRecorder()
				app.Handler().ServeHTTP(validated, validate)
				if validated.Code != validationCase.wantStatus {
					t.Fatalf("settings validation for %s returned %d: %s", validationCase.body, validated.Code, validated.Body.String())
				}
			}
		})
	}
}

func TestAdminI2PPageRendersNoJavaScriptStateAndProtectedForm(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "overlay-page-admin", Email: "page@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "overlay-page-admin")
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrf := "overlay-page-session", signedTestCSRF(t, app.Store)
	now := time.Now().UTC()
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: now.Add(time.Hour), LastActive: now}); err != nil {
		t.Fatal(err)
	}
	request := negotiatedTestRequest(http.MethodGet, "/server/administration/network/i2p", nil)
	request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("I2P page returned %d: %s", response.Code, body)
	}
	for _, expected := range []string{`method="post"`, `action="/server/administration/network/i2p"`, `name="csrf_token"`, `name="enabled"`, `Save I2P settings`, "disabled"} {
		if !strings.Contains(body, expected) {
			t.Errorf("I2P page omitted %q", expected)
		}
	}
}

func TestAdminTorNoJavaScriptSettingsPostRendersValidationWithoutApplying(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "overlay-tor-admin", Email: "tor@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "overlay-tor-admin")
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrf := "overlay-tor-session", signedTestCSRF(t, app.Store)
	now := time.Now().UTC()
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: now.Add(time.Hour), LastActive: now}); err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf_token": {csrf}, "max_circuits": {"0"}, "circuit_timeout": {"60"}, "bootstrap_timeout": {"180"},
		"max_streams_per_circuit": {"100"}, "num_intro_points": {"3"}, "virtual_port": {"80"},
		"bandwidth_rate": {"1 MB"}, "bandwidth_burst": {"1 MB"}, "max_monthly_bandwidth": {"unlimited"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/network/tor", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	response := httptest.NewRecorder()
	app.adminTorPage(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "max_circuits") || !strings.Contains(response.Body.String(), `method="post"`) {
		t.Fatalf("invalid Tor form returned %d: %s", response.Code, response.Body.String())
	}
}
