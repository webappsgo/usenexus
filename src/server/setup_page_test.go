package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestSetupPageGETShowsTokenFormWithoutIssuingCSRF(t *testing.T) {
	app := newPreferenceTestApp(t)
	digest := sha256.Sum256([]byte("0123456789abcdef0123456789abcdef"))
	app.SetupToken = hex.EncodeToString(digest[:])
	request := httptest.NewRequest(http.MethodGet, "/server/admin/setup", nil)
	response := httptest.NewRecorder()
	app.setupPage(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `name="setup_token"`) || !strings.Contains(response.Body.String(), `class="admin-footer"`) {
		t.Fatalf("setup page GET returned %d or omitted token form", response.Code)
	}
	if strings.Contains(response.Body.String(), `name="csrf_token"`) || len(response.Result().Cookies()) != 0 {
		t.Fatal("initial setup token form issued CSRF state")
	}
}

func TestSetupPageGETShowsUnavailableOrCompletedState(t *testing.T) {
	t.Run("token is not pending", func(t *testing.T) {
		app := newPreferenceTestApp(t)
		request := httptest.NewRequest(http.MethodGet, "/server/admin/setup", nil)
		response := httptest.NewRecorder()
		app.setupPage(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Setup is unavailable") || strings.Contains(response.Body.String(), `name="setup_token"`) {
			t.Fatalf("unavailable setup GET returned %d or showed token entry", response.Code)
		}
	})

	t.Run("setup is complete", func(t *testing.T) {
		app := newPreferenceTestApp(t)
		if err := app.saveSetupProgress(context.Background(), setupProgress{Step: 6, Completed: true}); err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodGet, "/server/admin/setup", nil)
		response := httptest.NewRecorder()
		app.setupPage(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Setup is complete") || strings.Contains(response.Body.String(), `name="setup_token"`) {
			t.Fatalf("completed setup GET returned %d or showed token entry", response.Code)
		}
	})
}

func TestSetupPagePOSTRendersFirstStepAtSameURL(t *testing.T) {
	app := newPreferenceTestApp(t)
	const token = "0123456789abcdef0123456789abcdef"
	digest := sha256.Sum256([]byte(token))
	app.SetupToken = hex.EncodeToString(digest[:])
	values := url.Values{"setup_token": {token}}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/setup", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	app.setupPage(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Location") != "" {
		t.Fatalf("setup token POST returned %d with redirect %q", response.Code, response.Header().Get("Location"))
	}
	body := response.Body.String()
	if !strings.Contains(body, `action="/server/admin/setup/account"`) || !strings.Contains(body, `name="setup_token" value="`+token+`"`) || !strings.Contains(body, `name="csrf_token"`) {
		t.Fatal("setup token POST did not render the first wizard form with its hidden credential")
	}
	if len(response.Result().Cookies()) == 0 || response.Result().Cookies()[0].Name != "usenexus_csrf" {
		t.Fatal("validated setup token did not issue CSRF state for subsequent forms")
	}
}

func TestSetupPageUsesStepRoutesAndReplacesUnacknowledgedToken(t *testing.T) {
	app := newPreferenceTestApp(t)
	const token = "0123456789abcdef0123456789abcdef"
	digest := sha256.Sum256([]byte(token))
	app.SetupToken = hex.EncodeToString(digest[:])
	post := func(path string, values url.Values, csrf string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if csrf != "" {
			request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrf})
		}
		response := httptest.NewRecorder()
		app.setupPage(response, request)
		return response
	}
	verified := post("/server/admin/setup", url.Values{"setup_token": {token}}, "")
	if verified.Code != http.StatusOK || !strings.Contains(verified.Body.String(), `action="/server/admin/setup/account"`) {
		t.Fatalf("setup verification returned %d or wrong account action", verified.Code)
	}
	var csrf string
	for _, cookie := range verified.Result().Cookies() {
		if cookie.Name == "usenexus_csrf" {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("setup verification did not issue CSRF state for later actions")
	}
	account := url.Values{"csrf_token": {csrf}, "setup_token": {token}, "username": {"steward"}, "email": {"admin@example.test"}, "password": {"CorrectHorseBattery9"}, "confirm_password": {"CorrectHorseBattery9"}}
	accountResponse := post("/server/admin/setup/account", account, csrf)
	if accountResponse.Code != http.StatusOK || !strings.Contains(accountResponse.Body.String(), `action="/server/admin/setup/token"`) {
		t.Fatalf("account action returned %d or wrong token action", accountResponse.Code)
	}
	tokenResponse := post("/server/admin/setup/token", url.Values{"csrf_token": {csrf}, "setup_token": {token}}, csrf)
	if tokenResponse.Code != http.StatusOK || !strings.Contains(tokenResponse.Body.String(), `action="/server/admin/setup/config"`) || !strings.Contains(tokenResponse.Body.String(), `name="token_ack"`) {
		t.Fatalf("token action returned %d or omitted configuration acknowledgement", tokenResponse.Code)
	}
	oldToken := setupPageToken(t, tokenResponse.Body.String())
	configResponse := post("/server/admin/setup/config", url.Values{"csrf_token": {csrf}, "setup_token": {token}}, csrf)
	if configResponse.Code != http.StatusOK || strings.Contains(configResponse.Body.String(), oldToken) {
		t.Fatalf("missing token acknowledgement returned %d or repeated the old token", configResponse.Code)
	}
	if replacement := setupPageToken(t, configResponse.Body.String()); replacement == oldToken {
		t.Fatal("missing token acknowledgement did not replace the disclosed token")
	}
}

func setupPageToken(t *testing.T, body string) string {
	t.Helper()
	const marker = `id="setup-api-token" rows="3" readonly>`
	start := strings.Index(body, marker)
	if start < 0 {
		t.Fatal("setup page omitted the one-time API token")
	}
	start += len(marker)
	end := strings.Index(body[start:], "</textarea>")
	if end < 0 || end == 0 {
		t.Fatal("setup page rendered an empty API token")
	}
	return body[start : start+end]
}

func TestSetupPageRejectsInvalidSetupToken(t *testing.T) {
	app := newPreferenceTestApp(t)
	const token = "0123456789abcdef0123456789abcdef"
	digest := sha256.Sum256([]byte(token))
	app.SetupToken = hex.EncodeToString(digest[:])
	for _, tc := range []struct {
		name  string
		token string
	}{{name: "invalid token", token: "ffffffffffffffffffffffffffffffff"}, {name: "missing token", token: ""}} {
		t.Run(tc.name, func(t *testing.T) {
			values := url.Values{"setup_token": {tc.token}}
			request := httptest.NewRequest(http.MethodPost, "/server/admin/setup", strings.NewReader(values.Encode()))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			response := httptest.NewRecorder()
			app.setupPage(response, request)
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "name=\"setup_token\"") {
				t.Fatalf("invalid request returned %d or failed to render token form", response.Code)
			}
			hasAdmin, err := app.Store.HasAdmin(request.Context())
			if err != nil || hasAdmin {
				t.Fatalf("invalid request changed administrator state: hasAdmin=%v err=%v", hasAdmin, err)
			}
		})
	}
}

func TestSetupPageInvalidTOTPCodeKeepsEnrollmentAvailable(t *testing.T) {
	app := newPreferenceTestApp(t)
	const token = "0123456789abcdef0123456789abcdef"
	digest := sha256.Sum256([]byte(token))
	app.SetupToken = hex.EncodeToString(digest[:])
	progress := setupProgress{Step: 4, AdminID: "admin-test", AdminUsername: "steward", TOTPRequired: true}
	if err := app.saveSetupProgress(context.Background(), progress); err != nil {
		t.Fatal(err)
	}
	secret, _, _, err := app.startSetupTOTP(progress)
	if err != nil {
		t.Fatal(err)
	}
	csrf := strings.Repeat("c", 32)
	values := url.Values{"setup_token": {token}, "csrf_token": {csrf}, "code": {"invalid"}}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/setup/totp/verify", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrf})
	response := httptest.NewRecorder()
	app.setupPage(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, secret) || !strings.Contains(body, "/totp/verify") || !strings.Contains(body, "try again") {
		t.Fatalf("invalid TOTP response returned %d or failed to retain retry state", response.Code)
	}
}
