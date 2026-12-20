package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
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
	if len(response.Result().Cookies()) == 0 || response.Result().Cookies()[0].Name != csrfCookieName {
		t.Fatal("validated setup token did not issue CSRF state for subsequent forms")
	}
}

func TestSetupCredentialRecoveryPageRendersAndDisclosesTokenOnce(t *testing.T) {
	app := newPreferenceTestApp(t)
	oldPassword := "OldPassword123!"
	oldHash, err := service.HashPassword(oldPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "steward", Email: "steward@example.test", PasswordHash: oldHash}); err != nil {
		t.Fatal(err)
	}
	if err := app.saveSetupProgress(t.Context(), setupProgress{Step: 6, Completed: true}); err != nil {
		t.Fatal(err)
	}
	const setupToken = "0123456789abcdef0123456789abcdef"
	digest := sha256.Sum256([]byte(setupToken))
	setupDir := t.TempDir()
	setupPath := filepath.Join(setupDir, "setup_token.txt")
	if err := os.WriteFile(setupPath, []byte("recovery:credentials:"+hex.EncodeToString(digest[:])+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app.SetupTokenPath = setupPath
	app.SetupToken = hex.EncodeToString(digest[:])
	rootPage := httptest.NewRequest(http.MethodGet, "/server/"+app.Config.Server.AdminPath, nil)
	rootResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(rootResponse, rootPage)
	if rootResponse.Code != http.StatusOK || !strings.Contains(rootResponse.Body.String(), `name="setup_token"`) {
		t.Fatalf("recovery-pending admin root returned %d without token entry", rootResponse.Code)
	}
	loginCSRF, err := app.newCSRFToken(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	loginForm := url.Values{"csrf_token": {loginCSRF}, "username": {"steward"}, "password": {oldPassword}}
	loginRequest := httptest.NewRequest(http.MethodPost, "/server/auth/login?admin=1", strings.NewReader(loginForm.Encode()))
	loginRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: loginCSRF})
	loginResponse := httptest.NewRecorder()
	app.login(loginResponse, loginRequest)
	if loginResponse.Code != http.StatusUnauthorized || !strings.Contains(loginResponse.Body.String(), "Invalid credentials.") {
		t.Fatalf("primary admin login during recovery returned %d: %s", loginResponse.Code, loginResponse.Body.String())
	}
	recoveryAdmin, err := app.Store.PrimaryAdmin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	const sessionToken = "recovery-active-session"
	if err := app.Store.CreateSession(t.Context(), store.Session{TokenHash: service.HashToken(sessionToken), AdminID: recoveryAdmin.ID, CSRFHash: service.HashToken("csrf"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	requestWithSession := httptest.NewRequest(http.MethodGet, "/server/"+app.Config.Server.AdminPath, nil)
	requestWithSession.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	if _, _, ok := app.currentAdmin(requestWithSession); ok {
		t.Fatal("admin session remained usable while credential recovery was pending")
	}
	if _, err := app.Store.SessionByToken(t.Context(), service.HashToken(sessionToken)); err != nil {
		t.Fatalf("pending recovery deleted the session before completion: %v", err)
	}
	rootWithSession := httptest.NewRequest(http.MethodGet, "/server/"+app.Config.Server.AdminPath, nil)
	rootWithSession.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	rootWithSessionResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(rootWithSessionResponse, rootWithSession)
	if rootWithSessionResponse.Code != http.StatusOK || !strings.Contains(rootWithSessionResponse.Body.String(), `name="setup_token"`) {
		t.Fatalf("primary admin root during recovery returned %d without token entry", rootWithSessionResponse.Code)
	}
	const profileToken = "adm_pending-profile-token"
	if err := app.Store.CreateAdminAPIToken(t.Context(), store.AdminAPIToken{AdminID: recoveryAdmin.ID, Name: "profile", TokenHash: service.HashToken(profileToken), TokenPrefix: profileToken[:12], TokenLast4: profileToken[len(profileToken)-4:], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	requestWithToken := httptest.NewRequest(http.MethodGet, "/api/v1/server/admin/status", nil)
	requestWithToken.Header.Set("Authorization", "Bearer "+profileToken)
	if _, _, ok := app.adminAPIIdentity(requestWithToken); ok {
		t.Fatal("admin bearer token remained usable while credential recovery was pending")
	}
	setupURL := "/server/" + app.Config.Server.AdminPath + "/setup"
	recoveryURL := setupURL + "/recovery"
	entry := httptest.NewRequest(http.MethodPost, setupURL, strings.NewReader(url.Values{"setup_token": {setupToken}}.Encode()))
	entry.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	entryResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(entryResponse, entry)
	if entryResponse.Code != http.StatusOK || !strings.Contains(entryResponse.Body.String(), `action="`+recoveryURL+`"`) || !strings.Contains(entryResponse.Body.String(), `name="csrf_token"`) {
		t.Fatalf("credential recovery form returned %d: %s", entryResponse.Code, entryResponse.Body.String())
	}
	var csrfCookie *http.Cookie
	for _, cookie := range entryResponse.Result().Cookies() {
		if cookie.Name == csrfCookieName {
			csrfCookie = cookie
		}
	}
	if csrfCookie == nil {
		t.Fatal("credential recovery form did not issue its CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrfCookie.Value}, "setup_token": {setupToken}, "password": {"NewPassword2026!"}, "confirm_password": {"NewPassword2026!"}}
	recovery := httptest.NewRequest(http.MethodPost, recoveryURL, strings.NewReader(form.Encode()))
	recovery.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recovery.AddCookie(csrfCookie)
	recoveryResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(recoveryResponse, recovery)
	if recoveryResponse.Code != http.StatusOK || !strings.Contains(recoveryResponse.Body.String(), "Copy this profile token now") {
		t.Fatalf("credential recovery completion returned %d: %s", recoveryResponse.Code, recoveryResponse.Body.String())
	}
	admin, err := app.Store.PrimaryAdmin(t.Context())
	if err != nil || !service.VerifyPassword(admin.PasswordHash, "NewPassword2026!") {
		t.Fatalf("credential recovery did not update the admin password: %v", err)
	}
	if _, err := os.Stat(setupPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("credential recovery marker remains: %v", err)
	}
	if _, err := app.Store.SessionByToken(t.Context(), service.HashToken(sessionToken)); err == nil {
		t.Fatal("credential recovery left the old administrator session active")
	}
	if strings.Contains(recoveryResponse.Body.String(), setupToken) {
		t.Fatal("completion page exposed the setup token")
	}
	if responseTokenCount := strings.Count(recoveryResponse.Body.String(), "adm_"); responseTokenCount != 1 {
		t.Fatalf("completion page must disclose one profile token, found %d", responseTokenCount)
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
			request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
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
		if cookie.Name == csrfCookieName {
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
	csrf := signedTestCSRF(t, app.Store)
	values := url.Values{"setup_token": {token}, "csrf_token": {csrf}, "code": {"invalid"}}
	request := httptest.NewRequest(http.MethodPost, "/server/admin/setup/totp/verify", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	response := httptest.NewRecorder()
	app.setupPage(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, secret) || !strings.Contains(body, "/totp/verify") || !strings.Contains(body, "try again") {
		t.Fatalf("invalid TOTP response returned %d or failed to retain retry state", response.Code)
	}
}
