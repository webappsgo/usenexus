package server

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestCSRFTokensUseNonceAndHMACFormat(t *testing.T) {
	key := []byte(strings.Repeat("k", 32))
	token, err := makeCSRFToken(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce, mac, ok := strings.Cut(token, ".")
	if !ok || strings.Contains(mac, ".") || len(mac) != 64 {
		t.Fatalf("CSRF token has invalid format: %q", token)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("CSRF nonce does not encode 32 bytes: %v", err)
	}
	if !validCSRFToken(token, [][]byte{key}) {
		t.Fatal("valid CSRF token was rejected")
	}
	if validCSRFToken(token+"x", [][]byte{key}) || validCSRFToken(token, [][]byte{[]byte(strings.Repeat("x", 32))}) {
		t.Fatal("invalid CSRF token or signing key was accepted")
	}
}

func TestCSRFTokenAcceptsCurrentAndPreviousSecret(t *testing.T) {
	current := []byte(strings.Repeat("c", 32))
	previous := []byte(strings.Repeat("p", 32))
	token, err := makeCSRFToken(previous)
	if err != nil {
		t.Fatal(err)
	}
	if !validCSRFToken(token, [][]byte{current, previous}) {
		t.Fatal("token signed with the still-valid previous secret was rejected")
	}
	if validCSRFToken(token, [][]byte{current}) {
		t.Fatal("token signed with the previous secret passed after its grace period")
	}
}

func TestSessionCSRFRefreshPersistsSignedTokenHash(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	now := time.Now()
	admin := store.Admin{Username: "csrf-refresh-admin", Email: "csrf-refresh-admin@example.test", PasswordHash: "unused"}
	if err := app.Store.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	adminSession := store.Session{TokenHash: service.HashToken("csrf-refresh-admin-session"), AdminID: admin.ID, CSRFHash: service.HashToken("old-admin-csrf"), ExpiresAt: now.Add(time.Hour)}
	if err := app.Store.CreateSession(ctx, adminSession); err != nil {
		t.Fatal(err)
	}
	adminToken, err := app.newCSRFToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.UpdateSessionCSRF(ctx, adminSession.TokenHash, service.HashToken(adminToken), now); err != nil {
		t.Fatal(err)
	}
	updatedAdmin, err := app.Store.SessionByToken(ctx, adminSession.TokenHash)
	if err != nil || updatedAdmin.CSRFHash != service.HashToken(adminToken) {
		t.Fatalf("administrator CSRF hash not refreshed: session=%+v error=%v", updatedAdmin, err)
	}

	user := store.User{Username: "csrf-refresh-user", Email: "csrf-refresh-user@example.test", PasswordHash: "unused", Verified: true}
	if err := app.Store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err = app.Store.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	userSession := store.UserSession{TokenHash: service.HashToken("csrf-refresh-user-session"), UserID: user.ID, CSRFHash: service.HashToken("old-user-csrf"), ExpiresAt: now.Add(time.Hour)}
	if err := app.Store.CreateUserSession(ctx, userSession); err != nil {
		t.Fatal(err)
	}
	userToken, err := app.newCSRFToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.UpdateUserSessionCSRF(ctx, userSession.TokenHash, service.HashToken(userToken), now); err != nil {
		t.Fatal(err)
	}
	updatedUser, err := app.Store.UserSessionByToken(ctx, userSession.TokenHash, now)
	if err != nil || updatedUser.CSRFHash != service.HashToken(userToken) {
		t.Fatalf("user CSRF hash not refreshed: session=%+v error=%v", updatedUser, err)
	}
}

func TestSessionCSRFRefreshOnlyOccursOnFrontendGET(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	admin := store.Admin{Username: "csrf-refresh-boundary-admin", Email: "csrf-refresh-boundary@example.test", PasswordHash: "unused"}
	if err := app.Store.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	adminSession := store.Session{TokenHash: service.HashToken("csrf-refresh-boundary-admin-session"), AdminID: admin.ID, CSRFHash: service.HashToken("old-admin-csrf"), ExpiresAt: time.Now().Add(time.Hour)}
	if err := app.Store.CreateSession(ctx, adminSession); err != nil {
		t.Fatal(err)
	}

	user := store.User{Username: "csrf-refresh-boundary", Email: "csrf-refresh-boundary-user@example.test", PasswordHash: "unused", Verified: true}
	if err := app.Store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err = app.Store.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	userSession := store.UserSession{TokenHash: service.HashToken("csrf-refresh-boundary-user-session"), UserID: user.ID, CSRFHash: service.HashToken("old-user-csrf"), ExpiresAt: time.Now().Add(time.Hour)}
	if err := app.Store.CreateUserSession(ctx, userSession); err != nil {
		t.Fatal(err)
	}

	adminPost := httptest.NewRequest(http.MethodPost, "/server/administration", nil)
	adminPostResponse := httptest.NewRecorder()
	if token := app.adminCSRFCookie(adminPostResponse, adminPost, adminSession); token != "" || len(adminPostResponse.Result().Cookies()) != 0 {
		t.Fatalf("administrator CSRF was refreshed on POST: token=%q cookies=%+v", token, adminPostResponse.Result().Cookies())
	}
	storedAdminSession, err := app.Store.SessionByToken(ctx, adminSession.TokenHash)
	if err != nil || storedAdminSession.CSRFHash != adminSession.CSRFHash {
		t.Fatalf("administrator CSRF hash changed on POST: session=%+v error=%v", storedAdminSession, err)
	}

	userGet := httptest.NewRequest(http.MethodGet, "/users", nil)
	userGet.AddCookie(&http.Cookie{Name: "user_session", Value: "csrf-refresh-boundary-user-session"})
	userPost := userGet.Clone(ctx)
	userPost.Method = http.MethodPost
	userPostResponse := httptest.NewRecorder()
	if token, err := app.userFormCSRFToken(userPostResponse, userPost); err != nil || token != "" || len(userPostResponse.Result().Cookies()) != 0 {
		t.Fatalf("user CSRF was refreshed on POST: token=%q cookies=%+v error=%v", token, userPostResponse.Result().Cookies(), err)
	}
	storedUserSession, err := app.Store.UserSessionByToken(ctx, userSession.TokenHash, time.Now())
	if err != nil || storedUserSession.CSRFHash != userSession.CSRFHash {
		t.Fatalf("user CSRF hash changed on POST: session=%+v error=%v", storedUserSession, err)
	}
}

func TestFrontendGETIssuesStrictReadableCSRFTokenAndRefreshesInvalidCookie(t *testing.T) {
	app := newPreferenceTestApp(t)
	request := httptest.NewRequest("GET", "/server/preferences", nil)
	response := httptest.NewRecorder()
	token := app.issueCSRFToken(response, request)
	cookies := response.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != csrfCookieName || cookies[0].Value != token || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].HttpOnly {
		t.Fatalf("CSRF cookie posture is wrong: token=%q cookies=%+v", token, cookies)
	}
	if !validCSRFToken(token, [][]byte{mustCSRFKeys(t, app)[0]}) {
		t.Fatal("issued cookie token did not validate")
	}

	post := httptest.NewRequest(http.MethodPost, "/server/preferences", nil)
	postResponse := httptest.NewRecorder()
	if postToken := app.issueCSRFToken(postResponse, post); postToken != "" || len(postResponse.Result().Cookies()) != 0 {
		t.Fatalf("CSRF token was issued on POST: token=%q cookies=%+v", postToken, postResponse.Result().Cookies())
	}

	invalidRequest := httptest.NewRequest("GET", "/server/preferences", nil)
	invalidRequest.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "invalid"})
	refreshed := httptest.NewRecorder()
	refreshedToken := app.issueCSRFToken(refreshed, invalidRequest)
	if refreshedToken == "invalid" || !validCSRFToken(refreshedToken, mustCSRFKeys(t, app)) {
		t.Fatal("invalid cookie was not replaced by a signed token")
	}
}

func TestCSRFValidationScopeMatchesFrontendCookieRequests(t *testing.T) {
	app := newPreferenceTestApp(t)
	for _, test := range []struct {
		name   string
		method string
		path   string
		header string
		value  string
		want   bool
	}{
		{name: "post form", method: http.MethodPost, path: "/users/profile", want: true},
		{name: "safe get", method: http.MethodGet, path: "/users/profile", want: false},
		{name: "safe head", method: http.MethodHead, path: "/users/profile", want: false},
		{name: "safe options", method: http.MethodOptions, path: "/users/profile", want: false},
		{name: "backend API", method: http.MethodPost, path: "/api/v1/users/profile", want: false},
		{name: "bearer", method: http.MethodPost, path: "/users/profile", header: "Authorization", value: "Bearer token", want: false},
		{name: "websocket", method: http.MethodPost, path: "/users/notifications", header: "Upgrade", value: "websocket", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.path, nil)
			if test.header != "" {
				request.Header.Set(test.header, test.value)
			}
			if got := app.csrfRequired(request); got != test.want {
				t.Fatalf("csrfRequired() = %v, want %v", got, test.want)
			}
		})
	}

	app.Config.Server.CSRF.ExemptPaths = []string{"/auth/callback/**"}
	exempt := httptest.NewRequest(http.MethodPost, "/auth/callback/oidc", nil)
	if app.csrfRequired(exempt) {
		t.Fatal("configured frontend CSRF exemption was not honored")
	}
}

func TestExternalFrontendCSRFUsesPostBodyAndRejectsCrossSiteOrigin(t *testing.T) {
	app := newPreferenceTestApp(t)
	token := "external-form-csrf-token"
	request := httptest.NewRequest(http.MethodPost, "/server/auth/ldap/provider", strings.NewReader("csrf_token="+token))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "usenexus_external_csrf", Value: token})
	if !app.validExternalCSRF(request) {
		t.Fatal("valid external sign-in form token was rejected")
	}

	queryOnly := httptest.NewRequest(http.MethodPost, "/server/auth/ldap/provider?csrf_token="+token, strings.NewReader(""))
	queryOnly.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	queryOnly.AddCookie(&http.Cookie{Name: "usenexus_external_csrf", Value: token})
	if app.validExternalCSRF(queryOnly) {
		t.Fatal("external sign-in accepted a CSRF token from the query string")
	}

	crossSite := httptest.NewRequest(http.MethodPost, "/server/auth/ldap/provider", strings.NewReader("csrf_token="+token))
	crossSite.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	crossSite.Header.Set("Origin", "https://attacker.example")
	crossSite.AddCookie(&http.Cookie{Name: "usenexus_external_csrf", Value: token})
	if app.validExternalCSRF(crossSite) {
		t.Fatal("external sign-in accepted a cross-site Origin")
	}
}

func TestCSRFRejectsCrossSiteOriginAndReferer(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.LogDir = t.TempDir()
	issued := httptest.NewRecorder()
	token := app.issueCSRFToken(issued, httptest.NewRequest(http.MethodGet, "/server/preferences", nil))
	for _, header := range []struct{ name, value string }{
		{name: "Origin", value: "https://attacker.invalid"},
		{name: "Referer", value: "https://attacker.invalid/forged"},
	} {
		request := httptest.NewRequest(http.MethodPost, "/server/preferences", strings.NewReader("csrf_token="+token))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set(header.name, header.value)
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: token})
		if app.validPreferenceCSRF(request) {
			t.Errorf("cross-site %s was accepted", header.name)
		}
	}
	logged, err := os.ReadFile(filepath.Join(app.LogDir, "security.log"))
	if err != nil || !strings.Contains(string(logged), `"event":"security.csrf_failure"`) || !strings.Contains(string(logged), `"endpoint":"/server/preferences"`) {
		t.Fatalf("CSRF failure was not written to security.log: %s (%v)", logged, err)
	}
}

func mustCSRFKeys(t *testing.T, app *App) [][]byte {
	t.Helper()
	keys, err := app.csrfSecretKeys(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func signedTestCSRF(t *testing.T, database *store.Store) string {
	t.Helper()
	ctx := context.Background()
	if err := database.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	secret, err := database.AppSecret(ctx, "csrf_token_secret")
	if err != nil {
		t.Fatal(err)
	}
	key, err := base64.RawStdEncoding.DecodeString(secret.Value)
	if err != nil {
		t.Fatal(err)
	}
	token, err := makeCSRFToken(key)
	if err != nil {
		t.Fatal(err)
	}
	return token
}
