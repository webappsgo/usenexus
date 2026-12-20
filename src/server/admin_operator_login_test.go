package server

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func operatorLoginTOTP(secret string, now time.Time) string {
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(now.Unix()/30))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter[:])
	value := mac.Sum(nil)
	position := value[len(value)-1] & 0x0f
	code := (binary.BigEndian.Uint32(value[position:position+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", code)
}

func TestOperatorTokenLoginCreatesPersistentPrimaryAdminSession(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.operatorToken = "adm_0123456789abcdefghijklmnopqrstuv"
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "primary-login", Email: "primary-login@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}

	page := httptest.NewRecorder()
	app.Handler().ServeHTTP(page, negotiatedTestRequest(http.MethodGet, "/server/auth/login", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="server_token"`) {
		t.Fatalf("login page did not render the operator credential field: %d %s", page.Code, page.Body.String())
	}
	csrfCookie := findCookie(t, page.Result().Cookies(), csrfCookieName)
	csrfTokens := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindAllStringSubmatch(page.Body.String(), -1)
	if len(csrfTokens) == 0 || csrfTokens[len(csrfTokens)-1][1] != csrfCookie.Value {
		t.Fatal("login form CSRF token did not match its cookie")
	}
	post := func(token string) *httptest.ResponseRecorder {
		form := url.Values{"csrf_token": {csrfCookie.Value}, "server_token": {token}}
		request := negotiatedTestRequest(http.MethodPost, "/server/auth/login", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(csrfCookie)
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	if invalid := post("adm_invalid"); invalid.Code != http.StatusUnauthorized {
		t.Fatalf("invalid operator credential returned %d: %s", invalid.Code, invalid.Body.String())
	}
	response := post(app.operatorToken)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("operator token login returned %d: %s", response.Code, response.Body.String())
	}
	sessionCookie := findCookie(t, response.Result().Cookies(), adminSessionCookie)
	session, err := app.Store.SessionByToken(t.Context(), service.HashToken(sessionCookie.Value))
	if err != nil {
		t.Fatal(err)
	}
	primary, err := app.Store.PrimaryAdmin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if session.AdminID != primary.ID || session.AuthMethod != "server_token" || !session.ExpiresAt.After(time.Now()) {
		t.Fatalf("operator token session = %+v; primary admin = %+v", session, primary)
	}
	if strings.Contains(response.Body.String(), app.operatorToken) {
		t.Fatal("login response exposed the operator token")
	}
}

func TestSharedLoginAuthenticatesAdminByEmailWithoutAccountSelector(t *testing.T) {
	app := newPreferenceTestApp(t)
	passwordHash, err := service.HashPassword("SharedAdminPassword123")
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "shared-login-admin", Email: "shared-login-admin@example.test", PasswordHash: passwordHash}); err != nil {
		t.Fatal(err)
	}
	page := httptest.NewRecorder()
	app.Handler().ServeHTTP(page, negotiatedTestRequest(http.MethodGet, "/server/auth/login", nil))
	csrfCookie := findCookie(t, page.Result().Cookies(), userCSRFCookie)
	csrfTokens := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindAllStringSubmatch(page.Body.String(), -1)
	if len(csrfTokens) == 0 {
		t.Fatal("shared login page did not contain a CSRF token")
	}
	form := url.Values{"csrf_token": {csrfTokens[len(csrfTokens)-1][1]}, "username": {"shared-login-admin@example.test"}, "password": {"SharedAdminPassword123"}}
	request := negotiatedTestRequest(http.MethodPost, "/server/auth/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(csrfCookie)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("shared administrator login returned %d: %s", response.Code, response.Body.String())
	}
	sessionCookie := findCookie(t, response.Result().Cookies(), adminSessionCookie)
	session, err := app.Store.SessionByToken(t.Context(), service.HashToken(sessionCookie.Value))
	if err != nil || session.AuthMethod != "password" {
		t.Fatalf("shared administrator password session = %+v, %v", session, err)
	}
}

func TestOperatorTokenRotationRevokesOnlyOperatorTokenSessions(t *testing.T) {
	app := newPreferenceTestApp(t)
	admin := store.Admin{Username: "primary-rotation", Email: "primary-rotation@example.test", PasswordHash: "unused"}
	if err := app.Store.CreatePrimaryAdmin(t.Context(), admin); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.PrimaryAdmin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	operatorSession := store.Session{TokenHash: "operator-session-hash", AdminID: admin.ID, AuthMethod: "server_token", CSRFHash: "operator-csrf", ExpiresAt: time.Now().Add(time.Hour)}
	passwordSession := store.Session{TokenHash: "password-session-hash", AdminID: admin.ID, AuthMethod: "password", CSRFHash: "password-csrf", ExpiresAt: time.Now().Add(time.Hour)}
	if err := app.Store.CreateSession(t.Context(), operatorSession); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateSession(t.Context(), passwordSession); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.DeleteSessionsByAuthMethod(t.Context(), "server_token"); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Store.SessionByToken(t.Context(), operatorSession.TokenHash); err == nil {
		t.Fatal("operator token session survived token rotation")
	}
	if session, err := app.Store.SessionByToken(t.Context(), passwordSession.TokenHash); err != nil || session.AuthMethod != "password" {
		t.Fatalf("password session was revoked or misclassified: %+v, %v", session, err)
	}
}

func TestOperatorTokenLoginPreservesAuthenticationMethodThroughMFA(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.operatorToken = "adm_0123456789abcdefghijklmnopqrstuv"
	secret := "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	ciphertext, err := service.EncryptSecret(make([]byte, 32), []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "primary-mfa", Email: "primary-mfa@example.test", PasswordHash: "unused", TOTPSecret: ciphertext}); err != nil {
		t.Fatal(err)
	}

	page := httptest.NewRecorder()
	app.Handler().ServeHTTP(page, negotiatedTestRequest(http.MethodGet, "/server/auth/login", nil))
	loginCSRF := findCookie(t, page.Result().Cookies(), userCSRFCookie)
	csrfTokens := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindAllStringSubmatch(page.Body.String(), -1)
	if len(csrfTokens) == 0 {
		t.Fatal("login page did not contain a CSRF token")
	}
	form := url.Values{"csrf_token": {csrfTokens[len(csrfTokens)-1][1]}, "server_token": {app.operatorToken}}
	request := negotiatedTestRequest(http.MethodPost, "/server/auth/login", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(loginCSRF)
	login := httptest.NewRecorder()
	app.Handler().ServeHTTP(login, request)
	if login.Code != http.StatusSeeOther || login.Header().Get("Location") != "/server/auth/2fa" {
		t.Fatalf("operator token login with MFA returned %d: %s", login.Code, login.Body.String())
	}
	partialCookie := findCookie(t, login.Result().Cookies(), partialSessionCookie)
	partial, err := app.Store.PartialSessionByHash(t.Context(), service.HashToken(partialCookie.Value))
	if err != nil || partial.AuthMethod != "server_token" {
		t.Fatalf("operator token MFA continuation = %+v, %v", partial, err)
	}

	secondFactorPage := httptest.NewRecorder()
	request = negotiatedTestRequest(http.MethodGet, "/server/auth/2fa", nil)
	request.AddCookie(partialCookie)
	app.Handler().ServeHTTP(secondFactorPage, request)
	csrf := findCookie(t, secondFactorPage.Result().Cookies(), csrfCookieName)
	csrfTokens = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindAllStringSubmatch(secondFactorPage.Body.String(), -1)
	if len(csrfTokens) == 0 {
		t.Fatal("second-factor page did not contain a CSRF token")
	}
	form = url.Values{"csrf_token": {csrfTokens[len(csrfTokens)-1][1]}, "code": {operatorLoginTOTP(secret, time.Now())}}
	request = negotiatedTestRequest(http.MethodPost, "/server/auth/2fa", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(partialCookie)
	request.AddCookie(csrf)
	completed := httptest.NewRecorder()
	app.Handler().ServeHTTP(completed, request)
	if completed.Code != http.StatusSeeOther {
		t.Fatalf("operator token MFA verification returned %d: %s", completed.Code, completed.Body.String())
	}
	sessionCookie := findCookie(t, completed.Result().Cookies(), adminSessionCookie)
	session, err := app.Store.SessionByToken(t.Context(), service.HashToken(sessionCookie.Value))
	if err != nil || session.AuthMethod != "server_token" {
		t.Fatalf("completed operator token session = %+v, %v", session, err)
	}
}
