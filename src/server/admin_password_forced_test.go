package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestForcedAdminPasswordChangeRestrictsAndRotatesSession(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.Config.Server.Security.Password.MinLength = 8
	app.Config.Server.Security.Password.MaxAgeDays = 1
	app.Config.Server.Security.Password.HistoryCount = 2
	ctx := context.Background()
	oldHash, err := service.HashPassword("Old administrator password 8!")
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateAdmin(ctx, store.Admin{Username: "forced-admin", Email: "forced@example.test", PasswordHash: oldHash}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "forced-admin")
	if err != nil {
		t.Fatal(err)
	}
	const rawSession, csrf = "restricted-admin-session", "restricted-admin-csrf"
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(rawSession), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour), MustChangePassword: true}); err != nil {
		t.Fatal(err)
	}
	blocked := httptest.NewRequest(http.MethodGet, "/server/"+app.Config.Server.AdminPath, nil)
	blocked.Header.Set("Accept", "text/html")
	blocked.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: rawSession})
	blockedResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(blockedResponse, blocked)
	if blockedResponse.Code != http.StatusSeeOther || blockedResponse.Header().Get("Location") != "/server/auth/password/change-required" {
		t.Fatalf("restricted session dashboard response = %d, location %q", blockedResponse.Code, blockedResponse.Header().Get("Location"))
	}
	page := httptest.NewRequest(http.MethodGet, "/server/auth/password/change-required", nil)
	page.Header.Set("Accept", "text/html")
	page.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: rawSession})
	page.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !bytes.Contains(pageResponse.Body.Bytes(), []byte(`name="new_password"`)) {
		t.Fatalf("forced administrator password page returned %d or omitted the server form", pageResponse.Code)
	}
	invalid := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/change-required", bytes.NewBufferString(`{"new_password":" Passphrase New 9!"}`))
	invalid.Header.Set("Content-Type", "application/json")
	invalid.Header.Set("Accept", "application/json")
	invalid.Header.Set("X-CSRF-Token", csrf)
	invalid.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: rawSession})
	invalid.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	invalidResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusUnprocessableEntity || !bytes.Contains(invalidResponse.Body.Bytes(), []byte("Passwords must not begin or end with whitespace.")) {
		t.Fatalf("forced password API accepted surrounding whitespace: %d %s", invalidResponse.Code, invalidResponse.Body.String())
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/change-required", bytes.NewBufferString(`{"new_password":"Passphrase New 9!"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: rawSession})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "{\"changed\":true}\n" {
		t.Fatalf("forced password API returned %d: %s", response.Code, response.Body.String())
	}
	var rotated *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == app.adminSessionCookieName() {
			rotated = cookie
		}
	}
	if rotated == nil || rotated.Value == rawSession {
		t.Fatal("forced password change did not rotate the administrator session ID")
	}
	rotatedSession, err := app.Store.SessionByToken(ctx, service.HashToken(rotated.Value))
	if err != nil || rotatedSession.MustChangePassword {
		t.Fatalf("rotated session = %+v, %v", rotatedSession, err)
	}
	required, err := app.Store.AdminPasswordRequiresChange(ctx, admin.ID, 1, time.Now())
	if err != nil || required {
		t.Fatalf("password remains expired after change: required=%t, err=%v", required, err)
	}
	history, err := app.Store.AdminPasswordHistory(ctx, admin.ID)
	if err != nil || len(history) != 1 || history[0] != oldHash {
		t.Fatalf("password history = %v, %v", history, err)
	}
}

func TestForcedUserPasswordChangeRestrictsAndRotatesSession(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.Config.Users.Enabled = true
	app.Config.Server.Security.Password.MinLength = 8
	app.Config.Server.Security.Password.HistoryCount = 2
	ctx := context.Background()
	oldHash, err := service.HashPassword("Old regular user password 8!")
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateUser(ctx, store.User{Username: "forced-user", Email: "forced-user@example.test", PasswordHash: oldHash, Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := app.Store.UserByUsername(ctx, "forced-user")
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.SetUserPasswordTemporary(ctx, user.ID, oldHash, time.Now()); err != nil {
		t.Fatal(err)
	}
	const rawSession = "restricted-user-session"
	csrf, err := app.newCSRFToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(rawSession), UserID: user.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour), MustChangePassword: true}); err != nil {
		t.Fatal(err)
	}
	blocked := httptest.NewRequest(http.MethodGet, "/users/settings/email", nil)
	blocked.Header.Set("Accept", "text/html")
	blocked.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: rawSession})
	blockedResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(blockedResponse, blocked)
	if blockedResponse.Code != http.StatusSeeOther || blockedResponse.Header().Get("Location") != "/server/auth/password/change-required" {
		t.Fatalf("restricted user settings response = %d, location %q", blockedResponse.Code, blockedResponse.Header().Get("Location"))
	}
	page := httptest.NewRequest(http.MethodGet, "/server/auth/password/change-required", nil)
	page.Header.Set("Accept", "text/html")
	page.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: rawSession})
	page.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrf})
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !bytes.Contains(pageResponse.Body.Bytes(), []byte(`name="new_password"`)) {
		t.Fatalf("forced regular user password page returned %d or omitted the server form", pageResponse.Code)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/change-required", bytes.NewBufferString(`{"new_password":"New User Passphrase 9!"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	request.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: rawSession})
	request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrf})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "{\"changed\":true}\n" {
		t.Fatalf("forced user password API returned %d: %s", response.Code, response.Body.String())
	}
	var rotated *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == app.userSessionCookieName() {
			rotated = cookie
		}
	}
	if rotated == nil || rotated.Value == rawSession {
		t.Fatal("forced password change did not rotate the regular user session ID")
	}
	rotatedSession, err := app.Store.UserSessionByToken(ctx, service.HashToken(rotated.Value), time.Now())
	if err != nil || rotatedSession.MustChangePassword {
		t.Fatalf("rotated user session = %+v, %v", rotatedSession, err)
	}
	user, err = app.Store.UserByID(ctx, user.ID)
	if err != nil || user.PasswordHash == oldHash {
		t.Fatalf("user password after forced change = %+v, %v", user, err)
	}
	history, err := app.Store.UserPasswordHistory(ctx, user.ID)
	if err != nil || len(history) != 1 || history[0] != oldHash {
		t.Fatalf("user password history = %v, %v", history, err)
	}
}
