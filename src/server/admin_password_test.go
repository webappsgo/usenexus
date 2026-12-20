package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminPasswordAPIChangesCredentialAndRevokesAccess(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := t.Context()
	oldHash, err := service.HashPassword("OldAdminPassword123")
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "password-admin", Email: "password@example.test", PasswordHash: oldHash}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "password-admin")
	if err != nil {
		t.Fatal(err)
	}
	const rawToken = "adm_password-change-token"
	if err := app.Store.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: admin.ID, Name: "test token", TokenHash: service.HashToken(rawToken), TokenPrefix: rawToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	const sessionToken = "password-admin-session"
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken("unused-csrf"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	invalid := negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/password-admin/profile/password", strings.NewReader(`{"current_password":"wrong-password","new_password":"NewAdminPassword456"}`))
	invalid.Header.Set("Authorization", "Bearer "+rawToken)
	invalid.Header.Set("Content-Type", "application/json")
	invalidResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusForbidden {
		t.Fatalf("invalid current password returned %d: %s", invalidResponse.Code, invalidResponse.Body.String())
	}
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/password-admin/profile/password", strings.NewReader(`{"current_password":"OldAdminPassword123","new_password":"NewAdminPassword456"}`))
	request.Header.Set("Authorization", "Bearer "+rawToken)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("password change returned %d: %s", response.Code, response.Body.String())
	}
	updated, err := app.Store.AdminByID(ctx, admin.ID)
	if err != nil || !service.VerifyPassword(updated.PasswordHash, "NewAdminPassword456") || service.VerifyPassword(updated.PasswordHash, "OldAdminPassword123") {
		t.Fatalf("stored administrator password was not changed: err=%v", err)
	}
	if _, err := app.Store.AdminAPITokenByHash(ctx, service.HashToken(rawToken), time.Now()); err != nil {
		t.Fatalf("administrator bearer token did not survive password change: %v", err)
	}
	if _, err := app.Store.SessionByToken(ctx, service.HashToken(sessionToken)); err == nil {
		t.Fatal("administrator session survived password change")
	}
}

func TestAdminPasswordPageWorksWithoutJavaScript(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := t.Context()
	hash, err := service.HashPassword("OldAdminPassword123")
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "password-page-admin", Email: "password-page@example.test", PasswordHash: hash}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "password-page-admin")
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrf := "password-page-session", signedTestCSRF(t, app.Store)
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	path := "/server/administration/password-page-admin/profile"
	get := negotiatedTestRequest(http.MethodGet, path, nil)
	get.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	get.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	page := httptest.NewRecorder()
	app.Handler().ServeHTTP(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="username"`) || !strings.Contains(page.Body.String(), `name="notification_email"`) || !strings.Contains(page.Body.String(), `action="`+path+`/password"`) || !strings.Contains(page.Body.String(), `name="new_password_confirm"`) {
		t.Fatalf("password page returned %d: %s", page.Code, page.Body.String())
	}
	form := url.Values{"csrf_token": {csrf}, "current_password": {"OldAdminPassword123"}, "new_password": {"NewAdminPassword456"}, "new_password_confirm": {"NewAdminPassword456"}}
	post := negotiatedTestRequest(http.MethodPost, path+"/password", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	updated := httptest.NewRecorder()
	app.Handler().ServeHTTP(updated, post)
	if updated.Code != http.StatusSeeOther || !strings.HasPrefix(updated.Header().Get("Location"), path+"?status=") {
		t.Fatalf("password page submission returned %d: %s", updated.Code, updated.Body.String())
	}
	stored, err := app.Store.AdminByID(ctx, admin.ID)
	if err != nil || !service.VerifyPassword(stored.PasswordHash, "NewAdminPassword456") {
		t.Fatalf("password page did not change password: err=%v", err)
	}
	if _, err := app.Store.SessionByToken(ctx, service.HashToken(sessionToken)); err != nil {
		t.Fatalf("current administrator session did not survive password change: %v", err)
	}
}
