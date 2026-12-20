package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAuthRefreshRotatesUserSessionAndRejectsReplay(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := t.Context()
	user := store.User{ID: "refresh-user", Username: "refresh-user", Email: "refresh-user@example.test", DisplayName: "refresh-user", Timezone: "UTC", Role: "user", Verified: true}
	if err := app.Store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	const raw = "old-user-session-token"
	csrf := signedTestCSRF(t, app.Store)
	old := store.UserSession{TokenHash: service.HashToken(raw), UserID: user.ID, CSRFHash: service.HashToken(csrf), IPAddress: "192.0.2.1", UserAgent: "test", ExpiresAt: now.Add(time.Hour), LastActive: now}
	if err := app.Store.CreateUserSession(ctx, old); err != nil {
		t.Fatal(err)
	}
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	request.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: raw})
	request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrf})
	request.Header.Set("X-CSRF-Token", csrf)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"expires_at"`) {
		t.Fatalf("refresh returned %d: %s", response.Code, response.Body.String())
	}
	var next *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == app.userSessionCookieName() {
			next = cookie
		}
	}
	if next == nil || next.Value == raw {
		t.Fatal("refresh did not rotate the user session cookie")
	}
	if _, err := app.Store.UserSessionByToken(ctx, service.HashToken(next.Value), time.Now()); err != nil {
		t.Fatalf("rotated session is not valid: %v", err)
	}
	if _, err := app.Store.UserSessionByToken(ctx, old.TokenHash, time.Now()); err == nil {
		t.Fatal("old session remained valid after refresh")
	}
	replay := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	replay.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: raw})
	replay.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrf})
	replay.Header.Set("X-CSRF-Token", csrf)
	replayResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(replayResponse, replay)
	if replayResponse.Code != http.StatusUnauthorized {
		t.Fatalf("replayed refresh returned %d: %s", replayResponse.Code, replayResponse.Body.String())
	}
}

func TestAuthRefreshRejectsBearerAndAmbiguousSessions(t *testing.T) {
	app := newPreferenceTestApp(t)
	bearer := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	bearer.Header.Set("Authorization", "Bearer usr_example")
	bearerResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(bearerResponse, bearer)
	if bearerResponse.Code != http.StatusBadRequest {
		t.Fatalf("bearer refresh returned %d: %s", bearerResponse.Code, bearerResponse.Body.String())
	}
	ambiguous := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	ambiguous.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: "admin-cookie"})
	ambiguous.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: "user-cookie"})
	ambiguousResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(ambiguousResponse, ambiguous)
	if ambiguousResponse.Code != http.StatusBadRequest {
		t.Fatalf("ambiguous refresh returned %d: %s", ambiguousResponse.Code, ambiguousResponse.Body.String())
	}
}

func TestAuthRefreshRotatesAdministratorSession(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := t.Context()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "refresh-admin", Email: "refresh-admin@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "refresh-admin")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	const raw = "old-admin-session-token"
	csrf := signedTestCSRF(t, app.Store)
	old := store.Session{TokenHash: service.HashToken(raw), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: now.Add(time.Hour), LastActive: now}
	if err := app.Store.CreateSession(ctx, old); err != nil {
		t.Fatal(err)
	}
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/refresh", nil)
	request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: raw})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	request.Header.Set("X-CSRF-Token", csrf)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("refresh returned %d: %s", response.Code, response.Body.String())
	}
	var next *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == app.adminSessionCookieName() {
			next = cookie
		}
	}
	if next == nil || next.Value == raw {
		t.Fatal("refresh did not rotate the administrator session cookie")
	}
	if _, err := app.Store.SessionByToken(ctx, service.HashToken(next.Value)); err != nil {
		t.Fatalf("rotated session is not valid: %v", err)
	}
	if _, err := app.Store.SessionByToken(ctx, old.TokenHash); err == nil {
		t.Fatal("old administrator session remained valid after refresh")
	}
}

func TestAdminStatusAndStatsAPIsRequireServerAdmin(t *testing.T) {
	app := newPreferenceTestApp(t)
	for _, path := range []string{"/api/v1/server/administration/status", "/api/v1/server/administration/stats"} {
		request := negotiatedTestRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s returned %d: %s", path, response.Code, response.Body.String())
		}
	}
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "status-admin", Email: "status-admin@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(t.Context(), "status-admin")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	const token = "status-admin-session-token"
	if err := app.Store.CreateSession(t.Context(), store.Session{TokenHash: service.HashToken(token), AdminID: admin.ID, CSRFHash: service.HashToken("status-csrf"), ExpiresAt: now.Add(time.Hour), LastActive: now}); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []struct {
		path string
		want string
	}{{"/api/v1/server/administration/status", `"checks"`}, {"/api/v1/server/administration/stats", `"server_database"`}} {
		request := negotiatedTestRequest(http.MethodGet, endpoint.path, nil)
		request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: token})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), endpoint.want) {
			t.Fatalf("authenticated %s returned %d: %s", endpoint.path, response.Code, response.Body.String())
		}
	}
}

func TestAdminSelfProfileAndTokenAPIsAreOwnerScoped(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := t.Context()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "profile-admin", Email: "profile-admin@example.test", PasswordHash: "must-not-leak"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "profile-admin")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	const sessionToken, csrf, oldToken = "profile-admin-session", "profile-admin-csrf", "adm_old-profile-api-secret"
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: now.Add(time.Hour), LastActive: now}); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: admin.ID, Name: "profile", TokenHash: service.HashToken(oldToken), TokenPrefix: oldToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	profilePath := "/api/v1/server/administration/profile-admin/profile"
	profile := negotiatedTestRequest(http.MethodGet, profilePath, nil)
	profile.Header.Set("Authorization", "Bearer "+oldToken)
	profileResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(profileResponse, profile)
	if profileResponse.Code != http.StatusOK || !strings.Contains(profileResponse.Body.String(), "profile-admin@example.test") || strings.Contains(profileResponse.Body.String(), "must-not-leak") {
		t.Fatalf("profile API returned %d: %s", profileResponse.Code, profileResponse.Body.String())
	}
	tokenPath := profilePath + "/token"
	getToken := negotiatedTestRequest(http.MethodGet, tokenPath, nil)
	getToken.Header.Set("Authorization", "Bearer "+oldToken)
	getTokenResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(getTokenResponse, getToken)
	if getTokenResponse.Code != http.StatusOK || strings.Contains(getTokenResponse.Body.String(), oldToken) || !strings.Contains(getTokenResponse.Body.String(), "********") {
		t.Fatalf("masked token API returned %d: %s", getTokenResponse.Code, getTokenResponse.Body.String())
	}
	otherBeforeRotation := negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/other-admin/profile", nil)
	otherBeforeRotation.Header.Set("Authorization", "Bearer "+oldToken)
	otherBeforeRotationResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(otherBeforeRotationResponse, otherBeforeRotation)
	if otherBeforeRotationResponse.Code != http.StatusNotFound {
		t.Fatalf("cross-account profile read returned %d: %s", otherBeforeRotationResponse.Code, otherBeforeRotationResponse.Body.String())
	}
	rotate := negotiatedTestRequest(http.MethodPost, tokenPath, nil)
	rotate.Header.Set("Authorization", "Bearer "+oldToken)
	rotateResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(rotateResponse, rotate)
	if rotateResponse.Code != http.StatusOK || !strings.Contains(rotateResponse.Body.String(), `"token":"adm_`) {
		t.Fatalf("token rotation API returned %d: %s", rotateResponse.Code, rotateResponse.Body.String())
	}
	if _, err := app.Store.AdminAPITokenByHash(ctx, service.HashToken(oldToken), time.Now()); err == nil {
		t.Fatal("rotated administrator token remained valid")
	}
	other := negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/other-admin/profile", nil)
	other.Header.Set("Authorization", "Bearer "+oldToken)
	otherResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(otherResponse, other)
	if otherResponse.Code != http.StatusUnauthorized {
		t.Fatalf("revoked bearer token returned %d: %s", otherResponse.Code, otherResponse.Body.String())
	}
}
