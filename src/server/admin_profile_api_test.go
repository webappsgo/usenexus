package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminProfileTokenIsDedicatedAndRotatesInPlace(t *testing.T) {
	app, database, admin, apiToken := newAdminProfileAPITestApp(t)
	ctx := context.Background()
	expires := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	profileToken := "adm_profile-old-secret"
	otherToken := "adm_other-token-secret"
	if err := database.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: admin.ID, Name: "profile", TokenHash: service.HashToken(profileToken), TokenPrefix: profileToken[:12], Scope: "read-write", ExpiresAt: &expires}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: admin.ID, Name: "other", TokenHash: service.HashToken(otherToken), TokenPrefix: otherToken[:12], Scope: "read"}); err != nil {
		t.Fatal(err)
	}
	get := adminProfileAPIRequest(http.MethodGet, "/api/v1/server/administration/admin-profile/profile/token", "admin-profile", profileToken, nil)
	getResponse := httptest.NewRecorder()
	app.adminProfileTokenAPI(getResponse, get)
	if getResponse.Code != http.StatusOK || strings.Contains(getResponse.Body.String(), profileToken) || !strings.Contains(getResponse.Body.String(), `"name":"profile"`) {
		t.Fatalf("profile token GET = %d %s", getResponse.Code, getResponse.Body.String())
	}
	rotate := adminProfileAPIRequest(http.MethodPost, "/api/v1/server/administration/admin-profile/profile/token", "admin-profile", apiToken, nil)
	rotated := httptest.NewRecorder()
	app.adminProfileTokenAPI(rotated, rotate)
	if rotated.Code != http.StatusOK || strings.Contains(rotated.Body.String(), profileToken) {
		t.Fatalf("profile token rotation = %d %s", rotated.Code, rotated.Body.String())
	}
	var payload struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rotated.Body.Bytes(), &payload); err != nil || !strings.HasPrefix(payload.Data.Token, "adm_") {
		t.Fatalf("rotated token response = %s, %v", rotated.Body.String(), err)
	}
	tokens, err := database.ListAdminAPITokensForAdmin(ctx, admin.ID)
	if err != nil || len(tokens) != 3 {
		t.Fatalf("token list after rotate = %+v, %v", tokens, err)
	}
	var gotProfile, gotOther bool
	for _, token := range tokens {
		switch token.Name {
		case "profile":
			gotProfile = true
			if token.Scope != "read-write" || token.ExpiresAt == nil || !token.ExpiresAt.Equal(expires) || token.TokenHash != service.HashToken(payload.Data.Token) {
				t.Fatalf("profile token properties changed: %+v", token)
			}
		case "other":
			gotOther = true
			if token.TokenHash != service.HashToken(otherToken) || token.Scope != "read" {
				t.Fatalf("other token was modified: %+v", token)
			}
		}
	}
	if !gotProfile || !gotOther {
		t.Fatalf("expected profile and unrelated token: %+v", tokens)
	}
}

func TestAdminProfileTokenCreatesNamedProfileWhenMissing(t *testing.T) {
	app, database, admin, apiToken := newAdminProfileAPITestApp(t)
	request := adminProfileAPIRequest(http.MethodPost, "/api/v1/server/administration/admin-profile/profile/token", "admin-profile", apiToken, nil)
	response := httptest.NewRecorder()
	app.adminProfileTokenAPI(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("profile token creation = %d %s", response.Code, response.Body.String())
	}
	tokens, err := database.ListAdminAPITokensForAdmin(context.Background(), admin.ID)
	if err != nil || len(tokens) != 2 {
		t.Fatalf("tokens = %+v, %v", tokens, err)
	}
	var profileCount int
	for _, token := range tokens {
		if token.Name == "profile" {
			profileCount++
		}
	}
	if profileCount != 1 {
		t.Fatalf("profile token count = %d; tokens=%+v", profileCount, tokens)
	}
}

func TestAdminProfilePatchRequiresPasswordForEmailAndPersistsNotificationEmail(t *testing.T) {
	app, database, admin, apiToken := newAdminProfileAPITestApp(t)
	patch := func(currentPassword string) *httptest.ResponseRecorder {
		body, err := json.Marshal(adminProfileUpdateRequest{Email: stringPointer("new-admin@example.test"), NotificationEmail: stringPointer("alerts@example.test"), CurrentPassword: currentPassword})
		if err != nil {
			t.Fatal(err)
		}
		request := adminProfileAPIRequest(http.MethodPatch, "/api/v1/server/administration/admin-profile/profile", "admin-profile", apiToken, strings.NewReader(string(body)))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		app.adminProfileAPI(response, request)
		return response
	}
	if response := patch("incorrect-password"); response.Code != http.StatusForbidden {
		t.Fatalf("wrong password profile update = %d %s", response.Code, response.Body.String())
	}
	if response := patch("CurrentAdminPassword123"); response.Code != http.StatusOK || strings.Contains(response.Body.String(), "CurrentAdminPassword123") {
		t.Fatalf("profile update = %d %s", response.Code, response.Body.String())
	}
	updated, err := database.AdminByID(context.Background(), admin.ID)
	if err != nil || updated.Email != "new-admin@example.test" || updated.NotificationEmail != "alerts@example.test" || !updated.EmailVerified || !updated.NotificationEmailVerified {
		t.Fatalf("updated administrator = %+v, %v", updated, err)
	}
}

func TestAdminProfileTokenFlashIsSessionBoundAndOneTime(t *testing.T) {
	app, database, admin, _ := newAdminProfileAPITestApp(t)
	const sessionToken = "profile-flash-session"
	csrfToken := signedTestCSRF(t, database)
	if err := database.CreateSession(context.Background(), store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	values := url.Values{"csrf_token": {csrfToken}, "current_password": {"CurrentAdminPassword123"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/admin-profile/profile/token", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("admin_username", admin.Username)
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	app.adminProfileTokenPageAction(response, request)
	if response.Code != http.StatusSeeOther || !strings.HasSuffix(response.Header().Get("Location"), "/profile") {
		t.Fatalf("profile token HTML action = %d %s %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	profileToken, exists := app.consumeAdminProfileTokenFlash(service.HashToken(sessionToken))
	if !exists || !strings.HasPrefix(profileToken, "adm_") {
		t.Fatalf("profile token flash = %q, %v", profileToken, exists)
	}
	if next, exists := app.consumeAdminProfileTokenFlash(service.HashToken(sessionToken)); exists || next != "" {
		t.Fatalf("profile token flash was reusable: %q, %v", next, exists)
	}
}

func TestAdminProfileTokenAdoptsExistingSameAdminToken(t *testing.T) {
	app, database, admin, _ := newAdminProfileAPITestApp(t)
	ctx := context.Background()
	const sessionToken = "profile-adopt-session"
	csrfToken := signedTestCSRF(t, database)
	const existingToken = "adm_existing-token-to-adopt"
	const previousToken = "adm_previous-profile-token"
	if err := database.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for _, token := range []store.AdminAPIToken{
		{AdminID: admin.ID, Name: "profile", TokenHash: service.HashToken(previousToken), TokenPrefix: previousToken[:12], Scope: "read"},
		{AdminID: admin.ID, Name: "workstation", TokenHash: service.HashToken(existingToken), TokenPrefix: existingToken[:12], Scope: "read-write"},
	} {
		if err := database.CreateAdminAPIToken(ctx, token); err != nil {
			t.Fatal(err)
		}
	}
	values := url.Values{"csrf_token": {csrfToken}, "existing_token": {existingToken}, "current_password": {"CurrentAdminPassword123"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/admin-profile/profile/token/existing", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("admin_username", admin.Username)
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	app.adminProfileTokenPageAction(response, request)
	if response.Code != http.StatusSeeOther || strings.Contains(response.Body.String(), existingToken) || strings.Contains(response.Header().Get("Location"), existingToken) {
		t.Fatalf("existing profile token adoption = %d %s %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	tokens, err := database.ListAdminAPITokensForAdmin(ctx, admin.ID)
	if err != nil || len(tokens) != 2 {
		t.Fatalf("adopted profile token = %+v, %v", tokens, err)
	}
	var adopted, unrelated bool
	for _, token := range tokens {
		if token.Name == "profile" && token.TokenHash == service.HashToken(existingToken) && token.Scope == "read-write" {
			adopted = true
		}
		if token.Name == "test" {
			unrelated = true
		}
	}
	if !adopted || !unrelated {
		t.Fatalf("adopted profile or unrelated token was lost: %+v", tokens)
	}
}

func TestAdminEmailVerificationUsesAdministratorPrincipal(t *testing.T) {
	app, database, admin, _ := newAdminProfileAPITestApp(t)
	const rawToken = "admin-email-verification-link"
	if err := database.CreateUserEmailVerification(context.Background(), store.UserEmailVerification{TokenHash: service.HashToken(rawToken), UserID: admin.ID, UserType: "admin", Email: "verified-admin@example.test", EmailType: "account", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	path := "/server/auth/verify/" + rawToken
	get := negotiatedTestRequest(http.MethodGet, path, nil)
	getResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), "Confirm this email address") {
		t.Fatalf("administrator verification GET = %d %s", getResponse.Code, getResponse.Body.String())
	}
	var csrf, csrfCookie string
	for _, cookie := range getResponse.Result().Cookies() {
		if cookie.Name == userCSRFCookie {
			csrfCookie = cookie.Value
		}
	}
	if csrfCookie == "" {
		t.Fatal("verification page did not set a CSRF cookie")
	}
	for _, marker := range []string{`name="csrf_token" value="`} {
		start := strings.LastIndex(getResponse.Body.String(), marker)
		if start >= 0 {
			start += len(marker)
			end := strings.IndexByte(getResponse.Body.String()[start:], '"')
			if end >= 0 {
				csrf = getResponse.Body.String()[start : start+end]
			}
		}
	}
	if csrf == "" {
		t.Fatal("verification form did not contain its CSRF token")
	}
	if !service.CSRFMatches(csrf, service.HashToken(csrfCookie)) {
		t.Fatal("verification form token did not match its CSRF cookie")
	}
	values := url.Values{"csrf_token": {csrf}}
	post := negotiatedTestRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrfCookie})
	verified := httptest.NewRecorder()
	app.Handler().ServeHTTP(verified, post)
	if verified.Code != http.StatusOK || !strings.Contains(verified.Body.String(), "administrator email address is now verified") {
		t.Fatalf("administrator verification POST = %d %s", verified.Code, verified.Body.String())
	}
	updated, err := database.AdminByID(context.Background(), admin.ID)
	if err != nil || updated.Email != "verified-admin@example.test" || !updated.EmailVerified {
		t.Fatalf("verified administrator = %+v, %v", updated, err)
	}
}

func newAdminProfileAPITestApp(t *testing.T) (*App, *store.Store, store.Admin, string) {
	t.Helper()
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	passwordHash, err := service.HashPassword("CurrentAdminPassword123")
	if err != nil {
		t.Fatal(err)
	}
	admin := store.Admin{Username: "admin-profile", Email: "admin-profile@example.test", PasswordHash: passwordHash}
	if err := database.CreateAdmin(context.Background(), admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(context.Background(), admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	apiToken := "adm_admin-profile-api-token"
	if err := database.CreateAdminAPIToken(context.Background(), store.AdminAPIToken{AdminID: admin.ID, Name: "test", TokenHash: service.HashToken(apiToken), TokenPrefix: apiToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Users.RequireEmailVerification = false
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	return app, database, admin, apiToken
}

func adminProfileAPIRequest(method, path, username, token string, body io.Reader) *http.Request {
	request := httptest.NewRequest(method, path, body)
	request.Header.Set("Authorization", "Bearer "+token)
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("admin_username", username)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
}

func stringPointer(value string) *string { return &value }
