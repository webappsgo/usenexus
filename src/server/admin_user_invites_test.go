package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminUserInvitesPageCreatesListsRevokesAndProtectsInvites(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	admin := store.Admin{Username: "invite-page-admin", Email: "invite-page@example.test", PasswordHash: "unused"}
	if err := app.Store.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	const sessionToken, csrfToken = "invite-page-session", "invite-page-csrf"
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	pageURL := "/server/administration/users/invites"
	unauthorized := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthorized, negotiatedTestRequest(http.MethodGet, pageURL, nil))
	if unauthorized.Code != http.StatusSeeOther || unauthorized.Header().Get("Location") != "/server/auth/login?admin=1" {
		t.Fatalf("unauthenticated invite page returned %d, Location %q", unauthorized.Code, unauthorized.Header().Get("Location"))
	}
	request := negotiatedTestRequest(http.MethodGet, pageURL, nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(strings.ToLower(response.Body.String()), "<script") || !strings.Contains(response.Body.String(), `name="action" value="create"`) || !strings.Contains(response.Body.String(), `name="expiration"`) {
		t.Fatalf("invite page returned %d or omitted no-JS controls: %s", response.Code, response.Body.String())
	}

	missingCSRF := url.Values{"action": {"create"}, "username": {"page-invitee"}, "expiration": {"24h"}}
	request = negotiatedTestRequest(http.MethodPost, pageURL, strings.NewReader(missingCSRF.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("invite creation without CSRF returned %d", response.Code)
	}

	createForm := url.Values{"csrf_token": {csrfToken}, "action": {"create"}, "username": {"page-invitee"}, "expiration": {"24h"}}
	request = negotiatedTestRequest(http.MethodPost, pageURL, strings.NewReader(createForm.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), "/server/auth/invite/user/") {
		t.Fatalf("invite creation returned %d: %s", response.Code, response.Body.String())
	}
	start := strings.Index(response.Body.String(), "/server/auth/invite/user/")
	if start < 0 {
		t.Fatal("one-time invite link was not rendered")
	}
	link := response.Body.String()[start:]
	if end := strings.IndexAny(link, "<\" "); end >= 0 {
		link = link[:end]
	}
	rawToken := strings.TrimPrefix(link, "/server/auth/invite/user/")
	if rawToken == "" {
		t.Fatal("one-time invite token was empty")
	}
	if strings.Count(response.Body.String(), rawToken) != 1 {
		t.Fatalf("one-time invite token appeared %d times in the creation response", strings.Count(response.Body.String(), rawToken))
	}
	invites, err := app.Store.ListUserInvites(ctx)
	if err != nil || len(invites) != 1 || invites[0].TokenHash == rawToken || invites[0].ID == "" {
		t.Fatalf("stored invite = %+v, %v", invites, err)
	}
	inviteID := invites[0].ID

	request = negotiatedTestRequest(http.MethodGet, pageURL, nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), rawToken) || !strings.Contains(response.Body.String(), "page-invitee") {
		t.Fatalf("invite list leaked the one-time token or omitted invite: %d %s", response.Code, response.Body.String())
	}

	revokeForm := url.Values{"csrf_token": {csrfToken}, "action": {"revoke"}, "invite_id": {inviteID}}
	request = negotiatedTestRequest(http.MethodPost, pageURL, strings.NewReader(revokeForm.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != pageURL {
		t.Fatalf("invite revoke returned %d, Location %q", response.Code, response.Header().Get("Location"))
	}
	request = negotiatedTestRequest(http.MethodGet, pageURL, nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "revoked") {
		t.Fatalf("revoked invite was not retained with status: %d %s", response.Code, response.Body.String())
	}
	if _, err := app.Store.CompleteUserInvite(ctx, service.HashToken(rawToken), "invitee@example.test", "unused-password-hash", true, time.Now()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("revoked invite acceptance error = %v, want sql.ErrNoRows", err)
	}
}

func TestAdminUserInvitesBearerAPIHidesCodesExceptOnCreation(t *testing.T) {
	app := newPreferenceTestApp(t)
	const token = "adm_user-invites-api-test"
	createModerationAdminToken(t, app, token)
	const base = "/api/v1/server/administration/users/invites"

	unauthorized := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthorized, negotiatedTestRequest(http.MethodGet, base, nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list returned %d", unauthorized.Code)
	}
	list := func(path string) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(http.MethodGet, path, nil)
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	response := list(base)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "token_hash") {
		t.Fatalf("empty invite list returned %d: %s", response.Code, response.Body.String())
	}

	create := negotiatedTestRequest(http.MethodPost, base, strings.NewReader(`{"username":"api-invitee","expires_at":null}`))
	create.Header.Set("Content-Type", "application/json")
	create.Header.Set("Authorization", "Bearer "+token)
	created := httptest.NewRecorder()
	app.Handler().ServeHTTP(created, create)
	if created.Code != http.StatusCreated {
		t.Fatalf("invite API create returned %d: %s", created.Code, created.Body.String())
	}
	var result struct {
		Data struct {
			ID       string `json:"id"`
			Code     string `json:"code"`
			Username string `json:"username"`
			MaxUses  int    `json:"max_uses"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Data.ID == "" || result.Data.Code == "" || result.Data.Username != "api-invitee" || result.Data.MaxUses != 1 {
		t.Fatalf("invite creation response = %+v", result.Data)
	}
	id, code := result.Data.ID, result.Data.Code
	response = list(base + "/" + id)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), code) || strings.Contains(response.Body.String(), "token_hash") || !strings.Contains(response.Body.String(), "active") {
		t.Fatalf("invite detail exposed a secret or omitted state: %d %s", response.Code, response.Body.String())
	}
	response = list(base)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), code) {
		t.Fatalf("invite list exposed the one-time code: %d %s", response.Code, response.Body.String())
	}

	revoke := negotiatedTestRequest(http.MethodDelete, base+"/"+id, nil)
	revoke.Header.Set("Authorization", "Bearer "+token)
	revoked := httptest.NewRecorder()
	app.Handler().ServeHTTP(revoked, revoke)
	if revoked.Code != http.StatusOK {
		t.Fatalf("invite API revoke returned %d: %s", revoked.Code, revoked.Body.String())
	}
	response = list(base + "/" + id)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "revoked") || strings.Contains(response.Body.String(), code) {
		t.Fatalf("revoked invite detail = %d %s", response.Code, response.Body.String())
	}
}
