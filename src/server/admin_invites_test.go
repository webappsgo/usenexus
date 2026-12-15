package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminInviteAPICreatesValidatesAndConsumesSingleUse(t *testing.T) {
	app := newPreferenceTestApp(t)
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "primary-inviter", Email: "primary-inviter@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	app.operatorToken = "adm_test-admin-invite-token"
	create := negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/admins/invite", strings.NewReader(`{"expires_at":null}`))
	create.Header.Set("Content-Type", "application/json")
	create.Header.Set("Authorization", "Bearer "+app.operatorToken)
	created := httptest.NewRecorder()
	app.Handler().ServeHTTP(created, create)
	if created.Code != http.StatusCreated {
		t.Fatalf("create invitation returned %d: %s", created.Code, created.Body.String())
	}
	var payload struct {
		Data struct {
			ID        string `json:"id"`
			InviteURL string `json:"url"`
			MaxUses   int    `json:"max_uses"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &payload); err != nil || payload.Data.ID == "" || payload.Data.InviteURL == "" || payload.Data.MaxUses != 1 {
		t.Fatalf("invitation response missing one-time URL: %v %s", err, created.Body.String())
	}
	parts := strings.Split(strings.TrimRight(payload.Data.InviteURL, "/"), "/")
	token := parts[len(parts)-1]
	if token == "" {
		t.Fatal("invitation URL has no token")
	}
	invite, err := app.Store.AdminInviteByTokenHash(t.Context(), service.HashToken(token), time.Now().UTC())
	if err != nil || invite.ExpiresAt != nil {
		t.Fatalf("unlimited invite lookup = %+v, %v", invite, err)
	}
	validate := negotiatedTestRequest(http.MethodGet, "/api/v1/server/auth/invite/server/"+token, nil)
	validated := httptest.NewRecorder()
	app.Handler().ServeHTTP(validated, validate)
	if validated.Code != http.StatusOK || strings.Contains(validated.Body.String(), "primary-inviter") {
		t.Fatalf("validate invitation response = %d %s", validated.Code, validated.Body.String())
	}
	accept := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/invite/server/"+token, strings.NewReader(`{"username":"invited-admin","email":"invited@example.test","password":"CorrectHorseBattery9"}`))
	accept.Header.Set("Content-Type", "application/json")
	accepted := httptest.NewRecorder()
	app.Handler().ServeHTTP(accepted, accept)
	if accepted.Code != http.StatusCreated || !strings.Contains(accepted.Body.String(), `"status":"active"`) || strings.Contains(accepted.Body.String(), "CorrectHorseBattery9") {
		t.Fatalf("accept invitation response = %d %s", accepted.Code, accepted.Body.String())
	}
	replayRequest := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/invite/server/"+token, strings.NewReader(`{"username":"invited-admin","email":"invited@example.test","password":"CorrectHorseBattery9"}`))
	replayRequest.Header.Set("Content-Type", "application/json")
	replay := httptest.NewRecorder()
	app.Handler().ServeHTTP(replay, replayRequest)
	if replay.Code != http.StatusNotFound {
		t.Fatalf("replayed invitation returned %d: %s", replay.Code, replay.Body.String())
	}
}

func TestAdminInviteListAndRevokeAreScopedToCreator(t *testing.T) {
	app := newPreferenceTestApp(t)
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "primary-inviter", Email: "primary-inviter@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	app.operatorToken = "adm_test-admin-invite-list-token"
	create := negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/admins/invite", strings.NewReader(`{"max_uses":0}`))
	create.Header.Set("Content-Type", "application/json")
	create.Header.Set("Authorization", "Bearer "+app.operatorToken)
	created := httptest.NewRecorder()
	app.Handler().ServeHTTP(created, create)
	if created.Code != http.StatusCreated {
		t.Fatalf("create invitation returned %d: %s", created.Code, created.Body.String())
	}
	var own struct {
		Data struct {
			ID  string `json:"id"`
			URL string `json:"url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &own); err != nil || own.Data.ID == "" || own.Data.URL == "" {
		t.Fatalf("create response omitted invite metadata: %v %s", err, created.Body.String())
	}

	if err := app.Store.CreateAdmin(t.Context(), store.Admin{Username: "other-inviter", Email: "other-inviter@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	other, err := app.Store.AdminByUsername(t.Context(), "other-inviter")
	if err != nil {
		t.Fatal(err)
	}
	const foreignInviteID = "foreign-admin-invite"
	const foreignInviteHash = "foreign-admin-invite-token-hash"
	if err := app.Store.CreateAdminInvite(t.Context(), store.AdminInvite{ID: foreignInviteID, TokenHash: foreignInviteHash, CreatedBy: other.ID, MaxUses: 1}); err != nil {
		t.Fatal(err)
	}

	list := negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/admins/invites", nil)
	list.Header.Set("Authorization", "Bearer "+app.operatorToken)
	listed := httptest.NewRecorder()
	app.Handler().ServeHTTP(listed, list)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), own.Data.ID) || strings.Contains(listed.Body.String(), foreignInviteID) || strings.Contains(listed.Body.String(), foreignInviteHash) || strings.Contains(listed.Body.String(), own.Data.URL) {
		t.Fatalf("invite list leaked or omitted creator-scoped data: %d %s", listed.Code, listed.Body.String())
	}

	revoke := negotiatedTestRequest(http.MethodDelete, "/api/v1/server/administration/admins/invites/"+own.Data.ID, nil)
	revoke.Header.Set("Authorization", "Bearer "+app.operatorToken)
	revoked := httptest.NewRecorder()
	app.Handler().ServeHTTP(revoked, revoke)
	if revoked.Code != http.StatusOK || !strings.Contains(revoked.Body.String(), `"status":"revoked"`) {
		t.Fatalf("revoke own invitation returned %d: %s", revoked.Code, revoked.Body.String())
	}

	list = negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/admins/invites", nil)
	list.Header.Set("Authorization", "Bearer "+app.operatorToken)
	listed = httptest.NewRecorder()
	app.Handler().ServeHTTP(listed, list)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"status":"revoked"`) {
		t.Fatalf("revoked invitation status was not retained: %d %s", listed.Code, listed.Body.String())
	}

	revoke = negotiatedTestRequest(http.MethodDelete, "/api/v1/server/administration/admins/invites/"+foreignInviteID, nil)
	revoke.Header.Set("Authorization", "Bearer "+app.operatorToken)
	revoked = httptest.NewRecorder()
	app.Handler().ServeHTTP(revoked, revoke)
	if revoked.Code != http.StatusNotFound {
		t.Fatalf("revoking another administrator's invitation returned %d, want 404: %s", revoked.Code, revoked.Body.String())
	}
}

func TestAdminInvitePagesDefaultToOneUseAndAcceptWithoutJavaScript(t *testing.T) {
	app := newPreferenceTestApp(t)
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "page-inviter", Email: "page-inviter@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(t.Context(), "page-inviter")
	if err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRecorder()
	if err := app.startSession(login, negotiatedTestRequest(http.MethodPost, "/", nil), admin); err != nil {
		t.Fatal(err)
	}
	adminCookies := login.Result().Cookies()
	csrf := ""
	for _, cookie := range adminCookies {
		if cookie.Name == "usenexus_csrf" {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("administrator session did not issue a CSRF cookie")
	}

	page := negotiatedTestRequest(http.MethodGet, "/server/administration/admins/invite", nil)
	page.Header.Set("Accept", "text/html")
	for _, cookie := range adminCookies {
		page.AddCookie(cookie)
	}
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), `name="max_uses"`) || strings.Contains(pageResponse.Body.String(), `name="max_uses" type="number" value="1" required`) {
		t.Fatalf("invite page response = %d: %s", pageResponse.Code, pageResponse.Body.String())
	}
	guestCSRF := ""
	for _, cookie := range pageResponse.Result().Cookies() {
		if cookie.Name == userCSRFCookie {
			guestCSRF = cookie.Value
		}
	}
	if guestCSRF == "" {
		t.Fatal("invite page did not issue a CSRF cookie")
	}

	form := url.Values{"csrf_token": {guestCSRF}, "expiration": {"24h"}}
	create := negotiatedTestRequest(http.MethodPost, "/server/administration/admins/invite", strings.NewReader(form.Encode()))
	create.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	create.Header.Set("Accept", "text/html")
	for _, cookie := range adminCookies {
		create.AddCookie(cookie)
	}
	create.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: guestCSRF})
	created := httptest.NewRecorder()
	app.Handler().ServeHTTP(created, create)
	if created.Code != http.StatusCreated {
		t.Fatalf("invite form returned %d: %s", created.Code, created.Body.String())
	}
	const invitePrefix = "/server/auth/invite/server/"
	start := strings.Index(created.Body.String(), invitePrefix)
	if start < 0 {
		t.Fatalf("invite form did not show the one-time URL: %s", created.Body.String())
	}
	token := strings.FieldsFunc(created.Body.String()[start+len(invitePrefix):], func(r rune) bool { return r == '"' || r == '<' || r == '&' })[0]
	invite, err := app.Store.AdminInviteByTokenHash(t.Context(), service.HashToken(token), time.Now().UTC())
	if err != nil || invite.MaxUses != 1 {
		t.Fatalf("default invite use count = %+v, %v", invite, err)
	}

	acceptPath := invitePrefix + token
	acceptPage := negotiatedTestRequest(http.MethodGet, acceptPath, nil)
	acceptPage.Header.Set("Accept", "text/html")
	acceptPageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(acceptPageResponse, acceptPage)
	if acceptPageResponse.Code != http.StatusOK || acceptPageResponse.Header().Get("Cache-Control") != "no-store" || acceptPageResponse.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("invite acceptance page = %d, headers=%v: %s", acceptPageResponse.Code, acceptPageResponse.Header(), acceptPageResponse.Body.String())
	}
	userCSRF := ""
	for _, cookie := range acceptPageResponse.Result().Cookies() {
		if cookie.Name == userCSRFCookie {
			userCSRF = cookie.Value
		}
	}
	if userCSRF == "" {
		t.Fatal("invite acceptance page did not issue a CSRF cookie")
	}
	acceptForm := url.Values{"csrf_token": {userCSRF}, "username": {"invited-page-admin"}, "email": {"invited-page@example.test"}, "password": {"CorrectHorseBattery9"}, "password_confirm": {"CorrectHorseBattery9"}}
	accept := negotiatedTestRequest(http.MethodPost, acceptPath, strings.NewReader(acceptForm.Encode()))
	accept.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	accept.Header.Set("Accept", "text/html")
	accept.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: userCSRF})
	accepted := httptest.NewRecorder()
	app.Handler().ServeHTTP(accepted, accept)
	if accepted.Code != http.StatusSeeOther {
		t.Fatalf("invite acceptance form returned %d: %s", accepted.Code, accepted.Body.String())
	}
	if _, err := app.Store.AdminByUsername(t.Context(), "invited-page-admin"); err != nil {
		t.Fatalf("accepted invite did not create administrator: %v", err)
	}
}

func TestAdminInvitePageListsAndRevokesOnlyOwnedInvitesWithoutJavaScript(t *testing.T) {
	app := newPreferenceTestApp(t)
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "page-inviter", Email: "page-inviter@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(t.Context(), "page-inviter")
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateAdminInvite(t.Context(), store.AdminInvite{ID: "web-owned-invite", TokenHash: "web-owned-invite-hash", CreatedBy: admin.ID, MaxUses: 1}); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateAdmin(t.Context(), store.Admin{Username: "other-inviter", Email: "other-inviter@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	other, err := app.Store.AdminByUsername(t.Context(), "other-inviter")
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateAdminInvite(t.Context(), store.AdminInvite{ID: "web-foreign-invite", TokenHash: "web-foreign-invite-hash", CreatedBy: other.ID, MaxUses: 1}); err != nil {
		t.Fatal(err)
	}

	login := httptest.NewRecorder()
	if err := app.startSession(login, negotiatedTestRequest(http.MethodPost, "/", nil), admin); err != nil {
		t.Fatal(err)
	}
	adminCookies := login.Result().Cookies()
	page := negotiatedTestRequest(http.MethodGet, "/server/administration/admins/invite", nil)
	page.Header.Set("Accept", "text/html")
	for _, cookie := range adminCookies {
		page.AddCookie(cookie)
	}
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), `web-owned-invite/revoke`) || strings.Contains(pageResponse.Body.String(), "web-foreign-invite") || strings.Contains(pageResponse.Body.String(), "web-owned-invite-hash") {
		t.Fatalf("invite page did not show only safe owned-invite metadata: %d %s", pageResponse.Code, pageResponse.Body.String())
	}
	csrf := ""
	for _, cookie := range pageResponse.Result().Cookies() {
		if cookie.Name == userCSRFCookie {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("invite page did not issue a CSRF cookie")
	}

	form := url.Values{"csrf_token": {csrf}}
	revoke := negotiatedTestRequest(http.MethodPost, "/server/administration/admins/invites/web-owned-invite/revoke", strings.NewReader(form.Encode()))
	revoke.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revoke.Header.Set("Accept", "text/html")
	for _, cookie := range adminCookies {
		revoke.AddCookie(cookie)
	}
	revoke.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrf})
	revoked := httptest.NewRecorder()
	app.Handler().ServeHTTP(revoked, revoke)
	if revoked.Code != http.StatusSeeOther {
		t.Fatalf("revoke invitation form returned %d: %s", revoked.Code, revoked.Body.String())
	}
	invites, err := app.Store.AdminInvitesByCreator(t.Context(), admin.ID)
	if err != nil || len(invites) != 1 || adminInviteStatus(invites[0], time.Now().UTC()) != "revoked" {
		t.Fatalf("web invite revoke did not persist: invites=%+v err=%v", invites, err)
	}
}
