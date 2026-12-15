package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestActivationPublicOriginUsesConfiguredValuesAndRejectsRequestHost(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/users", nil)
	request.Host = "attacker.invalid"
	if validActivationRequestHost(request, "example.test") {
		t.Fatal("request host outside the configured domain was accepted")
	}
	if _, err := activationPublicOrigin("http://news.example.test/path", "example.test", request, false); err == nil {
		t.Fatal("clearnet origin with HTTP and path was accepted")
	}
	if _, err := activationPublicOrigin("", "", request, false); err == nil {
		t.Fatal("missing public origin and DOMAIN fallback were accepted")
	}
	if got, err := activationPublicOrigin("https://news.example.test", "example.test", request, false); err != nil || got != "https://news.example.test" {
		t.Fatalf("configured public origin = %q, %v", got, err)
	}
}

func TestActivationTokenIsRedactedFromRequestLogs(t *testing.T) {
	for path, want := range map[string]string{
		"/server/auth/activate/one-time-secret":        "/server/auth/activate/{token}",
		"/server/auth/verify/one-time-secret":          "/server/auth/verify/{token}",
		"/orgs/community/email/verify/one-time-secret": "/orgs/community/email/verify/{token}",
	} {
		if got := redactedSensitivePath(path); got != want {
			t.Errorf("redacted sensitive path %q = %q; want %q", path, got, want)
		}
	}
}

func TestSensitiveLinkResponsesAreNotCachedOrReferred(t *testing.T) {
	app := newPreferenceTestApp(t)
	for _, path := range []string{
		"/server/auth/password/reset/reset-token",
		"/server/auth/verify/verify-token",
		"/server/auth/activate/activation-token",
		"/server/auth/invite/user/invite-token",
		"/server/security/report/report-id",
		"/orgs/community/invites/invite-token",
		"/orgs/community/email/verify/verify-token",
	} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		app.securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(response, request)
		if response.Header().Get("Referrer-Policy") != "no-referrer" || response.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("sensitive link %q headers: Referrer-Policy=%q Cache-Control=%q", path, response.Header().Get("Referrer-Policy"), response.Header().Get("Cache-Control"))
		}
	}
}

func TestAdminCanCreateAndActivateUserWithoutJavaScript(t *testing.T) {
	t.Setenv("DOMAIN", "example.test")
	t.Setenv("PUBLIC_ORIGIN", "")
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	const adminToken = "adm_activation-test-token"
	createModerationAdminToken(t, app, adminToken)

	createRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/users", strings.NewReader(`{"username":"activation-user","email":"activation@example.test","role":"user"}`))
	createRequest.Host = "example.test"
	createRequest.Header.Set("Content-Type", "application/json")
	createRequest.Header.Set("Authorization", "Bearer "+adminToken)
	createResponse := httptest.NewRecorder()
	app.adminCreateUserActivationAPI(createResponse, createRequest)
	if createResponse.Code != http.StatusCreated {
		t.Fatalf("create response = %d: %s", createResponse.Code, createResponse.Body.String())
	}
	var created struct {
		Data userActivationCreateResponse `json:"data"`
	}
	if err := json.Unmarshal(createResponse.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Data.Status != "pending_activation" || created.Data.Delivery != "unavailable" || created.Data.ActivationURL == nil || !strings.HasPrefix(*created.Data.ActivationURL, "https://example.test/server/auth/activate/") {
		t.Fatalf("created activation response = %+v", created.Data)
	}
	activationURL, err := url.Parse(*created.Data.ActivationURL)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.TrimPrefix(activationURL.Path, "/server/auth/activate/")
	user, err := app.Store.UserByUsername(ctx, "activation-user")
	if err != nil {
		t.Fatal(err)
	}

	activationPageRequest := httptest.NewRequest(http.MethodGet, activationURL.Path, nil)
	activationPageRequest.SetPathValue("token", token)
	activationPageResponse := httptest.NewRecorder()
	app.userAccountActivation(activationPageResponse, activationPageRequest)
	if activationPageResponse.Code != http.StatusOK {
		t.Fatalf("activation page response = %d: %s", activationPageResponse.Code, activationPageResponse.Body.String())
	}
	var csrfCookie *http.Cookie
	for _, cookie := range activationPageResponse.Result().Cookies() {
		if cookie.Name == userCSRFCookie {
			csrfCookie = cookie
		}
	}
	if csrfCookie == nil {
		t.Fatal("activation page did not set its CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrfCookie.Value}, "password": {"correct-horse-battery"}, "password_confirm": {"correct-horse-battery"}}
	activateRequest := httptest.NewRequest(http.MethodPost, activationURL.Path, strings.NewReader(form.Encode()))
	activateRequest.SetPathValue("token", token)
	activateRequest.AddCookie(csrfCookie)
	activateRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	activateResponse := httptest.NewRecorder()
	app.userAccountActivation(activateResponse, activateRequest)
	if activateResponse.Code != http.StatusSeeOther {
		t.Fatalf("activation response = %d: %s", activateResponse.Code, activateResponse.Body.String())
	}
	activatedUser, err := app.Store.UserByUsername(ctx, user.Username)
	if err != nil || activatedUser.PasswordHash == "" || activatedUser.PasswordHash == user.PasswordHash {
		t.Fatalf("activated account user = %+v, %v", activatedUser, err)
	}

	replayRequest := httptest.NewRequest(http.MethodPost, activationURL.Path, strings.NewReader(form.Encode()))
	replayRequest.SetPathValue("token", token)
	replayRequest.AddCookie(csrfCookie)
	replayRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayResponse := httptest.NewRecorder()
	app.userAccountActivation(replayResponse, replayRequest)
	if replayResponse.Code != http.StatusBadRequest {
		t.Fatalf("activation replay response = %d: %s", replayResponse.Code, replayResponse.Body.String())
	}
}

func TestAdminCreateRequiresConfiguredActivationOriginBeforeCreatingUser(t *testing.T) {
	t.Setenv("DOMAIN", "")
	t.Setenv("PUBLIC_ORIGIN", "https://environment.example.test")
	app := newPreferenceTestApp(t)
	const adminToken = "adm_activation-no-origin"
	createModerationAdminToken(t, app, adminToken)

	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/users", strings.NewReader(`{"username":"no-origin-user","email":"no-origin@example.test"}`))
	request.Host = "example.test"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+adminToken)
	response := httptest.NewRecorder()
	app.adminCreateUserActivationAPI(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("missing origin response = %d: %s", response.Code, response.Body.String())
	}
	if _, err := app.Store.UserByUsername(context.Background(), "no-origin-user"); err == nil {
		t.Fatal("user was created without a configured public activation origin")
	}
}
