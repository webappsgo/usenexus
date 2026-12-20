package server

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAuthCheckAPIValidatesOperatorTokenWithoutEchoingIt(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.operatorToken = "adm_test-auth-check-token"

	request := negotiatedTestRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
	request.Header.Set("Authorization", "Bearer "+app.operatorToken)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"kind":"operator"`) {
		t.Fatalf("valid operator token response = %d %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), app.operatorToken) {
		t.Fatal("auth check response exposed the bearer token")
	}
}

func TestAuthCheckAPIRejectsInvalidTokenUniformly(t *testing.T) {
	app := newPreferenceTestApp(t)
	for _, test := range []struct {
		authorization string
		challenge     string
	}{
		{authorization: "", challenge: `Bearer realm="usenexus"`},
		{authorization: "Basic abc", challenge: `Bearer realm="usenexus"`},
		{authorization: "Bearer adm_invalid", challenge: `Bearer realm="usenexus", error="invalid_token"`},
	} {
		request := negotiatedTestRequest(http.MethodGet, "/api/v1/server/auth/check", nil)
		if test.authorization != "" {
			request.Header.Set("Authorization", test.authorization)
		}
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized || response.Header().Get("WWW-Authenticate") != test.challenge {
			t.Errorf("authorization %q response = %d, WWW-Authenticate %q", test.authorization, response.Code, response.Header().Get("WWW-Authenticate"))
		}
	}
}

func TestBearerChallengeUsesInsufficientScopeError(t *testing.T) {
	response := httptest.NewRecorder()
	setBearerInsufficientScopeChallenge(response)
	if got := response.Header().Get("WWW-Authenticate"); got != `Bearer error="insufficient_scope"` {
		t.Fatalf("insufficient-scope challenge = %q", got)
	}
}

func TestAdminBearerAPIUsesRealmAndInvalidTokenChallenges(t *testing.T) {
	app := newPreferenceTestApp(t)
	for _, test := range []struct {
		authorization string
		challenge     string
	}{
		{challenge: `Bearer realm="usenexus"`},
		{authorization: "Bearer invalid-token", challenge: `Bearer realm="usenexus", error="invalid_token"`},
	} {
		request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/settings", nil)
		if test.authorization != "" {
			request.Header.Set("Authorization", test.authorization)
		}
		response := httptest.NewRecorder()
		if _, ok := app.adminBearerAPIRequest(response, request, false); ok {
			t.Fatal("unauthenticated administrator was accepted")
		}
		if response.Code != http.StatusUnauthorized || response.Header().Get("WWW-Authenticate") != test.challenge {
			t.Errorf("authorization %q response = %d, WWW-Authenticate %q", test.authorization, response.Code, response.Header().Get("WWW-Authenticate"))
		}
	}
}

func TestPasswordResetPathTokenRouteRendersAndRejectsTokens(t *testing.T) {
	app := newPreferenceTestApp(t)
	const rawToken = "opaque_token-123"
	user := store.User{Username: "reset-user", Email: "reset@example.test", PasswordHash: "unused", Verified: true}
	if err := app.Store.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	user, err := app.Store.UserByUsername(context.Background(), user.Username)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateUserPasswordReset(context.Background(), store.UserPasswordReset{TokenHash: service.HashToken(rawToken), UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	request := negotiatedTestRequest(http.MethodGet, "/server/auth/password/reset/"+rawToken, nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET reset route returned %d: %s", response.Code, response.Body.String())
	}
	if response.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("reset response Referrer-Policy = %q, want no-referrer", response.Header().Get("Referrer-Policy"))
	}
	if !strings.Contains(response.Body.String(), `action="/server/auth/password/reset/`+rawToken+`"`) {
		t.Fatalf("reset form did not preserve its path token: %s", response.Body.String())
	}
	invalid := negotiatedTestRequest(http.MethodGet, "/server/auth/password/reset/invalid", nil)
	invalidResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(invalidResponse, invalid)
	if invalidResponse.Code != http.StatusNotFound {
		t.Fatalf("invalid reset token returned %d, want 404", invalidResponse.Code)
	}
}

type passwordResetTestEmailSender struct {
	messages []service.EmailMessage
}

func (s *passwordResetTestEmailSender) Configured() bool           { return true }
func (s *passwordResetTestEmailSender) Test(context.Context) error { return nil }
func (s *passwordResetTestEmailSender) Send(_ context.Context, message service.EmailMessage) error {
	s.messages = append(s.messages, message)
	return nil
}

func TestPasswordResetEmailUsesPathToken(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.Config.Server.FQDN = "example.com"
	if err := app.Store.CreateUser(context.Background(), store.User{Username: "reset-user", Email: "reset@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	sender := &passwordResetTestEmailSender{}
	app.EmailSender = sender
	csrf := signedTestCSRF(t, app.Store)
	form := url.Values{"identifier": {"reset-user"}, "csrf_token": {csrf}}
	request := negotiatedTestRequest(http.MethodPost, "/server/auth/password/forgot", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrf})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || len(sender.messages) != 1 {
		t.Fatalf("password reset request returned %d and sent %d emails: %s", response.Code, len(sender.messages), response.Body.String())
	}
	message := sender.messages[0]
	if !strings.Contains(message.Text, "/server/auth/password/reset/") || strings.Contains(message.Text, "?token=") {
		t.Fatalf("password reset email used a noncanonical token URL: %s", message.Text)
	}
}

func TestInternalErrorRedactsPasswordResetTokenFromLogs(t *testing.T) {
	app := newPreferenceTestApp(t)
	var logs bytes.Buffer
	app.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	const token = "sensitive-reset-token-value"
	request := httptest.NewRequest(http.MethodGet, "/server/auth/password/reset/"+token, nil)
	response := httptest.NewRecorder()
	app.internalError(response, request, errors.New("simulated storage failure"))
	if strings.Contains(logs.String(), token) {
		t.Fatalf("internal error log exposed reset token: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "/server/auth/password/reset/{token}") {
		t.Fatalf("internal error log did not retain the redacted route: %s", logs.String())
	}
}
