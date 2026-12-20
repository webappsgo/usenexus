package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestUserReauthenticateIssuesSessionBoundSingleUseProof(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	const password = "correct horse battery staple"
	passwordHash, err := service.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "reauth-user", Email: "reauth-user@example.test", PasswordHash: passwordHash, Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "reauth-user")
	if err != nil {
		t.Fatal(err)
	}
	const apiToken = "usr_reauth-user-token"
	if err := database.CreateUserAPIToken(ctx, store.UserAPIToken{UserID: user.ID, Name: "test", TokenHash: service.HashToken(apiToken), TokenPrefix: apiToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	const sessionToken = "reauth-session-token"
	const csrfToken = "reauth-session-csrf"
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(sessionToken), CSRFHash: service.HashToken(csrfToken), UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", []byte("12345678901234567890123456789012"))
	newRequest := func(body string) *http.Request {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/users/reauthenticate", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-CSRF-Token", csrfToken)
		request.Header.Set("Authorization", "Bearer "+apiToken)
		request.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: sessionToken})
		return request
	}
	invalid := newRequest(`{"password":"wrong password"}`)
	response := httptest.NewRecorder()
	app.userReauthenticate(response, invalid)
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), userDataReauthenticationRequired) {
		t.Fatalf("invalid password response status=%d body=%s", response.Code, response.Body.String())
	}
	withUnexpectedFactor := newRequest(`{"password":"` + password + `","second_factor":{"type":"totp","proof":"000000"}}`)
	response = httptest.NewRecorder()
	app.userReauthenticate(response, withUnexpectedFactor)
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), userDataReauthenticationRequired) {
		t.Fatalf("unexpected second factor response status=%d body=%s", response.Code, response.Body.String())
	}
	valid := newRequest(`{"password":"` + password + `"}`)
	response = httptest.NewRecorder()
	app.userReauthenticate(response, valid)
	if response.Code != http.StatusOK {
		t.Fatalf("valid password response status=%d body=%s", response.Code, response.Body.String())
	}
	var result struct {
		Verified  bool   `json:"verified"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || !result.Verified || result.ExpiresAt == "" {
		t.Fatalf("reauth response = %s, error = %v", response.Body.String(), err)
	}
	fingerprint := app.userDataSessionFingerprint(valid, user.ID)
	const secondAPIToken = "usr_reauth-second-token"
	if err := database.CreateUserAPIToken(ctx, store.UserAPIToken{UserID: user.ID, Name: "second", TokenHash: service.HashToken(secondAPIToken), TokenPrefix: secondAPIToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	otherCredentialRequest := httptest.NewRequest(http.MethodPost, "/api/v1/users/reauthenticate", nil)
	otherCredentialRequest.Header.Set("Authorization", "Bearer "+secondAPIToken)
	otherCredentialRequest.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: sessionToken})
	otherFingerprint := app.userDataSessionFingerprint(otherCredentialRequest, user.ID)
	consumed, err := database.ConsumeUserReauthProof(ctx, user.ID, otherFingerprint, time.Now())
	if err != nil || consumed {
		t.Fatalf("proof transferred to a different bearer token: consumed=%t err=%v", consumed, err)
	}
	consumed, err = database.ConsumeUserReauthProof(ctx, user.ID, fingerprint, time.Now())
	if err != nil || !consumed {
		t.Fatalf("session proof consumed = %t, error = %v", consumed, err)
	}
	consumed, err = database.ConsumeUserReauthProof(ctx, user.ID, fingerprint, time.Now())
	if err != nil || consumed {
		t.Fatalf("replayed session proof consumed = %t, error = %v", consumed, err)
	}
	challenge := httptest.NewRequest(http.MethodPost, "/api/v1/users/reauthenticate/passkey/challenge", nil)
	challenge.Header.Set("Authorization", "Bearer "+apiToken)
	challenge.AddCookie(&http.Cookie{Name: app.userSessionCookieName(), Value: sessionToken})
	challenge.Header.Set("X-CSRF-Token", csrfToken)
	challengeResponse := httptest.NewRecorder()
	app.userReauthenticatePasskeyChallenge(challengeResponse, challenge)
	if challengeResponse.Code != http.StatusUnauthorized || !strings.Contains(challengeResponse.Body.String(), userDataReauthenticationRequired) {
		t.Fatalf("passkey challenge without credentials status=%d body=%s", challengeResponse.Code, challengeResponse.Body.String())
	}
	totpSecret, err := service.NewTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	encryptedTOTP, err := service.EncryptSecret(app.installationKey, []byte(totpSecret))
	if err != nil {
		t.Fatal(err)
	}
	if err := database.EnableUserTOTP(ctx, user.ID, encryptedTOTP, []string{service.HashToken("A1B2-C3D4-E5F6-G7H8")}); err != nil {
		t.Fatal(err)
	}
	missingFactor := newRequest(`{"password":"` + password + `"}`)
	response = httptest.NewRecorder()
	app.userReauthenticate(response, missingFactor)
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), userDataReauthenticationRequired) {
		t.Fatalf("missing enrolled factor response status=%d body=%s", response.Code, response.Body.String())
	}
	invalidFactor := newRequest(`{"password":"` + password + `","second_factor":{"type":"totp","proof":"000000"}}`)
	response = httptest.NewRecorder()
	app.userReauthenticate(response, invalidFactor)
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), userDataReauthenticationRequired) {
		t.Fatalf("invalid enrolled factor response status=%d body=%s", response.Code, response.Body.String())
	}
	freshCode := testTOTPCode(t, totpSecret, time.Now())
	validFactor := newRequest(`{"password":"` + password + `","second_factor":{"type":"totp","proof":"` + freshCode + `"}}`)
	response = httptest.NewRecorder()
	app.userReauthenticate(response, validFactor)
	if response.Code != http.StatusOK {
		t.Fatalf("valid TOTP reauthentication status=%d body=%s", response.Code, response.Body.String())
	}
}
