package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestUserPasswordResetAPIConsumesTokenAndRevokesSessions(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	const token = "api-reset-token-for-single-use-test"
	user := store.User{Username: "api-reset", Email: "api-reset@example.test", PasswordHash: "old-hash", Verified: true}
	if err := app.Store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err := app.Store.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	expiresAt := now.In(time.FixedZone("UTC-5", -5*60*60)).Add(time.Hour)
	if err := app.Store.CreateUserSession(ctx, store.UserSession{TokenHash: "active-session-hash", CSRFHash: "csrf-hash", UserID: user.ID, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateUserPasswordReset(ctx, store.UserPasswordReset{TokenHash: service.HashToken(token), UserID: user.ID, ExpiresAt: expiresAt}); err != nil {
		t.Fatal(err)
	}
	var resetOwner string
	if err := app.Store.Read(ctx, store.UsersOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, app.Store.Bind(`SELECT user_id FROM user_password_resets WHERE token_hash = ? AND expires_at > ? AND used_at IS NULL`), service.HashToken(token), time.Now().UTC()).Scan(&resetOwner)
	}); err != nil || resetOwner != user.ID {
		t.Fatalf("password reset token was not persisted for its owner: owner=%q err=%v", resetOwner, err)
	}

	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/password/reset", strings.NewReader(`{"token":"`+token+`","password":"CorrectHorseBattery9"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"password_changed":true`) {
		t.Fatalf("password reset response = %d %s", response.Code, response.Body.String())
	}
	updated, err := app.Store.UserByID(ctx, user.ID)
	if err != nil || !service.VerifyPassword(updated.PasswordHash, "CorrectHorseBattery9") {
		t.Fatalf("password was not updated: %v", err)
	}
	if sessions, err := app.Store.ListUserSessions(ctx, user.ID, now); err != nil || len(sessions) != 0 {
		t.Fatalf("sessions after reset = %d, %v", len(sessions), err)
	}

	replay := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/password/reset", strings.NewReader(`{"token":"`+token+`","password":"AnotherCorrectHorse9"}`))
	replay.Header.Set("Content-Type", "application/json")
	replayResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(replayResponse, replay)
	if replayResponse.Code != http.StatusNotFound || !strings.Contains(replayResponse.Body.String(), `"error":"INVALID_RESET"`) {
		t.Fatalf("password reset replay response = %d %s", replayResponse.Code, replayResponse.Body.String())
	}
}

func TestUserEmailVerificationAPIConsumesTokenWithoutIdentifyingAccount(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	const token = "api-verification-token-for-single-use-test"
	user := store.User{Username: "api-verify", Email: "api-verify@example.test", PasswordHash: "hash"}
	if err := app.Store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err := app.Store.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := app.Store.CreateUserEmailVerification(ctx, store.UserEmailVerification{TokenHash: service.HashToken(token), UserID: user.ID, Email: user.Email, EmailType: "account", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/verify", strings.NewReader(`{"token":"`+token+`"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"verified":true`) || strings.Contains(response.Body.String(), user.Email) || strings.Contains(response.Body.String(), user.Username) {
		t.Fatalf("email verification response = %d %s", response.Code, response.Body.String())
	}
	verified, err := app.Store.UserByID(ctx, user.ID)
	if err != nil || !verified.Verified {
		t.Fatalf("email verification state = %t, %v", verified.Verified, err)
	}
	replay := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/verify", strings.NewReader(`{"token":"`+token+`"}`))
	replay.Header.Set("Content-Type", "application/json")
	replayResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(replayResponse, replay)
	if replayResponse.Code != http.StatusBadRequest || !strings.Contains(replayResponse.Body.String(), `"error":"INVALID_VERIFICATION_TOKEN"`) {
		t.Fatalf("email verification replay response = %d %s", replayResponse.Code, replayResponse.Body.String())
	}
}

func TestUserLogoutAPIRevokesPresentedBearerToken(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	user := store.User{Username: "api-logout", Email: "api-logout@example.test", PasswordHash: "hash", Verified: true}
	if err := app.Store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err := app.Store.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	const rawToken = "usr_api-logout-token"
	tokenID, err := app.Store.CreateUserAPITokenWithID(ctx, store.UserAPIToken{UserID: user.ID, Name: "logout test", TokenHash: service.HashToken(rawToken), TokenPrefix: rawToken[:12], Scope: "global"})
	if err != nil {
		t.Fatal(err)
	}
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/logout", nil)
	request.Header.Set("Authorization", "Bearer "+rawToken)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"logged_out":true`) {
		t.Fatalf("logout response = %d %s", response.Code, response.Body.String())
	}
	if _, err := app.Store.UserAPITokenByID(ctx, user.ID, tokenID); err == nil {
		t.Fatal("logout did not revoke the presented token")
	}
}
