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

func TestMaskModerationEmail(t *testing.T) {
	if got := maskModerationEmail("johndoe@example.com"); got != "j***e@e***.com" {
		t.Fatalf("masked email = %q, want j***e@e***.com", got)
	}
}

func TestModerationUserDetailTemplateProvidesNoJavaScriptActions(t *testing.T) {
	var body strings.Builder
	data := moderationUserPageData{
		User:                store.User{Username: "moderated-user"},
		CSRF:                "csrf-token",
		RevokeAction:        "/server/administration/moderation/users/user-id/sessions/revoke",
		PasswordResetAction: "/server/administration/moderation/users/user-id/password-reset",
		MFAAction:           "/server/administration/moderation/users/user-id/2fa/disable",
		DisableAction:       "/server/administration/moderation/users/user-id/disable",
		EnableAction:        "/server/administration/moderation/users/user-id/enable",
		DeleteAction:        "/server/administration/moderation/users/user-id",
		CanDisable:          true,
		CanResetPassword:    true,
		TwoFactor:           true,
	}
	if err := moderationUserDetailTemplate.Execute(&body, data); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		`method="post" action="/server/administration/moderation/users/user-id/sessions/revoke"`,
		`method="post" action="/server/administration/moderation/users/user-id/password-reset"`,
		`method="post" action="/server/administration/moderation/users/user-id/2fa/disable"`,
		`id="mfa-confirm-username" name="confirm"`,
		`method="post" action="/server/administration/moderation/users/user-id/disable"`,
		`method="post" action="/server/administration/moderation/users/user-id"`,
		`name="csrf_token"`,
		`name="username"`,
		`name="reason"`,
	} {
		if !strings.Contains(body.String(), expected) {
			t.Errorf("moderation detail page is missing %q", expected)
		}
	}
}

func TestAdminModerationPasswordResetAPIEmailsSingleUseLink(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	const token = "adm_moderation-password-reset"
	createModerationAdminToken(t, app, token)
	user := store.User{Username: "moderated-reset", Email: "moderated-reset@example.test", PasswordHash: "old-hash", Verified: true, Suspended: true}
	if err := app.Store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err := app.Store.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	sender := &organizationInviteEmailSender{}
	app.setEmailSender(sender)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/users/"+user.ID+"/password-reset", strings.NewReader(`{"reason":"User requested help with account access"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	request.Host = "usenexus.example.test"
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"sent":true`) || strings.Contains(response.Body.String(), user.Email) || strings.Contains(response.Body.String(), "/password/reset/") {
		t.Fatalf("admin password reset response = %d %s", response.Code, response.Body.String())
	}
	if sender.message.To != user.Email || sender.message.Subject != "Password Reset Requested by an Administrator - usenexus" || !strings.Contains(sender.message.Text, "administrator of usenexus started a password reset") || !strings.Contains(sender.message.Text, "never sees this link") || strings.Contains(sender.message.Text, "Request IP address") {
		t.Fatalf("administrator password reset email = %+v", sender.message)
	}
	parts := strings.SplitN(sender.message.Text, "/server/auth/password/reset/", 2)
	if len(parts) != 2 {
		t.Fatal("administrator email did not contain a reset link")
	}
	resetToken := strings.Fields(parts[1])[0]
	resetRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/password/reset", strings.NewReader(`{"token":"`+resetToken+`","password":"CorrectHorseBattery9"}`))
	resetRequest.Header.Set("Content-Type", "application/json")
	resetResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(resetResponse, resetRequest)
	if resetResponse.Code != http.StatusOK {
		t.Fatalf("admin-issued reset link could not be used: %d %s", resetResponse.Code, resetResponse.Body.String())
	}
	updated, err := app.Store.UserByID(ctx, user.ID)
	if err != nil || !service.VerifyPassword(updated.PasswordHash, "CorrectHorseBattery9") || !updated.Suspended {
		t.Fatalf("admin-issued reset account state = %+v, %v", updated, err)
	}
}

func TestAdminModerationPasswordResetRejectsUnverifiedUser(t *testing.T) {
	app := newPreferenceTestApp(t)
	const token = "adm_moderation-unverified-reset"
	createModerationAdminToken(t, app, token)
	user := store.User{Username: "moderated-unverified", Email: "unverified@example.test", PasswordHash: "unused"}
	if err := app.Store.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	user, err := app.Store.UserByUsername(context.Background(), user.Username)
	if err != nil {
		t.Fatal(err)
	}
	sender := &organizationInviteEmailSender{}
	app.setEmailSender(sender)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/users/"+user.ID+"/password-reset", strings.NewReader(`{"reason":"User requested help with account access"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "EMAIL_NOT_VERIFIED") || sender.message.To != "" {
		t.Fatalf("unverified user reset = %d %s; email = %+v", response.Code, response.Body.String(), sender.message)
	}
}

func createModerationAdminToken(t *testing.T, app *App, token string) {
	t.Helper()
	ctx := context.Background()
	admin := store.Admin{Username: "moderation-admin", Email: "moderation-admin@example.test", PasswordHash: "unused"}
	if err := app.Store.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: admin.ID, Name: "user moderation", TokenHash: service.HashToken(token), TokenPrefix: token[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
}

func TestAdminModerationUserAPIProtectsAndMasksUserDetails(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	const token = "adm_moderation-detail-test"
	createModerationAdminToken(t, app, token)
	user := store.User{Username: "moderated-user", Email: "johndoe@example.com", PasswordHash: "unused", Verified: true}
	if err := app.Store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err := app.Store.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/moderation/users/"+user.ID, nil)
	request.SetPathValue("id", user.ID)
	response := httptest.NewRecorder()
	app.adminModerationUserAPI(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated detail returned %d, want 401", response.Code)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/moderation/users/"+user.ID, nil)
	request.SetPathValue("id", user.ID)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.adminModerationUserAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authenticated detail returned %d: %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), user.Email) || !strings.Contains(response.Body.String(), "j***e@e***.com") {
		t.Fatalf("moderation detail did not mask the email: %s", response.Body.String())
	}
	var result struct {
		Data moderationUserDetail `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Data.ID != user.ID || result.Data.Status != "active" {
		t.Fatalf("moderation detail = %+v", result.Data)
	}
}

func TestAdminModerationUserStateAndSessionRevocation(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	const token = "adm_moderation-state-test"
	createModerationAdminToken(t, app, token)
	user := store.User{Username: "moderation-state", Email: "moderation-state@example.com", PasswordHash: "unused", Verified: true}
	if err := app.Store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err := app.Store.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateUserSession(ctx, store.UserSession{TokenHash: "session-hash", CSRFHash: "csrf-hash", UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/users/"+user.ID+"/disable", nil)
	request.SetPathValue("id", user.ID)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	app.adminModerationUserStateAPI(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"disabled"`) {
		t.Fatalf("disable returned %d: %s", response.Code, response.Body.String())
	}
	if _, err := app.Store.UserSessionByToken(ctx, "session-hash", time.Now()); err == nil {
		t.Fatal("disabling the user left the session active")
	}
	request = httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/users/"+user.ID+"/enable", nil)
	request.SetPathValue("id", user.ID)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.adminModerationUserStateAPI(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"active"`) {
		t.Fatalf("enable returned %d: %s", response.Code, response.Body.String())
	}
}

func TestAdminModerationMFAResetRemovesRecoveryAndRevokesSessions(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	const token = "adm_moderation-mfa-reset"
	createModerationAdminToken(t, app, token)
	user := store.User{Username: "moderated-mfa", Email: "moderated-mfa@example.test", PasswordHash: "unused", Verified: true}
	if err := app.Store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err := app.Store.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.EnableUserTOTP(ctx, user.ID, []byte("encrypted-totp"), []string{"recovery-hash"}); err != nil {
		t.Fatal(err)
	}
	const sessionToken = "moderated-mfa-session"
	if err := app.Store.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(sessionToken), CSRFHash: service.HashToken("csrf"), UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/moderation/users/"+user.ID+"/2fa/disable", strings.NewReader(`{"confirm":true,"username":"moderated-mfa","reason":"Verified account owner out of band"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"totp_enabled":false`) || !strings.Contains(response.Body.String(), `"mfa_enabled":false`) {
		t.Fatalf("moderated MFA reset response = %d %s", response.Code, response.Body.String())
	}
	if _, enabled, err := app.Store.UserTOTPSecret(ctx, user.ID); !errors.Is(err, sql.ErrNoRows) || enabled {
		t.Fatalf("TOTP remains after moderation reset: enabled=%v err=%v", enabled, err)
	}
	if count, err := app.Store.UserRecoveryKeyCount(ctx, user.ID); err != nil || count != 0 {
		t.Fatalf("recovery keys after moderation reset = %d, %v", count, err)
	}
	if _, err := app.Store.UserSessionByToken(ctx, service.HashToken(sessionToken), time.Now()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("user session remains after moderation reset: %v", err)
	}
}

func TestAdminModerationMFAFormUsesTypedUsernameConfirmation(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "mfa-admin", Email: "mfa-admin@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "mfa-admin")
	if err != nil {
		t.Fatal(err)
	}
	user := store.User{Username: "mfa-target", Email: "mfa-target@example.test", PasswordHash: "unused", Verified: true}
	if err := app.Store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err = app.Store.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.EnableUserTOTP(ctx, user.ID, []byte("encrypted-totp"), []string{"recovery-hash"}); err != nil {
		t.Fatal(err)
	}
	const sessionToken, csrf = "mfa-admin-session", "mfa-admin-csrf"
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {csrf}, "confirm": {user.Username}, "reason": {"Verified account owner out of band"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/moderation/users/"+user.ID+"/2fa/disable", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrf})
	request.SetPathValue("id", user.ID)
	response := httptest.NewRecorder()
	app.adminModerationUserMFAActionPage(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "Authenticator+app+and+recovery+keys+disabled") {
		t.Fatalf("MFA form action returned %d: %s", response.Code, response.Body.String())
	}
	if _, enabled, err := app.Store.UserTOTPSecret(ctx, user.ID); !errors.Is(err, sql.ErrNoRows) || enabled {
		t.Fatalf("TOTP remains after MFA form action: enabled=%v err=%v", enabled, err)
	}
}

func TestAdminModerationUserDeleteRequiresExactConfirmation(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	const token = "adm_moderation-delete-test"
	createModerationAdminToken(t, app, token)
	user := store.User{Username: "delete-moderated", Email: "delete-moderated@example.com", PasswordHash: "unused", Verified: true}
	if err := app.Store.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err := app.Store.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"confirm":true,"username":"wrong-name","reason":"requested by support"}`
	request := httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/moderation/users/"+user.ID, strings.NewReader(body))
	request.SetPathValue("id", user.ID)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	app.adminModerationUserAPI(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched username returned %d: %s", response.Code, response.Body.String())
	}
	body = `{"confirm":true,"username":"delete-moderated","reason":"requested by support"}`
	request = httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/moderation/users/"+user.ID, strings.NewReader(body))
	request.SetPathValue("id", user.ID)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.adminModerationUserAPI(response, request)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), "purge_after") {
		t.Fatalf("confirmed deletion returned %d: %s", response.Code, response.Body.String())
	}
	stored, err := app.Store.UserByID(ctx, user.ID)
	if err != nil || !stored.Suspended {
		t.Fatalf("user after scheduled deletion = %+v, error = %v", stored, err)
	}
}
