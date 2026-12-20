package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestVerifiedRegistrationRequiresAbsoluteOriginBeforeCreatingAccount(t *testing.T) {
	t.Setenv("DOMAIN", "")
	t.Setenv("HOSTNAME", "")
	app := newPreferenceTestApp(t)
	app.Config.Users.RequireEmailVerification = true
	app.Config.Users.Registration.RequireEmailVerification = true
	app.setEmailSender(&passwordResetTestEmailSender{})
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/register", strings.NewReader(`{"username":"originless-user","email":"originless@example.test","password":"CorrectHorseBattery9"}`))
	request.Host = "localhost"
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("registration response = %d: %s", response.Code, response.Body.String())
	}
	if _, err := app.Store.UserByUsername(context.Background(), "originless-user"); err == nil {
		t.Fatal("registration created an account without an absolute verification origin")
	}
}

func TestUserAuthAPIRegistrationResetActivationAndInviteContracts(t *testing.T) {
	app := newPreferenceTestApp(t)

	registration := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/register", strings.NewReader(`{"username":"api-new-user","email":"api-new-user@example.test","password":"CorrectHorseBattery9"}`))
	registration.Header.Set("Content-Type", "application/json")
	registered := httptest.NewRecorder()
	app.Handler().ServeHTTP(registered, registration)
	if registered.Code != http.StatusCreated || strings.Contains(registered.Body.String(), "api-new-user@example.test") || !strings.Contains(registered.Body.String(), `"status":"active"`) {
		t.Fatalf("registration API = %d %s", registered.Code, registered.Body.String())
	}

	forgot := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/password/forgot", strings.NewReader(`{"email":"missing@example.test"}`))
	forgot.Header.Set("Content-Type", "application/json")
	forgotResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(forgotResponse, forgot)
	if forgotResponse.Code != http.StatusAccepted || strings.Contains(forgotResponse.Body.String(), "missing@example.test") {
		t.Fatalf("password reset request API = %d %s", forgotResponse.Code, forgotResponse.Body.String())
	}

	pending, activationToken, err := app.Store.CreatePendingUserActivation(t.Context(), store.User{Username: "activation-api", Email: "activation-api@example.test", DisplayName: "activation-api", Timezone: "UTC", Role: "user"}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	activationURL := "/api/v1/server/auth/activate/" + activationToken
	validate := httptest.NewRecorder()
	app.Handler().ServeHTTP(validate, negotiatedTestRequest(http.MethodGet, activationURL, nil))
	if validate.Code != http.StatusOK || !strings.Contains(validate.Body.String(), `"valid":true`) {
		t.Fatalf("activation validation API = %d %s", validate.Code, validate.Body.String())
	}
	activate := negotiatedTestRequest(http.MethodPost, activationURL, strings.NewReader(`{"password":"CorrectHorseBattery9"}`))
	activate.Header.Set("Content-Type", "application/json")
	activated := httptest.NewRecorder()
	app.Handler().ServeHTTP(activated, activate)
	if activated.Code != http.StatusOK || !strings.Contains(activated.Body.String(), `"activated":true`) {
		t.Fatalf("activation API = %d %s", activated.Code, activated.Body.String())
	}
	updated, err := app.Store.UserByID(t.Context(), pending.ID)
	if err != nil || updated.PasswordHash == "" {
		t.Fatalf("activated account = %+v, %v", updated, err)
	}
	activationReplay := httptest.NewRecorder()
	app.Handler().ServeHTTP(activationReplay, negotiatedTestRequest(http.MethodGet, activationURL, nil))
	if activationReplay.Code != http.StatusNotFound {
		t.Fatalf("consumed activation token returned %d: %s", activationReplay.Code, activationReplay.Body.String())
	}

	admin := store.Admin{Username: "invite-owner", Email: "invite-owner@example.test", PasswordHash: "hash"}
	if err := app.Store.CreatePrimaryAdmin(t.Context(), admin); err != nil {
		t.Fatal(err)
	}
	admin, err = app.Store.AdminByUsername(t.Context(), admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	const inviteToken = "user-invite-contract-token"
	if err := app.Store.CreateUserInvite(t.Context(), store.UserInvite{TokenHash: service.HashToken(inviteToken), Username: "fixed-invite-user", CreatedBy: admin.ID, MaxUses: 1, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Store.UserInviteByTokenHash(t.Context(), service.HashToken(inviteToken), time.Now().UTC()); err != nil {
		t.Fatalf("created user invite was not available to the store: %v", err)
	}
	inviteURL := "/api/v1/server/auth/invite/user/" + inviteToken
	inviteValidation := httptest.NewRecorder()
	app.Handler().ServeHTTP(inviteValidation, negotiatedTestRequest(http.MethodGet, inviteURL, nil))
	if inviteValidation.Code != http.StatusOK || !strings.Contains(inviteValidation.Body.String(), `"username":"fixed-invite-user"`) {
		t.Fatalf("user invite validation API = %d %s", inviteValidation.Code, inviteValidation.Body.String())
	}
	accept := negotiatedTestRequest(http.MethodPost, inviteURL, strings.NewReader(`{"email":"invitee@example.test","password":"CorrectHorseBattery9"}`))
	accept.Header.Set("Content-Type", "application/json")
	accepted := httptest.NewRecorder()
	app.Handler().ServeHTTP(accepted, accept)
	if accepted.Code != http.StatusCreated || !strings.Contains(accepted.Body.String(), `"status":"active"`) {
		t.Fatalf("user invite acceptance API = %d %s", accepted.Code, accepted.Body.String())
	}
	var response struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal(accepted.Body.Bytes(), &response); err != nil || response.Data["email"] == "invitee@example.test" {
		t.Fatalf("user invite response did not mask email: %+v, %v", response, err)
	}
	replay := negotiatedTestRequest(http.MethodPost, inviteURL, strings.NewReader(`{"email":"replay@example.test","password":"CorrectHorseBattery9"}`))
	replay.Header.Set("Content-Type", "application/json")
	replayResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(replayResponse, replay)
	if replayResponse.Code != http.StatusNotFound {
		t.Fatalf("consumed user invitation returned %d: %s", replayResponse.Code, replayResponse.Body.String())
	}
}
