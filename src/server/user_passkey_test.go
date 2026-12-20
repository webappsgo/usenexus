package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
)

func TestUserPasskeyRecoveryAcknowledgementRequiresMatchingOneTimeID(t *testing.T) {
	app := newPreferenceTestApp(t)
	const userID = "user-ack-test"
	const acknowledgementID = "one-time-acknowledgement"
	app.pendingPasskeys[service.HashToken("challenge")] = pendingPasskey{
		UserID:                userID,
		Purpose:               "user-ack",
		AcknowledgementIDHash: service.HashToken(acknowledgementID),
		ExpiresAt:             time.Now().Add(time.Minute),
	}

	activated, err := app.acknowledgeUserPasskey(context.Background(), userID, "incorrect-acknowledgement")
	if err != nil || activated {
		t.Fatalf("wrong acknowledgement activated passkey: activated=%v err=%v", activated, err)
	}
	if len(app.pendingPasskeys) != 1 {
		t.Fatal("wrong acknowledgement consumed the pending passkey")
	}
}

func TestUserRecoveryKeysPageCarriesAcknowledgementIDWithoutJavaScript(t *testing.T) {
	app := newPreferenceTestApp(t)
	request := negotiatedTestRequest(http.MethodGet, "/users/security/recovery-keys/ack", nil)
	response := httptest.NewRecorder()
	writeUserRecoveryCodes(app, response, request, "csrf-token", []string{"single-use-key"}, "one-time-id")

	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `name="acknowledgement_id" value="one-time-id"`) || !strings.Contains(response.Body.String(), `name="saved" value="true"`) {
		t.Fatalf("recovery key page did not render its acknowledgement form: status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestUserPasskeyAPICoversRegistrationValidationAndMissingCredential(t *testing.T) {
	f := newUserSecurityFixture(t)
	const path = "/api/v1/users/security/passkeys"

	security := f.api(http.MethodGet, "/api/v1/users/security", "", f.apiToken)
	if security.Code != http.StatusOK || !strings.Contains(security.Body.String(), `"totp_enabled":false`) || !strings.Contains(security.Body.String(), `"recovery_keys_remaining":0`) {
		t.Fatalf("security overview returned %d: %s", security.Code, security.Body.String())
	}
	recovery := f.api(http.MethodGet, "/api/v1/users/security/recovery", "", f.apiToken)
	if recovery.Code != http.StatusOK || !strings.Contains(recovery.Body.String(), `"remaining":0`) {
		t.Fatalf("empty recovery-key status returned %d: %s", recovery.Code, recovery.Body.String())
	}

	listed := f.api(http.MethodGet, path, "", f.apiToken)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"passkeys":[]`) {
		t.Fatalf("empty passkey list returned %d: %s", listed.Code, listed.Body.String())
	}
	unsupported := httptest.NewRequest(http.MethodPut, path, nil)
	unsupported.Header.Set("Authorization", "Bearer "+f.apiToken)
	unsupportedResponse := httptest.NewRecorder()
	f.app.userPasskeyAPI(unsupportedResponse, unsupported)
	if unsupportedResponse.Code != http.StatusMethodNotAllowed || unsupportedResponse.Header().Get("Allow") != "GET, POST, DELETE" {
		t.Fatalf("unsupported passkey method returned %d with Allow %q: %s", unsupportedResponse.Code, unsupportedResponse.Header().Get("Allow"), unsupportedResponse.Body.String())
	}
	for _, test := range []struct {
		name string
		body string
	}{
		{name: "malformed registration start", body: "{"},
		{name: "wrong current password", body: `{"password":"wrong"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := f.api(http.MethodPost, path+"/registration/start", test.body, f.apiToken)
			if response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("registration start returned %d: %s", response.Code, response.Body.String())
			}
		})
	}
	for _, test := range []struct {
		name string
		body string
		want int
	}{
		{name: "malformed completion", body: "{", want: http.StatusBadRequest},
		{name: "missing credential", body: `{"challenge_id":"missing","name":"Laptop"}`, want: http.StatusBadRequest},
		{name: "invalid name", body: `{"challenge_id":"missing","credential":{"id":"credential"},"name":" "}`, want: http.StatusUnprocessableEntity},
		{name: "unknown challenge", body: `{"challenge_id":"missing","credential":{"id":"credential"},"name":"Laptop"}`, want: http.StatusGone},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := f.api(http.MethodPost, path+"/registration/complete", test.body, f.apiToken)
			if response.Code != test.want {
				t.Fatalf("registration completion returned %d, want %d: %s", response.Code, test.want, response.Body.String())
			}
		})
	}
	if response := f.api(http.MethodDelete, path+"/missing", "", f.apiToken); response.Code != http.StatusNotFound {
		t.Fatalf("unknown passkey deletion returned %d: %s", response.Code, response.Body.String())
	}
}

func TestUserPasskeyPageAndActionsEnforceOwnerSessionAndCSRF(t *testing.T) {
	f := newUserSecurityFixture(t)
	page := negotiatedTestRequest(http.MethodGet, "/users/security/passkeys", nil)
	page.AddCookie(&http.Cookie{Name: userSessionCookie, Value: f.session})
	page.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: f.csrf})
	pageResponse := httptest.NewRecorder()
	f.app.Handler().ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "No passkeys are registered") || !strings.Contains(pageResponse.Body.String(), "registration/start") {
		t.Fatalf("authenticated passkey page returned %d or omitted registration controls: %s", pageResponse.Code, pageResponse.Body.String())
	}

	post := func(suffix string, values url.Values) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(http.MethodPost, "/users/security/passkeys/missing/"+suffix, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: f.session})
		request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: f.csrf})
		response := httptest.NewRecorder()
		f.app.Handler().ServeHTTP(response, request)
		return response
	}

	badCSRF := url.Values{"name": {"Laptop"}}
	if response := post("rename", badCSRF); response.Code != http.StatusForbidden {
		t.Fatalf("passkey rename without submitted CSRF returned %d: %s", response.Code, response.Body.String())
	}
	goodCSRF := url.Values{"csrf_token": {f.csrf}}
	if response := post("rename", goodCSRF); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("empty passkey rename returned %d: %s", response.Code, response.Body.String())
	}
	goodCSRF.Set("name", "Laptop")
	if response := post("rename", goodCSRF); response.Code != http.StatusNotFound {
		t.Fatalf("rename of another or missing passkey returned %d: %s", response.Code, response.Body.String())
	}
	if response := post("revoke", url.Values{"csrf_token": {f.csrf}}); response.Code != http.StatusNotFound {
		t.Fatalf("revoke of another or missing passkey returned %d: %s", response.Code, response.Body.String())
	}
}
