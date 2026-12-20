package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type userSecurityFixture struct {
	app       *App
	user      store.User
	password  string
	apiToken  string
	readToken string
	session   string
	csrf      string
}

func newUserSecurityFixture(t *testing.T) userSecurityFixture {
	t.Helper()
	app := newPreferenceTestApp(t)
	password := "security-test-password-123"
	hash, err := service.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateUser(context.Background(), store.User{Username: "security-owner", Email: "security-owner@example.test", PasswordHash: hash, Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := app.Store.UserByUsername(context.Background(), "security-owner")
	if err != nil {
		t.Fatal(err)
	}
	fixture := userSecurityFixture{app: app, user: user, password: password, apiToken: "usr_security-global-token", readToken: "usr_security-read-token", session: "security-owner-session"}
	fixture.csrf, err = app.newCSRFToken(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []struct {
		value string
		scope string
	}{{fixture.apiToken, "global"}, {fixture.readToken, "read"}} {
		if err := app.Store.CreateUserAPIToken(context.Background(), store.UserAPIToken{UserID: user.ID, Name: token.scope, TokenHash: service.HashToken(token.value), TokenPrefix: token.value[:12], Scope: token.scope}); err != nil {
			t.Fatal(err)
		}
	}
	if err := app.Store.CreateUserSession(context.Background(), store.UserSession{TokenHash: service.HashToken(fixture.session), CSRFHash: service.HashToken(fixture.csrf), UserID: user.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (f userSecurityFixture) api(method, path, body, token string) *httptest.ResponseRecorder {
	request := negotiatedTestRequest(method, path, strings.NewReader(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response := httptest.NewRecorder()
	f.app.Handler().ServeHTTP(response, request)
	return response
}

func TestUserSecurityAPIAuthorizationAndTOTPEnrollmentLifecycle(t *testing.T) {
	f := newUserSecurityFixture(t)
	const prefix = "/api/v1/users/security"

	if response := f.api(http.MethodGet, prefix+"/2fa", "", ""); response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated security request returned %d: %s", response.Code, response.Body.String())
	}
	for _, authorization := range []string{"", "Bearer usr_invalid-token"} {
		request := negotiatedTestRequest(http.MethodPost, prefix+"/2fa/start", strings.NewReader(`{"password":"`+f.password+`"}`))
		request.Header.Set("Content-Type", "application/json")
		if authorization != "" {
			request.Header.Set("Authorization", authorization)
		}
		request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: f.session})
		response := httptest.NewRecorder()
		f.app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("cookie-authenticated security API request with Authorization %q returned %d: %s", authorization, response.Code, response.Body.String())
		}
	}
	if response := f.api(http.MethodPost, prefix+"/2fa/start", `{"password":"wrong"}`, f.readToken); response.Code != http.StatusForbidden {
		t.Fatalf("read-only token changed security settings: %d %s", response.Code, response.Body.String())
	}
	if response := f.api(http.MethodPost, prefix+"/2fa/start", `{`, f.apiToken); response.Code != http.StatusBadRequest {
		t.Fatalf("malformed TOTP setup JSON returned %d: %s", response.Code, response.Body.String())
	}
	if response := f.api(http.MethodPost, prefix+"/2fa/start", `{"password":"wrong"}`, f.apiToken); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("TOTP setup accepted a wrong password: %d %s", response.Code, response.Body.String())
	}

	started := f.api(http.MethodPost, prefix+"/2fa/start", `{"password":"`+f.password+`"}`, f.apiToken)
	if started.Code != http.StatusOK {
		t.Fatalf("TOTP setup start returned %d: %s", started.Code, started.Body.String())
	}
	var startBody struct {
		Data struct {
			Secret string `json:"secret"`
		} `json:"data"`
	}
	if err := json.Unmarshal(started.Body.Bytes(), &startBody); err != nil || startBody.Data.Secret == "" {
		t.Fatalf("TOTP start did not return the pending secret: body=%s err=%v", started.Body.String(), err)
	}
	if badCode := f.api(http.MethodPost, prefix+"/2fa/verify", `{"code":"000000"}`, f.apiToken); badCode.Code != http.StatusUnprocessableEntity {
		t.Fatalf("TOTP verification accepted an invalid code: %d %s", badCode.Code, badCode.Body.String())
	}
	code := testTOTPCode(t, startBody.Data.Secret, time.Now())
	verified := f.api(http.MethodPost, prefix+"/2fa/verify", `{"code":"`+code+`"}`, f.apiToken)
	if verified.Code != http.StatusOK {
		t.Fatalf("TOTP verification returned %d: %s", verified.Code, verified.Body.String())
	}
	var verifyBody struct {
		Data struct {
			RecoveryKeys            []string `json:"recovery_keys"`
			AcknowledgementID       string   `json:"acknowledgement_id"`
			AcknowledgementRequired bool     `json:"acknowledgement_required"`
		} `json:"data"`
	}
	if err := json.Unmarshal(verified.Body.Bytes(), &verifyBody); err != nil || len(verifyBody.Data.RecoveryKeys) != 10 || verifyBody.Data.AcknowledgementID == "" || !verifyBody.Data.AcknowledgementRequired {
		t.Fatalf("TOTP verification did not disclose one-time recovery keys and acknowledgement: body=%s err=%v", verified.Body.String(), err)
	}
	ackPath := prefix + "/recovery-keys/ack"
	wrongAck := `{"acknowledgement_id":"wrong-id","acknowledged":true}`
	if response := f.api(http.MethodPost, ackPath, wrongAck, f.apiToken); response.Code != http.StatusGone {
		t.Fatalf("wrong recovery acknowledgement returned %d: %s", response.Code, response.Body.String())
	}
	ackBody, _ := json.Marshal(map[string]any{"acknowledgement_id": verifyBody.Data.AcknowledgementID, "acknowledged": true})
	if response := f.api(http.MethodPost, ackPath, string(ackBody), f.apiToken); response.Code != http.StatusOK {
		t.Fatalf("recovery acknowledgement returned %d: %s", response.Code, response.Body.String())
	}
	status := f.api(http.MethodGet, prefix+"/2fa", "", f.apiToken)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"totp_enabled":true`) || !strings.Contains(status.Body.String(), `"recovery_keys_remaining":10`) {
		t.Fatalf("enabled TOTP status is incorrect: %d %s", status.Code, status.Body.String())
	}
	if response := f.api(http.MethodPost, prefix+"/2fa/disable", `{"password":"`+f.password+`","code":"invalid"}`, f.apiToken); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("TOTP disable accepted an invalid second factor: %d %s", response.Code, response.Body.String())
	}
	disableBody, _ := json.Marshal(map[string]string{"password": f.password, "code": verifyBody.Data.RecoveryKeys[0]})
	if response := f.api(http.MethodPost, prefix+"/2fa/disable", string(disableBody), f.apiToken); response.Code != http.StatusOK {
		t.Fatalf("TOTP disable did not accept an unused recovery key: %d %s", response.Code, response.Body.String())
	}
	status = f.api(http.MethodGet, prefix+"/2fa", "", f.apiToken)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"totp_enabled":false`) {
		t.Fatalf("TOTP remained enabled after disable: %d %s", status.Code, status.Body.String())
	}
}

func testTOTPCode(t *testing.T, secret string, now time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(now.Unix()/30))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter[:])
	sum := mac.Sum(nil)
	position := sum[len(sum)-1] & 0x0f
	value := (binary.BigEndian.Uint32(sum[position:position+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", value)
}

func TestUserSecuritySessionAPIIsOwnerScopedAndReturnsOpaqueIDs(t *testing.T) {
	f := newUserSecurityFixture(t)
	ctx := context.Background()
	if err := f.app.Store.CreateUser(ctx, store.User{Username: "security-other", Email: "security-other@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	other, err := f.app.Store.UserByUsername(ctx, "security-other")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.app.Store.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken("other-session"), CSRFHash: service.HashToken("other-csrf"), UserID: other.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	const prefix = "/api/v1/users/security"
	listed := f.api(http.MethodGet, prefix+"/sessions", "", f.apiToken)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), service.HashToken(service.HashToken(f.session))) || strings.Contains(listed.Body.String(), service.HashToken(service.HashToken("other-session"))) {
		t.Fatalf("session list exposed another account or omitted an opaque owner session ID: %d %s", listed.Code, listed.Body.String())
	}
	foreignID := service.HashToken(service.HashToken("other-session"))
	if response := f.api(http.MethodDelete, prefix+"/sessions/"+foreignID, "", f.apiToken); response.Code != http.StatusNotFound {
		t.Fatalf("cross-owner session revocation returned %d: %s", response.Code, response.Body.String())
	}
	ownID := service.HashToken(service.HashToken(f.session))
	revoked := f.api(http.MethodDelete, prefix+"/sessions/"+ownID, "", f.apiToken)
	if revoked.Code != http.StatusOK || !strings.Contains(revoked.Body.String(), `"status":"revoked"`) {
		t.Fatalf("owner session revocation returned %d: %s", revoked.Code, revoked.Body.String())
	}
	if _, err := f.app.Store.UserSessionByToken(ctx, service.HashToken(f.session), time.Now()); err == nil {
		t.Fatal("revoked session remained usable")
	}
}

func TestUserPasswordAPIRejectsMalformedAndInvalidChanges(t *testing.T) {
	f := newUserSecurityFixture(t)
	const path = "/api/v1/users/security/password"
	if response := f.api(http.MethodPost, path, `{`, f.apiToken); response.Code != http.StatusBadRequest {
		t.Fatalf("malformed password request returned %d: %s", response.Code, response.Body.String())
	}
	for _, body := range []string{
		`{"current_password":"wrong","password":"correct-new-password","password_confirm":"correct-new-password"}`,
		`{"current_password":"security-test-password-123","password":"short","password_confirm":"short"}`,
		`{"current_password":"security-test-password-123","password":"correct-new-password","password_confirm":"different-password"}`,
	} {
		if response := f.api(http.MethodPost, path, body, f.apiToken); response.Code != http.StatusUnprocessableEntity {
			t.Errorf("invalid password change returned %d for %s: %s", response.Code, body, response.Body.String())
		}
	}
}

func TestUserSecurityWebRoutesRequireSessionAndCSRF(t *testing.T) {
	f := newUserSecurityFixture(t)
	request := negotiatedTestRequest(http.MethodGet, "/users/security", nil)
	response := httptest.NewRecorder()
	f.app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("logged-out security page returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodGet, "/users/security", nil)
	request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: f.session})
	request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: f.csrf})
	response = httptest.NewRecorder()
	f.app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Authenticator app is not enabled") {
		t.Fatalf("authenticated security page returned %d: %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPost, "/users/security/2fa", strings.NewReader("password="+f.password))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: f.session})
	request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: f.csrf})
	response = httptest.NewRecorder()
	f.app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("TOTP setup POST without a submitted CSRF token returned %d: %s", response.Code, response.Body.String())
	}
}

func TestUserTOTPWebSetupRequiresPasswordAndRecoveryAcknowledgement(t *testing.T) {
	f := newUserSecurityFixture(t)
	request := negotiatedTestRequest(http.MethodGet, "/users/security/2fa", nil)
	request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: f.session})
	request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: f.csrf})
	response := httptest.NewRecorder()
	f.app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `action="/users/security/2fa"`) {
		t.Fatalf("TOTP setup page returned %d: %s", response.Code, response.Body.String())
	}

	postForm := func(path string, values url.Values) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: f.session})
		request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: f.csrf})
		response := httptest.NewRecorder()
		f.app.Handler().ServeHTTP(response, request)
		return response
	}
	valid := url.Values{"csrf_token": {f.csrf}, "password": {f.password}}
	started := postForm("/users/security/2fa", url.Values{"csrf_token": {f.csrf}, "password": {"incorrect"}})
	if started.Code != http.StatusForbidden {
		t.Fatalf("TOTP setup accepted a wrong password: %d %s", started.Code, started.Body.String())
	}
	started = postForm("/users/security/2fa", valid)
	if started.Code != http.StatusOK || !strings.Contains(started.Body.String(), "Manual key:") {
		t.Fatalf("TOTP setup did not render the manual key: %d %s", started.Code, started.Body.String())
	}

	f.app.loginMu.Lock()
	pending := f.app.totpPending["user:"+f.user.ID]
	f.app.loginMu.Unlock()
	if pending.Secret == "" {
		t.Fatal("TOTP setup did not persist its pending secret")
	}
	code := testTOTPCode(t, pending.Secret, time.Now())
	valid.Set("code", code)
	enabled := postForm("/users/security/2fa/enable", valid)
	if enabled.Code != http.StatusOK || !strings.Contains(enabled.Body.String(), "Save your recovery keys") {
		t.Fatalf("valid TOTP code did not disclose recovery keys: %d %s", enabled.Code, enabled.Body.String())
	}
	const acknowledgementField = `name="acknowledgement_id" value="`
	start := strings.Index(enabled.Body.String(), acknowledgementField)
	if start < 0 {
		t.Fatal("recovery key page omitted its acknowledgement ID")
	}
	acknowledgement := enabled.Body.String()[start+len(acknowledgementField):]
	end := strings.IndexByte(acknowledgement, '"')
	if end <= 0 {
		t.Fatal("recovery key page rendered an empty acknowledgement ID")
	}
	acknowledged := postForm("/users/security/recovery-keys/ack", url.Values{
		"csrf_token":         {f.csrf},
		"acknowledgement_id": {acknowledgement[:end]},
		"saved":              {"true"},
	})
	if acknowledged.Code != http.StatusSeeOther || acknowledged.Header().Get("Location") != "/users/security" {
		t.Fatalf("recovery acknowledgement returned %d, location=%q: %s", acknowledged.Code, acknowledged.Header().Get("Location"), acknowledged.Body.String())
	}
	if replay := postForm("/users/security/recovery-keys/ack", url.Values{
		"csrf_token":         {f.csrf},
		"acknowledgement_id": {acknowledgement[:end]},
		"saved":              {"true"},
	}); replay.Code != http.StatusGone {
		t.Fatalf("replayed recovery acknowledgement returned %d: %s", replay.Code, replay.Body.String())
	}

	recoveryPage := negotiatedTestRequest(http.MethodGet, "/users/security/recovery", nil)
	recoveryPage.AddCookie(&http.Cookie{Name: userSessionCookie, Value: f.session})
	recoveryResponse := httptest.NewRecorder()
	f.app.Handler().ServeHTTP(recoveryResponse, recoveryPage)
	if recoveryResponse.Code != http.StatusOK || !strings.Contains(recoveryResponse.Body.String(), "10 recovery keys remain") || !strings.Contains(recoveryResponse.Body.String(), "Regenerate recovery keys") {
		t.Fatalf("enabled recovery page returned %d or omitted its state: %s", recoveryResponse.Code, recoveryResponse.Body.String())
	}
	regenerated := postForm("/users/security/recovery/regenerate", url.Values{
		"csrf_token": {f.csrf},
		"password":   {f.password},
		"code":       {testTOTPCode(t, pending.Secret, time.Now())},
	})
	if regenerated.Code != http.StatusOK || !strings.Contains(regenerated.Body.String(), "Save your recovery keys") {
		t.Fatalf("recovery key regeneration returned %d: %s", regenerated.Code, regenerated.Body.String())
	}
	start = strings.Index(regenerated.Body.String(), acknowledgementField)
	if start < 0 {
		t.Fatal("regenerated recovery page omitted its acknowledgement ID")
	}
	acknowledgement = regenerated.Body.String()[start+len(acknowledgementField):]
	end = strings.IndexByte(acknowledgement, '"')
	if end <= 0 {
		t.Fatal("regenerated recovery page rendered an empty acknowledgement ID")
	}
	regenerationAck := postForm("/users/security/recovery-keys/ack", url.Values{
		"csrf_token":         {f.csrf},
		"acknowledgement_id": {acknowledgement[:end]},
		"saved":              {"true"},
	})
	if regenerationAck.Code != http.StatusSeeOther {
		t.Fatalf("regenerated recovery keys were not acknowledged: %d %s", regenerationAck.Code, regenerationAck.Body.String())
	}
	disabled := postForm("/users/security/2fa/disable", url.Values{
		"csrf_token": {f.csrf},
		"password":   {f.password},
		"code":       {testTOTPCode(t, pending.Secret, time.Now())},
	})
	if disabled.Code != http.StatusSeeOther || disabled.Header().Get("Location") != "/users/security" {
		t.Fatalf("TOTP disable with the valid authenticator code returned %d: %s", disabled.Code, disabled.Body.String())
	}
	securityPage := negotiatedTestRequest(http.MethodGet, "/users/security", nil)
	securityPage.AddCookie(&http.Cookie{Name: userSessionCookie, Value: f.session})
	securityResponse := httptest.NewRecorder()
	f.app.Handler().ServeHTTP(securityResponse, securityPage)
	if securityResponse.Code != http.StatusOK || !strings.Contains(securityResponse.Body.String(), "Authenticator app is not enabled") {
		t.Fatalf("TOTP remained enabled after disable: %d %s", securityResponse.Code, securityResponse.Body.String())
	}
}
