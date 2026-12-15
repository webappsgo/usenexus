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

func TestAdminSecurityAPITOTPSetupDisableAndRecoveryKeyRotation(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	rateLimits := app.rateLimitSettings()
	rateLimits.Write.Requests = 50
	app.updateRateLimitSettings(rateLimits)
	const password = "correct horse battery staple"
	passwordHash, err := service.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "security-admin", Email: "security-admin@example.test", PasswordHash: passwordHash}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "security-admin")
	if err != nil {
		t.Fatal(err)
	}
	const sessionToken = "admin-security-api-session"
	const csrfToken = "admin-security-api-csrf"
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/server/administration/security-admin/profile/security"
	call := func(method, path, body string) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(method, base+path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-CSRF-Token", csrfToken)
		request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
		request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	start := call(http.MethodPost, "/totp/setup", `{"password":"wrong"}`)
	if start.Code != http.StatusUnprocessableEntity {
		t.Fatalf("wrong password setup status=%d body=%s", start.Code, start.Body.String())
	}
	start = call(http.MethodPost, "/totp/setup", `{"password":"`+password+`"}`)
	if start.Code != http.StatusOK {
		t.Fatalf("TOTP setup status=%d body=%s", start.Code, start.Body.String())
	}
	var setup struct {
		Data struct {
			Secret string `json:"secret"`
		} `json:"data"`
	}
	if err := json.Unmarshal(start.Body.Bytes(), &setup); err != nil || setup.Data.Secret == "" {
		t.Fatalf("TOTP setup response=%s error=%v", start.Body.String(), err)
	}
	if invalid := call(http.MethodPost, "/totp/verify", `{"code":"000000"}`); invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid TOTP verification status=%d body=%s", invalid.Code, invalid.Body.String())
	}
	code := testTOTPCode(t, setup.Data.Secret, time.Now())
	verified := call(http.MethodPost, "/totp/verify", `{"code":"`+code+`"}`)
	var recovery struct {
		Data struct {
			Keys []string `json:"recovery_keys"`
		} `json:"data"`
	}
	if verified.Code != http.StatusOK || json.Unmarshal(verified.Body.Bytes(), &recovery) != nil || len(recovery.Data.Keys) != 10 {
		t.Fatalf("TOTP verification status=%d body=%s", verified.Code, verified.Body.String())
	}
	if ack := call(http.MethodPost, "/recovery-keys/ack", `{"saved":false}`); ack.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unconfirmed recovery keys status=%d body=%s", ack.Code, ack.Body.String())
	}
	if ack := call(http.MethodPost, "/recovery-keys/ack", `{"saved":true}`); ack.Code != http.StatusOK {
		t.Fatalf("recovery key acknowledgement status=%d body=%s", ack.Code, ack.Body.String())
	}
	status := call(http.MethodGet, "", "")
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"totp_enabled":true`) || !strings.Contains(status.Body.String(), `"recovery_keys_remaining":10`) {
		t.Fatalf("enabled security status=%d body=%s", status.Code, status.Body.String())
	}
	if disabled := call(http.MethodPost, "/totp/disable", `{"password":"`+password+`","code":"000000"}`); disabled.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid TOTP disable status=%d body=%s", disabled.Code, disabled.Body.String())
	}
	code = testTOTPCode(t, setup.Data.Secret, time.Now())
	disabled := call(http.MethodPost, "/totp/disable", `{"password":"`+password+`","code":"`+code+`"}`)
	if disabled.Code != http.StatusOK {
		t.Fatalf("TOTP disable status=%d body=%s", disabled.Code, disabled.Body.String())
	}
	status = call(http.MethodGet, "", "")
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"totp_enabled":false`) || !strings.Contains(status.Body.String(), `"recovery_keys_remaining":0`) {
		t.Fatalf("disabled security status=%d body=%s", status.Code, status.Body.String())
	}
	if conflict := call(http.MethodPost, "/totp/recovery-keys", `{"password":"`+password+`","code":"000000"}`); conflict.Code != http.StatusConflict {
		t.Fatalf("recovery key rotation without TOTP status=%d body=%s", conflict.Code, conflict.Body.String())
	}
	start = call(http.MethodPost, "/totp/setup", `{"password":"`+password+`"}`)
	if start.Code != http.StatusOK || json.Unmarshal(start.Body.Bytes(), &setup) != nil || setup.Data.Secret == "" {
		t.Fatalf("second TOTP setup status=%d body=%s", start.Code, start.Body.String())
	}
	code = testTOTPCode(t, setup.Data.Secret, time.Now())
	verified = call(http.MethodPost, "/totp/verify", `{"code":"`+code+`"}`)
	if verified.Code != http.StatusOK {
		t.Fatalf("second TOTP verification status=%d body=%s", verified.Code, verified.Body.String())
	}
	if ack := call(http.MethodPost, "/recovery-keys/ack", `{"saved":true}`); ack.Code != http.StatusOK {
		t.Fatalf("second recovery key acknowledgement status=%d body=%s", ack.Code, ack.Body.String())
	}
	code = testTOTPCode(t, setup.Data.Secret, time.Now())
	rotated := call(http.MethodPost, "/totp/recovery-keys", `{"password":"`+password+`","code":"`+code+`"}`)
	if rotated.Code != http.StatusOK || !strings.Contains(rotated.Body.String(), `"acknowledgement_required":true`) {
		t.Fatalf("recovery key rotation status=%d body=%s", rotated.Code, rotated.Body.String())
	}
	if ack := call(http.MethodPost, "/recovery-keys/ack", `{"saved":true}`); ack.Code != http.StatusOK {
		t.Fatalf("rotated recovery key acknowledgement status=%d body=%s", ack.Code, ack.Body.String())
	}
	status = call(http.MethodGet, "", "")
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"recovery_keys_remaining":10`) {
		t.Fatalf("rotated recovery key status=%d body=%s", status.Code, status.Body.String())
	}
}
