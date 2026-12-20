package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminOperatorTokenRegenerationReauthenticatesAndReplacesPersistedToken(t *testing.T) {
	app, database, admin, _ := newAdminProfileAPITestApp(t)
	configDir := t.TempDir()
	app.ConfigPath = filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(app.ConfigPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	const oldToken = "adm_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"
	app.setOperatorToken(oldToken)
	app.updateConfig(func(cfg *appConfig) { cfg.Server.OperatorToken = oldToken })
	const metricsToken = "mtr_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  token: "+oldToken+"\n  metrics:\n    auth:\n      tokens:\n        prometheus: "+metricsToken+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	sessionToken, csrfToken := "operator-token-session", signedTestCSRF(t, database)
	if err := database.CreateSession(t.Context(), store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour), LastActive: time.Now()}); err != nil {
		t.Fatal(err)
	}
	operatorSessionToken := "operator-authenticated-session"
	if err := database.CreateSession(t.Context(), store.Session{TokenHash: service.HashToken(operatorSessionToken), AdminID: admin.ID, AuthMethod: "server_token", CSRFHash: service.HashToken("operator-session-csrf"), ExpiresAt: time.Now().Add(time.Hour), LastActive: time.Now()}); err != nil {
		t.Fatal(err)
	}
	request := func(password string) *httptest.ResponseRecorder {
		form := url.Values{"csrf_token": {csrfToken}, "current_password": {password}}
		post := negotiatedTestRequest(http.MethodPost, "/server/administration/security/token/regenerate", strings.NewReader(form.Encode()))
		post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		post.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
		post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, post)
		return response
	}

	invalid := request("incorrect-password")
	if invalid.Code != http.StatusForbidden {
		t.Fatalf("invalid reauthentication returned %d: %s", invalid.Code, invalid.Body.String())
	}
	if app.operatorTokenValue() != oldToken {
		t.Fatal("failed reauthentication changed the operator token")
	}

	response := request("CurrentAdminPassword123")
	if response.Code != http.StatusOK {
		t.Fatalf("token rotation returned %d: %s", response.Code, response.Body.String())
	}
	rotated := app.operatorTokenValue()
	if !strings.HasPrefix(rotated, "adm_") || rotated == oldToken || !strings.Contains(response.Body.String(), rotated) {
		t.Fatalf("new operator token was not shown once: %q", response.Body.String())
	}
	if strings.Contains(response.Body.String(), oldToken) {
		t.Fatal("response exposed the old operator token")
	}
	if _, err := database.SessionByToken(t.Context(), service.HashToken(operatorSessionToken)); err == nil {
		t.Fatal("rotation did not revoke the operator-token-authenticated session")
	}
	var secrets []byte
	secrets, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil || !strings.Contains(string(secrets), rotated) || !strings.Contains(string(secrets), metricsToken) || strings.Contains(string(secrets), oldToken) {
		t.Fatalf("secrets.yml after rotation = %s (error %v)", secrets, err)
	}
	loaded, err := config.Load(app.ConfigPath)
	if err != nil || loaded.Server.OperatorToken != rotated {
		t.Fatalf("live configuration token = %q (error %v)", loaded.Server.OperatorToken, err)
	}
	oldRequest := negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/security/policy", nil)
	oldRequest.Header.Set("Authorization", "Bearer "+oldToken)
	if _, _, ok := app.adminAPIIdentity(oldRequest); ok {
		t.Fatal("previous operator token remains valid")
	}
	newRequest := negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/security/policy", nil)
	newRequest.Header.Set("Authorization", "Bearer "+rotated)
	if _, _, ok := app.adminAPIIdentity(newRequest); !ok {
		t.Fatal("new operator token is not valid")
	}
	adminRequest := negotiatedTestRequest(http.MethodGet, "/server/administration/security", nil)
	adminRequest.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	if _, _, ok := app.currentAdmin(adminRequest); !ok {
		t.Fatal("password-authenticated administrator session was revoked")
	}
	securityPage := httptest.NewRecorder()
	app.Handler().ServeHTTP(securityPage, adminRequest)
	if securityPage.Code != http.StatusOK || strings.Contains(securityPage.Body.String(), rotated[:4]) || strings.Contains(securityPage.Body.String(), rotated[len(rotated)-4:]) {
		t.Fatalf("security page exposed part of the operator token: %d %s", securityPage.Code, securityPage.Body.String())
	}
}

func TestAdminOperatorTokenRegenerationAcceptsPasskeyRecoveryKey(t *testing.T) {
	app, database, admin, _ := newAdminProfileAPITestApp(t)
	configDir := t.TempDir()
	app.ConfigPath = filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(app.ConfigPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	const oldToken = "adm_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"
	app.setOperatorToken(oldToken)
	app.updateConfig(func(cfg *appConfig) { cfg.Server.OperatorToken = oldToken })
	const recoveryKey = "ABCD-EFGH-IJKL-MNOP"
	if err := database.EnableAdminPasskey(t.Context(), admin.ID, store.PasskeyRecord{ID: "rotation-passkey", Name: "Security key", PublicKey: "public-key", RPID: "localhost"}, []string{service.HashToken(recoveryKey)}); err != nil {
		t.Fatal(err)
	}
	sessionToken, csrfToken := "operator-token-passkey-session", signedTestCSRF(t, database)
	if err := database.CreateSession(t.Context(), store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour), LastActive: time.Now()}); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"csrf_token": {csrfToken}, "current_password": {"CurrentAdminPassword123"}, "recovery_key": {recoveryKey}}
	request := negotiatedTestRequest(http.MethodPost, "/server/administration/security/token/regenerate", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("passkey recovery-key token rotation returned %d: %s", response.Code, response.Body.String())
	}
	consumed, err := database.ConsumeRecoveryKey(t.Context(), admin.ID, service.HashToken(recoveryKey))
	if err != nil || consumed {
		t.Fatalf("recovery key remained usable after rotation: consumed=%t err=%v", consumed, err)
	}
}
