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

func TestAdminEncryptionPageRequiresSessionAndNeverShowsKeyMaterial(t *testing.T) {
	app, database, admin, _ := newAdminProfileAPITestApp(t)
	key := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/AB=="
	app.updateConfig(func(cfg *appConfig) {
		cfg.Server.Security.EncryptionKey = key
		cfg.Server.Security.EncryptionKeyVersion = 4
	})
	const sessionToken, csrfToken = "encryption-page-session", "encryption-page-csrf-token"
	if err := database.CreateSession(context.Background(), store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour), LastActive: time.Now()}); err != nil {
		t.Fatal(err)
	}
	unauthorized := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthorized, negotiatedTestRequest(http.MethodGet, "/server/administration/security/encryption", nil))
	if unauthorized.Code != http.StatusSeeOther {
		t.Fatalf("unauthenticated request returned %d", unauthorized.Code)
	}
	request := negotiatedTestRequest(http.MethodGet, "/server/administration/security/encryption", nil)
	request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authorized request returned %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	if !strings.Contains(body, "name=\"csrf_token\"") || !strings.Contains(body, "name=\"reason\"") || !strings.Contains(body, "name=\"confirm\"") || !strings.Contains(body, "name=\"password\"") || !strings.Contains(body, "4") {
		t.Fatalf("encryption page is missing rotation controls or key version: %s", body)
	}
	if strings.Contains(body, key) {
		t.Fatal("encryption page exposed key material")
	}
}
