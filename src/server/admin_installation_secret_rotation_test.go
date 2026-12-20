package server

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminInstallationSecretRotationRequiresSensitiveConfirmation(t *testing.T) {
	app, database, admin, _ := newAdminProfileAPITestApp(t)
	ctx := context.Background()
	if err := database.EnsureGeneratedAppSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	configDir := t.TempDir()
	app.ConfigPath = filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(app.ConfigPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app.DataDir = filepath.Join(configDir, "data")
	app.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	logDir := filepath.Join(configDir, "logs")
	if err := os.MkdirAll(logDir, 0700); err != nil {
		t.Fatal(err)
	}
	writer, err := audit.Open(logDir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	app.SetAuditLogger(writer)
	const sessionToken = "installation-rotation-session"
	csrfToken := signedTestCSRF(t, database)
	if err := database.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour), LastActive: time.Now()}); err != nil {
		t.Fatal(err)
	}
	before, err := database.AppSecret(ctx, "installation_secret")
	if err != nil {
		t.Fatal(err)
	}
	installationKey, err := base64.RawStdEncoding.DecodeString(before.Value)
	if err != nil {
		t.Fatal(err)
	}
	app.setInstallationSecret(installationKey)
	clear(installationKey)

	for name, confirmation := range map[string]string{"missing confirmation": "", "wrong confirmation": "ROTATE PGP KEY"} {
		form := url.Values{"csrf_token": {csrfToken}, "current_password": {"CurrentAdminPassword123"}, "confirm": {confirmation}, "reason": {"replace after planned maintenance"}}
		request := httptest.NewRequest(http.MethodPost, "/server/administration/security/secrets/installation_secret/rotate", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusForbidden {
			t.Fatalf("%s returned %d, want forbidden: %s", name, response.Code, response.Body.String())
		}
	}
	unchanged, err := database.AppSecret(ctx, "installation_secret")
	if err != nil || unchanged.Value != before.Value {
		t.Fatalf("refused rotation changed the key: %+v, %v", unchanged, err)
	}

	form := url.Values{"csrf_token": {csrfToken}, "current_password": {"CurrentAdminPassword123"}, "confirm": {"ROTATE"}, "reason": {"replace after planned maintenance"}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/security/secrets/installation_secret/rotate", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "/security/keypair") {
		t.Fatalf("valid rotation returned %d, location %q: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	rotated, err := database.AppSecret(ctx, "installation_secret")
	if err != nil || rotated.Value == before.Value {
		t.Fatalf("valid rotation did not replace the key: %+v, %v", rotated, err)
	}
	if _, err := config.Load(app.ConfigPath); err != nil {
		t.Fatalf("server configuration became unreadable: %v", err)
	}
}
