package server

import (
	"bytes"
	"encoding/base64"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestSAMLProviderCertificatePageUsesMultipartFiles(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(app.ConfigPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	providerSettings := config.ExternalAuthConfig{SAML: config.SAMLConfig{Providers: []config.SAMLProvider{{Name: "corp", DisplayName: "Corp", IDPMetadataURL: "https://idp.example.test/metadata", SPEntityID: "https://app.example.test/entity", ACSURL: "https://app.example.test/acs", AutoGenerateCert: true, CertExpiryDays: 30}}}}
	if err := ensureSAMLProviderCertificate(&providerSettings, "saml", "corp"); err != nil {
		t.Fatal(err)
	}
	provider := providerSettings.SAML.Providers[0]
	app.updateConfig(func(cfg *appConfig) {
		cfg.Server.Auth = providerSettings
		cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("k"), 32))
	})
	admin := store.Admin{Username: "saml-admin", Email: "saml-admin@example.test", PasswordHash: "unused"}
	if err := app.Store.CreateAdmin(t.Context(), admin); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(t.Context(), admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrfToken := "saml-admin-session", signedTestCSRF(t, app.Store)
	if err := app.Store.CreateSession(t.Context(), store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	request := negotiatedTestRequest(http.MethodGet, "/server/administration/security/auth/saml/corp", nil)
	request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	page := httptest.NewRecorder()
	app.Handler().ServeHTTP(page, request)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `enctype="multipart/form-data"`) || !strings.Contains(page.Body.String(), `name="certificate"`) {
		t.Fatalf("SAML edit page omitted the multipart certificate form: status=%d body=%s", page.Code, page.Body.String())
	}

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writer.WriteField("csrf_token", csrfToken); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteField("mode", "upload"); err != nil {
		t.Fatal(err)
	}
	for field, contents := range map[string]string{"certificate": provider.SPCertificatePEM, "private_key": provider.SPPrivateKeyPEM} {
		file, err := writer.CreateFormFile(field, field+".pem")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte(contents)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	post := negotiatedTestRequest(http.MethodPost, "/server/administration/security/auth/saml/corp/certificate", &body)
	post.Header.Set("Content-Type", writer.FormDataContentType())
	post.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrfToken})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, post)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "SAML service-provider certificate updated.") {
		t.Fatalf("multipart certificate upload returned %d: %s", response.Code, response.Body.String())
	}
	stored, ok := findSAML(app.configSnapshot().Server.Auth.SAML.Providers, "corp")
	if !ok || strings.TrimSpace(stored.SPCertificatePEM) != strings.TrimSpace(provider.SPCertificatePEM) || strings.TrimSpace(stored.SPPrivateKeyPEM) != strings.TrimSpace(provider.SPPrivateKeyPEM) || stored.AutoGenerateCert {
		t.Fatalf("uploaded certificate pair was not applied: found=%t certificate_matches=%t key_matches=%t auto_generate=%t", ok, stored.SPCertificatePEM == provider.SPCertificatePEM, stored.SPPrivateKeyPEM == provider.SPPrivateKeyPEM, stored.AutoGenerateCert)
	}
}
