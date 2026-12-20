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

func TestAdminPagesEditorSavesLocalizedContentAndResetsWithTypedConfirmation(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.Config.Server.Pages.Contact.CaptchaSiteKey = "contact-site-key-preserved"
	app.Config.Server.Pages.Contact.Antispam.PerIP = 7
	admin := store.Admin{Username: "pages-editor-admin", Email: "pages-editor@example.test", PasswordHash: "unused"}
	if err := app.Store.CreateAdmin(t.Context(), admin); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(t.Context(), admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app.ConfigPath = configPath
	sessionToken, csrf := "pages-editor-session", signedTestCSRF(t, app.Store)
	if err := app.Store.CreateSession(t.Context(), store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	request := func(method, path string, values url.Values) *httptest.ResponseRecorder {
		body := strings.NewReader("")
		if values != nil {
			body = strings.NewReader(values.Encode())
		}
		req := negotiatedTestRequest(method, path, body)
		req.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
		req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, req)
		return response
	}
	page := request(http.MethodGet, "/server/administration/pages", nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="csrf_token"`) || !strings.Contains(page.Body.String(), `name="body[default]"`) || strings.Contains(page.Body.String(), "<script") {
		t.Fatalf("page editor returned %d or omitted its no-JavaScript form: %s", page.Code, page.Body.String())
	}
	aboutPage := request(http.MethodGet, "/server/administration/pages/about", nil)
	if aboutPage.Code != http.StatusOK || !strings.Contains(aboutPage.Body.String(), `action="/server/administration/pages/about"`) || strings.Contains(aboutPage.Body.String(), "Captcha type") {
		t.Fatalf("About editor returned %d or included another page's controls: %s", aboutPage.Code, aboutPage.Body.String())
	}
	contactPage := request(http.MethodGet, "/server/administration/pages/contact", nil)
	if contactPage.Code != http.StatusOK || !strings.Contains(contactPage.Body.String(), `action="/server/administration/pages/contact"`) || !strings.Contains(contactPage.Body.String(), `name="recipient_email"`) || !strings.Contains(contactPage.Body.String(), `name="success_message"`) || strings.Contains(contactPage.Body.String(), `name="captcha_site_key"`) {
		t.Fatalf("contact editor returned %d or omitted its settings form: %s", contactPage.Code, contactPage.Body.String())
	}
	contactSave := request(http.MethodPost, "/server/administration/pages/contact", url.Values{
		"csrf_token":      {csrf},
		"recipient_email": {"reports@example.test"},
		"enabled":         {"1"},
		"captcha":         {"simple"},
		"success_message": {"Thank you for your report."},
	})
	if contactSave.Code != http.StatusSeeOther || app.Config.Server.Contact.General.Email != "reports@example.test" || app.Config.Server.Pages.Contact.CaptchaSiteKey != "contact-site-key-preserved" || app.Config.Server.Pages.Contact.Antispam.PerIP != 7 {
		t.Fatalf("contact settings save = %d, recipient=%q, body=%s", contactSave.Code, app.Config.Server.Contact.General.Email, contactSave.Body.String())
	}
	values := url.Values{
		"csrf_token":    {csrf},
		"format":        {"md"},
		"body[default]": {"Additional About text"},
		"body[fr]":      {"À propos"},
		"language_code": {"de"},
		"language_body": {"Über uns"},
	}
	saved := request(http.MethodPost, "/server/administration/pages/about", values)
	entry := app.Config.Server.Branding.Content.About
	if saved.Code != http.StatusSeeOther || entry.Format != "md" || entry.Body["default"] != "Additional About text" || entry.Body["fr"] != "À propos" || entry.Body["de"] != "Über uns" {
		t.Fatalf("save response = %d, content=%+v, body=%s", saved.Code, entry, saved.Body.String())
	}
	withoutCSRF := request(http.MethodPost, "/server/administration/pages/privacy/delete", url.Values{"confirm": {"privacy"}})
	if withoutCSRF.Code != http.StatusForbidden {
		t.Fatalf("reset without CSRF returned %d", withoutCSRF.Code)
	}
	wrongConfirmation := request(http.MethodPost, "/server/administration/pages/privacy/delete", url.Values{"csrf_token": {csrf}, "confirm": {"terms"}})
	if wrongConfirmation.Code != http.StatusUnprocessableEntity {
		t.Fatalf("reset with wrong typed confirmation returned %d", wrongConfirmation.Code)
	}
	reset := request(http.MethodPost, "/server/administration/pages/privacy/delete", url.Values{"csrf_token": {csrf}, "confirm": {"privacy"}})
	if reset.Code != http.StatusSeeOther || app.Config.Server.Branding.Content.Privacy.Format != "" || len(app.Config.Server.Branding.Content.Privacy.Body) != 0 {
		t.Fatalf("reset response = %d, content=%+v, body=%s", reset.Code, app.Config.Server.Branding.Content.Privacy, reset.Body.String())
	}
	loaded, err := config.Load(configPath)
	if err != nil || loaded.Server.Branding.Content.About.Body["fr"] != "À propos" || loaded.Server.Branding.Content.Privacy.Format != "" || loaded.Server.Contact.General.Email != "reports@example.test" {
		t.Fatalf("page settings did not persist/reset: %+v, recipient=%q, %v", loaded.Server.Branding.Content, loaded.Server.Contact.General.Email, err)
	}
}
