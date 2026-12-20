package server

import (
	"context"
	"encoding/json"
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

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminHelpPagesFormAndBearerAPI(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	admin := store.Admin{Username: "pages-admin", Email: "pages-admin@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrf := "pages-session", signedTestCSRF(t, database)
	if err := database.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.OperatorToken = "adm_pages-operator-token"
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.ConfigPath = configPath

	page := negotiatedTestRequest(http.MethodGet, "/server/administration/pages/help", nil)
	page.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	page.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), `name="csrf_token"`) || !strings.Contains(pageResponse.Body.String(), `name="mcp"`) || strings.Contains(pageResponse.Body.String(), "<script") {
		t.Fatalf("admin help page response = %d: %s", pageResponse.Code, pageResponse.Body.String())
	}
	form := url.Values{"csrf_token": {csrf}, "content": {"usenexus help"}, "mcp": {"Use group and article routes to browse discussions."}}
	save := negotiatedTestRequest(http.MethodPost, "/server/administration/pages/help", strings.NewReader(form.Encode()))
	save.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	save.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	save.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	saved := httptest.NewRecorder()
	app.Handler().ServeHTTP(saved, save)
	if saved.Code != http.StatusSeeOther || app.Config.Server.Pages.Help.Content["en"] != "usenexus help" {
		t.Fatalf("help page save = %d, settings=%+v, body=%s", saved.Code, app.Config.Server.Pages.Help, saved.Body.String())
	}

	patch := negotiatedTestRequest(http.MethodPatch, "/api/v1/server/administration/pages/help", strings.NewReader(`{"content":{"en":"Updated help","fr":"Aide"},"mcp":"Use the group API."}`))
	patch.Header.Set("Authorization", "Bearer "+cfg.Server.OperatorToken)
	patch.Header.Set("Content-Type", "application/json")
	patched := httptest.NewRecorder()
	app.Handler().ServeHTTP(patched, patch)
	if patched.Code != http.StatusOK || !strings.Contains(patched.Body.String(), "Updated help") {
		t.Fatalf("help page API patch = %d: %s", patched.Code, patched.Body.String())
	}
	if app.Config.Server.Pages.Help.Content["fr"] != "Aide" {
		t.Fatalf("API update lost localized content: %+v", app.Config.Server.Pages.Help.Content)
	}
}

func TestAdminPublicPageSettingsAPI(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.OperatorToken = "adm_page-settings-token"
	cfg.Server.Pages.Contact.CaptchaSecretKey = "private-captcha-secret"
	cfg.Server.Pages.Contact.CaptchaSiteKey = "public-captcha-site-key"
	cfg.Server.Pages.Contact.Antispam.PerIP = 7
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.ConfigPath = configPath
	request := func(method, path, body string) *httptest.ResponseRecorder {
		r := negotiatedTestRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+cfg.Server.OperatorToken)
		r.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, r)
		return response
	}
	updated := request(http.MethodPatch, "/api/v1/server/administration/pages/about", `{"format":"md","body":{"default":"# About\n\nSafe text."}}`)
	if updated.Code != http.StatusOK || app.Config.Server.Branding.Content.About.Body["default"] != "# About\n\nSafe text." {
		t.Fatalf("PATCH about page = %d: %s", updated.Code, updated.Body.String())
	}
	preview := request(http.MethodPost, "/api/v1/server/administration/pages/about/preview", `{"format":"md","body":{"default":"<script>alert(1)</script>\n\n**preview**"}}`)
	var previewResult struct {
		Data struct {
			HTML string `json:"html"`
		} `json:"data"`
	}
	if err := json.Unmarshal(preview.Body.Bytes(), &previewResult); err != nil {
		t.Fatalf("decode page preview: %v", err)
	}
	if preview.Code != http.StatusOK || strings.Contains(previewResult.Data.HTML, "<script") || !strings.Contains(previewResult.Data.HTML, "<strong>preview</strong>") {
		t.Fatalf("POST about preview = %d: %s", preview.Code, preview.Body.String())
	}
	contact := request(http.MethodGet, "/api/v1/server/administration/pages/contact", "")
	if contact.Code != http.StatusOK || strings.Contains(contact.Body.String(), "private-captcha-secret") {
		t.Fatalf("GET contact settings exposed secret or failed: %d: %s", contact.Code, contact.Body.String())
	}
	var contactResponse struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(contact.Body.Bytes(), &contactResponse); err != nil {
		t.Fatalf("decode contact settings: %v", err)
	}
	if len(contactResponse.Data) != 4 {
		t.Fatalf("GET contact settings returned fields outside the API contract: %#v", contactResponse.Data)
	}
	for _, field := range []string{"enabled", "recipient_email", "captcha", "success_message"} {
		if _, ok := contactResponse.Data[field]; !ok {
			t.Fatalf("GET contact settings omitted %q: %#v", field, contactResponse.Data)
		}
	}
	contactUpdate := request(http.MethodPatch, "/api/v1/server/administration/pages/contact", `{"recipient_email":"pages@example.test"}`)
	if contactUpdate.Code != http.StatusOK || strings.Contains(contactUpdate.Body.String(), "private-captcha-secret") || app.Config.Server.Contact.General.Email != "pages@example.test" {
		t.Fatalf("PATCH contact recipient = %d, email=%q: %s", contactUpdate.Code, app.Config.Server.Contact.General.Email, contactUpdate.Body.String())
	}
	partialUpdate := request(http.MethodPatch, "/api/v1/server/administration/pages/contact", `{"enabled":false}`)
	if partialUpdate.Code != http.StatusOK || app.Config.Server.Contact.General.Email != "pages@example.test" || app.Config.Server.Pages.Contact.Enabled || app.Config.Server.Pages.Contact.CaptchaSiteKey != "public-captcha-site-key" || app.Config.Server.Pages.Contact.Antispam.PerIP != 7 {
		t.Fatalf("partial contact PATCH = %d, settings=%+v, recipient=%q", partialUpdate.Code, app.Config.Server.Pages.Contact, app.Config.Server.Contact.General.Email)
	}
	invalidRecipient := request(http.MethodPatch, "/api/v1/server/administration/pages/contact", `{"recipient_email":"not-an-email"}`)
	if invalidRecipient.Code != http.StatusUnprocessableEntity || app.Config.Server.Contact.General.Email != "pages@example.test" {
		t.Fatalf("invalid recipient PATCH = %d, email=%q: %s", invalidRecipient.Code, app.Config.Server.Contact.General.Email, invalidRecipient.Body.String())
	}
	unknownContactField := request(http.MethodPatch, "/api/v1/server/administration/pages/contact", `{"captcha_site_key":"unexpected"}`)
	if unknownContactField.Code != http.StatusBadRequest {
		t.Fatalf("unknown contact field returned %d: %s", unknownContactField.Code, unknownContactField.Body.String())
	}
	loadedConfig, err := config.Load(configPath)
	if err != nil || loadedConfig.Server.Pages.Contact.SuccessMessage != cfg.Server.Pages.Contact.SuccessMessage || loadedConfig.Server.Contact.General.Email != "pages@example.test" {
		t.Fatalf("contact settings were not persisted: %+v, recipient=%q, %v", loadedConfig.Server.Pages.Contact, loadedConfig.Server.Contact.General.Email, err)
	}
	reset := request(http.MethodDelete, "/api/v1/server/administration/pages/about", "")
	if reset.Code != http.StatusOK || len(app.Config.Server.Branding.Content.About.Body) != 0 {
		t.Fatalf("DELETE about reset = %d: %s", reset.Code, reset.Body.String())
	}
}
