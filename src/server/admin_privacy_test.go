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

func TestAdminPrivacyPageRequiresSessionAndCSRFAndSaves(t *testing.T) {
	app := newPrivacyTestApp(t)
	unauthorized := httptest.NewRecorder()
	app.adminPrivacyPage(unauthorized, httptest.NewRequest(http.MethodGet, "/server/administration/privacy", nil))
	if unauthorized.Code != http.StatusSeeOther {
		t.Fatalf("anonymous page status = %d, want redirect", unauthorized.Code)
	}
	get := httptest.NewRequest(http.MethodGet, "/server/administration/privacy", nil)
	get.AddCookie(&http.Cookie{Name: "admin_session", Value: "privacy-session"})
	response := httptest.NewRecorder()
	app.adminPrivacyPage(response, get)
	body := response.Body.String()
	for _, expected := range []string{"name=\"server.privacy.data.sold\"", "name=\"server.privacy.consent.message\"", "name=\"server.privacy.cookies.analytics.enabled\"", "name=\"server.privacy.third_party.services\"", "<form method=\"post\"", "Save privacy settings"} {
		if response.Code != http.StatusOK || !strings.Contains(body, expected) {
			t.Errorf("privacy page status %d missing %q", response.Code, expected)
		}
	}
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Fatal("privacy settings page requires JavaScript")
	}

	invalidCSRF := privacyForm()
	post := privacyPagePost(invalidCSRF, "wrong-token")
	badCSRF := httptest.NewRecorder()
	app.adminPrivacyPage(badCSRF, post)
	if badCSRF.Code != http.StatusForbidden {
		t.Fatalf("invalid CSRF status = %d, want 403", badCSRF.Code)
	}

	form := privacyForm()
	form.Set("server.privacy.consent.message", "<b>New visitor disclosure</b>")
	post = privacyPagePost(form, "privacy-csrf")
	saved := httptest.NewRecorder()
	app.adminPrivacyPage(saved, post)
	if saved.Code != http.StatusSeeOther || app.configSnapshot().Server.Privacy.Consent.Message != "<b>New visitor disclosure</b>" {
		t.Fatalf("privacy save status %d, runtime message %q", saved.Code, app.configSnapshot().Server.Privacy.Consent.Message)
	}
	persisted, err := config.LoadPrivacySettings(app.ConfigPath)
	if err != nil || persisted.Consent.Message != "<b>New visitor disclosure</b>" {
		t.Fatalf("privacy settings were not persisted: settings=%+v err=%v", persisted, err)
	}
}

func TestAdminPrivacyPageRejectsInvalidSettingsWithoutSaving(t *testing.T) {
	app := newPrivacyTestApp(t)
	form := privacyForm()
	form.Set("server.privacy.consent.policy.version", "invalid version!")
	response := httptest.NewRecorder()
	app.adminPrivacyPage(response, privacyPagePost(form, "privacy-csrf"))
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "server.privacy.consent.policy.version") {
		t.Fatalf("invalid privacy settings response = %d %s", response.Code, response.Body.String())
	}
	if app.configSnapshot().Server.Privacy.Consent.Policy.Version == "invalid version!" {
		t.Fatal("invalid privacy settings changed runtime configuration")
	}
}

func TestAdminPrivacyAPIBearerGetPatchAndValidation(t *testing.T) {
	app := newPrivacyTestApp(t)
	app.operatorToken = "adm_privacy-test-token"
	get := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/privacy", nil)
	get.Header.Set("Authorization", "Bearer "+app.operatorToken)
	response := httptest.NewRecorder()
	app.adminPrivacyAPI(response, get)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"data"`) {
		t.Fatalf("bearer privacy GET = %d %s", response.Code, response.Body.String())
	}

	settings := app.configSnapshot().Server.Privacy
	settings.Consent.Message = "API disclosure text that must not be audited"
	body, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/privacy", strings.NewReader(string(body)))
	patch.Header.Set("Authorization", "Bearer "+app.operatorToken)
	patch.Header.Set("Content-Type", "application/json")
	updated := httptest.NewRecorder()
	app.adminPrivacyAPI(updated, patch)
	if updated.Code != http.StatusOK || app.configSnapshot().Server.Privacy.Consent.Message != settings.Consent.Message {
		t.Fatalf("privacy PATCH = %d %s", updated.Code, updated.Body.String())
	}
	if keys := changedPrivacyKeys(config.Default().Server.Privacy, settings); len(keys) != 1 || keys[0] != "server.privacy.consent.message" || strings.Contains(strings.Join(keys, " "), settings.Consent.Message) {
		t.Fatalf("audit change keys contain values or are incomplete: %#v", keys)
	}

	settings.Consent.Policy.Version = "invalid version"
	invalid, _ := json.Marshal(settings)
	bad := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/privacy", strings.NewReader(string(invalid)))
	bad.Header.Set("Authorization", "Bearer "+app.operatorToken)
	badResponse := httptest.NewRecorder()
	app.adminPrivacyAPI(badResponse, bad)
	if badResponse.Code != http.StatusBadRequest || !strings.Contains(badResponse.Body.String(), "VALIDATION_FAILED") || !strings.Contains(badResponse.Body.String(), "server.privacy.consent.policy.version") {
		t.Fatalf("invalid API privacy update = %d %s", badResponse.Code, badResponse.Body.String())
	}
	cookieOnly := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/privacy", nil)
	cookieOnly.AddCookie(&http.Cookie{Name: "admin_session", Value: "privacy-session"})
	cookieResponse := httptest.NewRecorder()
	app.adminPrivacyAPI(cookieResponse, cookieOnly)
	if cookieResponse.Code != http.StatusUnauthorized {
		t.Fatalf("cookie-only API request status = %d, want 401", cookieResponse.Code)
	}
}

func newPrivacyTestApp(t *testing.T) *App {
	t.Helper()
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	admin := store.Admin{Username: "privacy-admin", Email: "privacy-admin@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateSession(ctx, store.Session{TokenHash: service.HashToken("privacy-session"), AdminID: admin.ID, CSRFHash: service.HashToken("privacy-csrf"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.ConfigPath = configPath
	return app
}

func privacyForm() url.Values {
	settings := config.Default().Server.Privacy
	values := url.Values{
		"server.privacy.data.sold": {"false"}, "server.privacy.data.stored_on_server": {"false"},
		"server.privacy.retention.export_available": {boolString(settings.Retention.ExportAvailable)}, "server.privacy.retention.deletion_available": {boolString(settings.Retention.DeletionAvailable)},
		"server.privacy.consent.show_until_acknowledged": {boolString(settings.Consent.ShowUntilAcknowledged)}, "server.privacy.consent.show_preferences": {boolString(settings.Consent.ShowPreferences)},
		"server.privacy.cookies.preferences.enabled": {boolString(settings.Cookies.Preferences.Enabled)}, "server.privacy.cookies.analytics.enabled": {boolString(settings.Cookies.Analytics.Enabled)}, "server.privacy.hash_report_ips": {boolString(settings.HashReportIPs)},
		"server.privacy.data.sharing": {"[]"}, "server.privacy.third_party.services": {"[]"}, "server.privacy.retention.period": {settings.Retention.Period},
		"server.privacy.consent.message": {settings.Consent.Message}, "server.privacy.consent.message_if_sold": {settings.Consent.MessageIfSold},
		"server.privacy.consent.policy.text": {settings.Consent.Policy.Text}, "server.privacy.consent.policy.url": {settings.Consent.Policy.URL}, "server.privacy.consent.policy.version": {settings.Consent.Policy.Version},
		"server.privacy.consent.buttons.decline": {settings.Consent.Buttons.Decline}, "server.privacy.consent.buttons.accept": {settings.Consent.Buttons.Accept}, "server.privacy.consent.preferences_text": {settings.Consent.PreferencesText},
	}
	for category, cookie := range map[string]config.PrivacyCookieConfig{"essential": settings.Cookies.Essential, "preferences": settings.Cookies.Preferences, "analytics": settings.Cookies.Analytics} {
		prefix := "server.privacy.cookies." + category + "."
		values.Set(prefix+"description", cookie.Description)
		values.Set(prefix+"description_suffix_not_sold", cookie.DescriptionSuffixNotSold)
		values.Set(prefix+"description_suffix_sold", cookie.DescriptionSuffixSold)
	}
	return values
}

func privacyPagePost(values url.Values, csrf string) *http.Request {
	values.Set("csrf_token", csrf)
	request := httptest.NewRequest(http.MethodPost, "/server/administration/privacy", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: "privacy-session"})
	request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: "privacy-csrf"})
	return request
}

func boolString(value bool) string {
	if value {
		return "true"
	}
	return "false"
}
