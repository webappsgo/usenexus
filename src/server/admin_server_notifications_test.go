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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminServerNotificationsPageAndPost(t *testing.T) {
	app, admin, sessionToken, csrf, _ := newServerNotificationsTestApp(t)
	get := httptest.NewRequest(http.MethodGet, "/server/administration/notifications", nil)
	get.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	get.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	page := httptest.NewRecorder()
	app.adminServerNotificationsPage(page, get)
	for _, expected := range []string{`name="notifications.backup_success"`, `name="notifications.ssl_expiring_days"`, `name="server.notifications.database_error.enabled"`, `name="server.notifications.disk_low.threshold_percent"`, `name="notifications.email.events.backup_failed"`, `<form method="post"`} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), expected) {
			t.Errorf("notification page status %d missing %q", page.Code, expected)
		}
	}
	if strings.Contains(strings.ToLower(page.Body.String()), "<script") {
		t.Fatal("notifications page requires JavaScript")
	}

	settings := config.Default().Server.Notifications
	settings.BackupSuccess = true
	settings.SSLExpiringDays = 3
	settings.WebUI.Position = "bottom-left"
	settings.DatabaseError.Failures = 5
	settings.DiskLow.ThresholdPercent = 90
	form := serverNotificationsForm(settings, csrf)
	form.Set("notifications.backup_success", "yes")
	post := httptest.NewRequest(http.MethodPost, "/server/administration/notifications", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	response := httptest.NewRecorder()
	app.adminServerNotificationsPage(response, post)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "status=") {
		t.Fatalf("notification POST = %d, location %q: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	if got := app.configSnapshot().Server.Notifications; got.BackupSuccess != true || got.SSLExpiringDays != 3 || got.WebUI.Position != "bottom-left" || got.DatabaseError.Failures != 5 || got.DiskLow.ThresholdPercent != 90 {
		t.Fatalf("notification runtime settings = %+v", got)
	}
	persisted, err := config.LoadNotificationsSettings(app.ConfigPath)
	if err != nil || persisted.SSLExpiringDays != 3 || !persisted.BackupSuccess {
		t.Fatalf("notification settings not persisted: %+v, %v", persisted, err)
	}
	_ = admin
}

func TestAdminServerNotificationsRejectsInvalidCSRFAndPolicy(t *testing.T) {
	app, _, sessionToken, csrf, original := newServerNotificationsTestApp(t)
	settings := config.Default().Server.Notifications
	settings.SSLExpiringDays = 14
	form := serverNotificationsForm(settings, csrf)
	post := httptest.NewRequest(http.MethodPost, "/server/administration/notifications", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: "wrong"})
	denied := httptest.NewRecorder()
	app.adminServerNotificationsPage(denied, post)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("invalid CSRF status = %d", denied.Code)
	}

	post = httptest.NewRequest(http.MethodPost, "/server/administration/notifications", strings.NewReader(form.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	post.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	invalid := httptest.NewRecorder()
	app.adminServerNotificationsPage(invalid, post)
	if invalid.Code != http.StatusUnprocessableEntity || !strings.Contains(invalid.Body.String(), "ssl_expiring_days") {
		t.Fatalf("invalid policy status = %d: %s", invalid.Code, invalid.Body.String())
	}
	actual, err := os.ReadFile(app.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(actual) != string(original) {
		t.Fatal("invalid notification settings changed the config file")
	}
}

func TestAdminServerNotificationsAPIBearerOnlyGetPatchAndValidation(t *testing.T) {
	app, _, _, _, _ := newServerNotificationsTestApp(t)
	app.updateConfig(func(cfg *appConfig) {
		cfg.Server.Notifications.Email.SMTP.Username = "mail-user-secret"
		cfg.Server.Notifications.Email.SMTP.Password = "mail-password-secret"
	})
	get := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/notifications", nil)
	get.Header.Set("Authorization", "Bearer adm_notifications-test-token")
	response := httptest.NewRecorder()
	app.adminServerNotificationsAPI(response, get)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"data"`) {
		t.Fatalf("notification API GET = %d: %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "mail-user-secret") || strings.Contains(response.Body.String(), "mail-password-secret") {
		t.Fatal("notification API GET exposed SMTP credentials")
	}

	settings := app.configSnapshot().Server.Notifications
	settings.BackupSuccess = true
	settings.WebUI.WarningDuration = 8
	body, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(string(body)))
	patch.Header.Set("Authorization", "Bearer adm_notifications-test-token")
	patch.Header.Set("Content-Type", "application/json")
	updated := httptest.NewRecorder()
	app.adminServerNotificationsAPI(updated, patch)
	if updated.Code != http.StatusOK || !app.configSnapshot().Server.Notifications.BackupSuccess || app.configSnapshot().Server.Notifications.WebUI.WarningDuration != 8 {
		t.Fatalf("notification API PATCH = %d: %s", updated.Code, updated.Body.String())
	}
	if app.configSnapshot().Server.Notifications.Email.SMTP.Username != "mail-user-secret" || app.configSnapshot().Server.Notifications.Email.SMTP.Password != "mail-password-secret" {
		t.Fatal("notification API PATCH overwrote SMTP credentials")
	}

	settings.SSLExpiringDays = 99
	body, _ = json.Marshal(settings)
	bad := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/notifications", strings.NewReader(string(body)))
	bad.Header.Set("Authorization", "Bearer adm_notifications-test-token")
	bad.Header.Set("Content-Type", "application/json")
	invalid := httptest.NewRecorder()
	app.adminServerNotificationsAPI(invalid, bad)
	if invalid.Code != http.StatusBadRequest || !strings.Contains(invalid.Body.String(), "VALIDATION_FAILED") {
		t.Fatalf("invalid notification API PATCH = %d: %s", invalid.Code, invalid.Body.String())
	}

	cookieOnly := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/notifications", nil)
	cookieOnly.AddCookie(&http.Cookie{Name: "admin_session", Value: "notifications-session"})
	unauthorized := httptest.NewRecorder()
	app.adminServerNotificationsAPI(unauthorized, cookieOnly)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("cookie-only API status = %d", unauthorized.Code)
	}
}

func serverNotificationsForm(settings config.NotificationsConfig, csrf string) url.Values {
	form := url.Values{"csrf_token": {csrf}}
	setBool := func(name string, value bool) {
		form.Add(name, "0")
		if value {
			form.Add(name, "1")
		}
	}
	setBool("notifications.backup_success", settings.BackupSuccess)
	setBool("notifications.backup_failure", settings.BackupFailure)
	setBool("notifications.ssl_expiring", settings.SSLExpiring)
	setBool("notifications.ssl_renewal_failed", settings.SSLRenewalFailed)
	setBool("notifications.security_alerts", settings.SecurityAlerts)
	setBool("notifications.update_available", settings.UpdateAvailable)
	setBool("server.notifications.database_error.enabled", settings.DatabaseError.Enabled)
	setBool("server.notifications.disk_low.enabled", settings.DiskLow.Enabled)
	form.Set("notifications.ssl_expiring_days", strconv.Itoa(settings.SSLExpiringDays))
	form.Set("server.notifications.webui.position", settings.WebUI.Position)
	form.Set("server.notifications.webui.duration", strconv.Itoa(settings.WebUI.Duration))
	form.Set("server.notifications.webui.warning_duration", strconv.Itoa(settings.WebUI.WarningDuration))
	form.Set("server.notifications.database_error.failures", strconv.Itoa(settings.DatabaseError.Failures))
	form.Set("server.notifications.database_error.repeat", settings.DatabaseError.Repeat)
	form.Set("server.notifications.disk_low.threshold_percent", strconv.Itoa(settings.DiskLow.ThresholdPercent))
	form.Set("server.notifications.disk_low.repeat", settings.DiskLow.Repeat)
	form.Set("server.notifications.retention_days", strconv.Itoa(settings.RetentionDays))
	for name, enabled := range settings.Email.Events {
		setBool("notifications.email.events."+name, enabled)
	}
	return form
}

func newServerNotificationsTestApp(t *testing.T) (*App, store.Admin, string, string, []byte) {
	t.Helper()
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	admin := store.Admin{Username: "notification-admin", Email: "notification-admin@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	apiToken := "adm_notifications-test-token"
	if err := database.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: admin.ID, Name: "notification policy", TokenHash: service.HashToken(apiToken), TokenPrefix: apiToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	csrf, sessionToken := signedTestCSRF(t, database), "notifications-session-token"
	if err := database.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "server.yml")
	original := []byte("server:\n  mode: production\n")
	if err := os.WriteFile(configPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.ConfigPath = configPath
	return app, admin, sessionToken, csrf, original
}
