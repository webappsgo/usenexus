package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type settingsEmailSender struct {
	sendErr error
	sent    int
}

func (s *settingsEmailSender) Configured() bool           { return true }
func (s *settingsEmailSender) Test(context.Context) error { return nil }
func (s *settingsEmailSender) Send(_ context.Context, _ service.EmailMessage) error {
	s.sent++
	return s.sendErr
}

func clearSMTPEnvironment(t *testing.T) {
	t.Helper()
	for _, key := range []string{"SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_TLS", "SMTP_FROM_NAME", "SMTP_FROM_EMAIL"} {
		t.Setenv(key, "")
	}
}

func TestUpdateOutboundEmailPersistsDisabledSettings(t *testing.T) {
	clearSMTPEnvironment(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  address: 127.0.0.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Users.RequireEmailVerification = true
	app := New(cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.SetSMTPConfigPath(configPath)
	enabled, err := app.UpdateOutboundEmail(context.Background(), config.SMTPOutConfig{}, config.EmailFromConfig{}, "news.example.test")
	if err != nil || enabled {
		t.Fatalf("disabling SMTP returned an error: enabled=%v err=%v", enabled, err)
	}
	if app.Config.Users.RequireEmailVerification || app.Config.Server.Notifications.Email.SMTP.Port != 587 || app.Config.Server.Notifications.Email.From.Email != "no-reply@news.example.test" {
		t.Fatalf("SMTP defaults or verification state were not applied: %+v", app.Config.Server.Notifications.Email)
	}
	saved, err := config.Load(configPath)
	if err != nil || saved.Server.Notifications.Email.SMTP.Host != "" {
		t.Fatalf("SMTP settings were not persisted: %+v, %v", saved.Server.Notifications.Email.SMTP, err)
	}
}

func TestUpdateOutboundEmailIgnoresInitOnlyEnvironmentVariables(t *testing.T) {
	for key, value := range map[string]string{
		"SMTP_HOST": "127.0.0.1", "SMTP_PORT": "1", "SMTP_USERNAME": "environment-user",
		"SMTP_PASSWORD": "environment-secret", "SMTP_TLS": "tls", "SMTP_FROM_NAME": "Environment Sender",
		"SMTP_FROM_EMAIL": "environment@example.test",
	} {
		t.Setenv(key, value)
	}
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.SetSMTPConfigPath(configPath)
	enabled, err := app.UpdateOutboundEmail(context.Background(), config.SMTPOutConfig{}, config.EmailFromConfig{Name: "Form Sender", Email: "form@example.test"}, "example.test")
	if err != nil || enabled {
		t.Fatalf("empty form settings should disable email: enabled=%v err=%v", enabled, err)
	}
	saved, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	settings := saved.Server.Notifications.Email
	if settings.SMTP.Host != "" || settings.SMTP.Port != 587 || settings.SMTP.Username != "" || settings.SMTP.Password != "" || settings.SMTP.TLS != "auto" || settings.From.Name != "Form Sender" || settings.From.Email != "form@example.test" {
		t.Fatalf("init-only SMTP environment variables overrode form settings: %+v", settings)
	}
}

func TestUpdateOutboundEmailDisablesWhenHostMissingAndRejectsInvalidSettings(t *testing.T) {
	clearSMTPEnvironment(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Users.RequireEmailVerification = true
	app := New(cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.SetSMTPConfigPath(configPath)
	app.EmailSender = &settingsEmailSender{}
	enabled, err := app.UpdateOutboundEmail(context.Background(), config.SMTPOutConfig{}, config.EmailFromConfig{Email: "no-reply@example.test"}, "example.test")
	if err != nil || enabled || app.EmailSender != nil || app.Config.Users.RequireEmailVerification {
		t.Fatalf("empty SMTP host should disable email: enabled=%v err=%v", enabled, err)
	}
	if _, err := config.Load(configPath); err != nil {
		t.Fatalf("unreachable SMTP settings were not retained: %v", err)
	}
	if _, err := app.UpdateOutboundEmail(context.Background(), config.SMTPOutConfig{TLS: "invalid"}, config.EmailFromConfig{}, "example.test"); err == nil {
		t.Fatal("invalid TLS mode was accepted")
	}
	if _, err := app.UpdateOutboundEmail(context.Background(), config.SMTPOutConfig{}, config.EmailFromConfig{}, ""); err == nil {
		t.Fatal("missing FQDN was accepted for a default sender address")
	}
	if _, err := app.UpdateOutboundEmail(context.Background(), config.SMTPOutConfig{}, config.EmailFromConfig{Name: "Bad\nName"}, "example.test"); err == nil {
		t.Fatal("invalid sender name was accepted")
	}
	if _, err := app.UpdateOutboundEmail(context.Background(), config.SMTPOutConfig{}, config.EmailFromConfig{Email: "invalid"}, "example.test"); err == nil {
		t.Fatal("invalid sender address was accepted")
	}
	app.SetSMTPConfigPath(filepath.Join(dir, "missing.yml"))
	if _, err := app.UpdateOutboundEmail(context.Background(), config.SMTPOutConfig{}, config.EmailFromConfig{}, "example.test"); err == nil {
		t.Fatal("missing config path was accepted")
	}
}

func TestDeliverTestEmailValidatesAndSends(t *testing.T) {
	sender := &settingsEmailSender{}
	app := New(config.Default(), nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.EmailSender = sender
	if err := app.deliverTestEmail(context.Background(), "bad", "example.test", "https://example.test/"); err == nil {
		t.Fatal("invalid recipient was accepted")
	}
	if err := app.deliverTestEmail(context.Background(), "admin@example.test", "", ""); err == nil {
		t.Fatal("missing public address was accepted")
	}
	if err := app.deliverTestEmail(context.Background(), "admin@example.test", "example.test", "https://example.test/"); err != nil || sender.sent != 1 {
		t.Fatalf("test message was not sent: sends=%d err=%v", sender.sent, err)
	}
	sender.sendErr = errors.New("delivery failed")
	if err := app.deliverTestEmail(context.Background(), "admin@example.test", "example.test", "https://example.test/"); err == nil || sender.sent != 2 {
		t.Fatalf("delivery error was not handled: sends=%d err=%v", sender.sent, err)
	}
}

func TestSafeEmailSettingsRedactsPassword(t *testing.T) {
	result := safeEmailSettings(config.SMTPOutConfig{Host: "relay.example.test", Password: "secret"}, config.EmailFromConfig{Email: "no-reply@example.test"}, true)
	if result["password_configured"] != true || result["enabled"] != true {
		t.Fatalf("settings state missing: %#v", result)
	}
	if _, exists := result["environment_overrides"]; exists {
		t.Fatalf("SMTP environment variables are still exposed as runtime overrides: %#v", result)
	}
	smtp := result["smtp"].(map[string]any)
	if smtp["password"] != "configured" || smtp["password"] == "secret" {
		t.Fatalf("password was not redacted: %#v", smtp)
	}
}

func TestAdminEmailSettingsPageRequiresSessionAndRendersSettings(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateAdmin(context.Background(), store.Admin{Username: "mail-admin", Email: "admin@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(context.Background(), "mail-admin")
	if err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	page := "/server/administration/email"
	unauthorized := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthorized, negotiatedTestRequest(http.MethodGet, page, nil))
	if unauthorized.Code != http.StatusSeeOther {
		t.Fatalf("unauthenticated page returned %d", unauthorized.Code)
	}
	session := httptest.NewRecorder()
	if err := app.startSession(session, negotiatedTestRequest(http.MethodPost, "/", nil), admin); err != nil {
		t.Fatal(err)
	}
	request := negotiatedTestRequest(http.MethodGet, page, nil)
	for _, cookie := range session.Result().Cookies() {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, "Email and SMTP settings") || !strings.Contains(body, `<div class="form-group"><label for="smtp_host">`) || !strings.Contains(body, `<input class="input" id="smtp_host"`) || !strings.Contains(body, `id="trusted_networks" name="trusted_networks"`) || !strings.Contains(body, `id="mx_mode" name="mx_mode"`) || !strings.Contains(body, `id="submission_port" name="submission_port"`) || !strings.Contains(body, `<label class="check"><input type="checkbox"`) || !strings.Contains(body, `<button class="btn btn-primary" name="action" value="save"`) || !strings.Contains(body, `<button class="btn btn-secondary" name="action" value="test"`) {
		t.Fatalf("settings page returned %d: %s", response.Code, response.Body.String())
	}
}

func TestValidateEmailRecipient(t *testing.T) {
	for _, test := range []struct {
		address string
		valid   bool
	}{{"reader@example.test", true}, {"bad", false}, {"Reader <reader@example.test>", false}} {
		err := validateEmailRecipient(test.address)
		if (err == nil) != test.valid {
			t.Errorf("validateEmailRecipient(%q) error=%v", test.address, err)
		}
	}
}
