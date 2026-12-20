package server

import (
	"context"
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

func newPrivacyTestApp(t *testing.T) *App {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(dir, "db"))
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
	configPath := filepath.Join(dir, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.ConfigPath = configPath
	return app
}

func TestParseAdminPrivacyFormUsesSharedBooleanValues(t *testing.T) {
	values := url.Values{
		"server.privacy.data.sold":                       {"affirmative"},
		"server.privacy.data.stored_on_server":           {"false"},
		"server.privacy.retention.export_available":      {"false"},
		"server.privacy.retention.deletion_available":    {"false"},
		"server.privacy.consent.show_until_acknowledged": {"false"},
		"server.privacy.consent.show_preferences":        {"false"},
		"server.privacy.cookies.preferences.enabled":     {"false"},
		"server.privacy.cookies.analytics.enabled":       {"false"},
		"server.privacy.hash_report_ips":                 {"false"},
		"server.privacy.data.sharing":                    {"[]"},
		"server.privacy.third_party.services":            {"[]"},
	}
	request := privacyFormRequest(values)
	settings, err := parseAdminPrivacyForm(request, config.PrivacyConfig{})
	if err != nil {
		t.Fatalf("parseAdminPrivacyForm() error = %v", err)
	}
	if !settings.Data.Sold {
		t.Fatal("shared truthy alias was not accepted")
	}
}

func TestParseAdminPrivacyFormRejectsUnknownBoolean(t *testing.T) {
	values := url.Values{
		"server.privacy.data.sold":                       {"perhaps"},
		"server.privacy.data.stored_on_server":           {"false"},
		"server.privacy.retention.export_available":      {"false"},
		"server.privacy.retention.deletion_available":    {"false"},
		"server.privacy.consent.show_until_acknowledged": {"false"},
		"server.privacy.consent.show_preferences":        {"false"},
		"server.privacy.cookies.preferences.enabled":     {"false"},
		"server.privacy.cookies.analytics.enabled":       {"false"},
		"server.privacy.hash_report_ips":                 {"false"},
		"server.privacy.data.sharing":                    {"[]"},
		"server.privacy.third_party.services":            {"[]"},
	}
	if _, err := parseAdminPrivacyForm(privacyFormRequest(values), config.PrivacyConfig{}); err == nil {
		t.Fatal("invalid boolean was accepted")
	}
}

func privacyFormRequest(values url.Values) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := request.ParseForm(); err != nil {
		panic(err)
	}
	return request
}
