package server

import (
	"encoding/json"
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

func TestParseAdminLogPatchRequiresNestedLogObject(t *testing.T) {
	if _, err := parseAdminLogPatch(url.Values{"settings": {`{"log":{"security":{"type":"cef"}}}`}}); err != nil {
		t.Fatalf("parse valid settings: %v", err)
	}
	if _, err := parseAdminLogPatch(url.Values{"settings": {`{"security":{"type":"cef"}}`}}); err == nil {
		t.Fatal("expected a missing log envelope to fail")
	}
}

func TestApplyAdminLogPatchUpdatesOnlySpecifiedSettings(t *testing.T) {
	logs := config.ServerLogsConfig{Access: config.LogFileConfig{Format: "apache"}, Security: config.LogFileConfig{Format: "text"}}
	applyAdminLogPatch(&logs, adminLogPatch{
		"access":   map[string]any{"type": "json", "custom": "{method}"},
		"audit":    map[string]any{"compress": false},
		"compress": true,
		"syslog":   map[string]any{"enabled": true, "address": "logs.example.test:514"},
	})
	if logs.Access.Format != "json" || logs.Access.Custom != "{method}" || logs.Security.Format != "text" || !logs.Defaults.Compress || logs.Audit.Compress == nil || *logs.Audit.Compress {
		t.Fatalf("unexpected log settings after patch: %+v", logs)
	}
	if !logs.Remote.Syslog.Enabled || logs.Remote.Syslog.Address != "logs.example.test:514" {
		t.Fatalf("syslog patch was not applied: %+v", logs.Remote.Syslog)
	}
}

func TestExtractLogTimestampSupportsTextAndJSON(t *testing.T) {
	want := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, line := range []string{
		"2025-01-02T03:04:05Z [security] Failed login attempt from 192.0.2.1",
		`{"time":"2025-01-02T03:04:05Z","msg":"sample"}`,
	} {
		if got := extractLogTimestamp(line); !got.Equal(want) {
			t.Errorf("extractLogTimestamp(%q) = %v, want %v", line, got, want)
		}
	}
}

func TestAdminLogFormatSampleUsesDocumentationAddressAndValidatedCustomFields(t *testing.T) {
	if err := config.ValidateLogFormatSelection("access", "custom", "{remote_ip} {method} {path} {country}"); err != nil {
		t.Fatal(err)
	}
	got := renderLogFormatSample("access", "custom", "{remote_ip} {method} {path} {country}")
	if got != "192.0.2.1 GET / ZZ" {
		t.Fatalf("custom sample = %q", got)
	}
	cef := renderLogFormatSample("security", "cef", "")
	if !strings.Contains(cef, "CEF:0|") || !strings.Contains(cef, "192.0.2.1") {
		t.Fatalf("CEF sample does not contain the fixed documentation address: %q", cef)
	}
}

func TestAdminLogToolsAPISettingsSampleAndFilteredExport(t *testing.T) {
	app, token := newLogToolsTestApp(t)
	logDir := t.TempDir()
	app.SetLogDir(logDir)
	logPath := filepath.Join(logDir, "access.log")
	contents := "2025-01-01T00:00:00Z Needle first\n2025-01-02T00:00:00Z Needle second\n2025-01-01T00:00:00Z needle lowercase\n"
	if err := os.WriteFile(logPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	request := negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/logs/settings", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	var settings map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &settings); err != nil || response.Code != http.StatusOK || settings["ok"] != true || settings["data"] == nil {
		t.Fatalf("GET log settings response = %d %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/logs/test-format", strings.NewReader(`{"kind":"access","type":"custom","custom":"{remote_ip} {method}"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "192.0.2.1 GET") {
		t.Fatalf("POST test-format response = %d %s", response.Code, response.Body.String())
	}
	request = negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/logs/access/export?format=text&q=Needle&since=2025-01-01T00:00:00Z&until=2025-01-02T00:00:00Z", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Body.String() != "2025-01-01T00:00:00Z Needle first\n" {
		t.Fatalf("filtered export = %d %q", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Header().Get("Content-Disposition"), "usenexus-access-") {
		t.Fatalf("export headers = %v", response.Header())
	}
}

func newLogToolsTestApp(t *testing.T) (*App, string) {
	t.Helper()
	app := newPreferenceTestApp(t)
	const username = "log-tools-admin"
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: username, Email: "log-tools@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(t.Context(), username)
	if err != nil {
		t.Fatal(err)
	}
	const token = "adm_log-tools-test-token"
	if err := app.Store.CreateAdminAPIToken(t.Context(), store.AdminAPIToken{AdminID: admin.ID, Name: "log tools", TokenHash: service.HashToken(token), TokenPrefix: token[:8], TokenLast4: token[len(token)-4:], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	return app, token
}
