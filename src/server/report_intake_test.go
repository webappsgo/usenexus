package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestPublicReportAPIRoutesAreExplicitlyMounted(t *testing.T) {
	app := newPreferenceTestApp(t)
	registered := make(map[string]bool)
	if err := chi.Walk(app.routes(), func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		registered[method+" "+path] = true
		return nil
	}); err != nil {
		t.Fatalf("walk report routes: %v", err)
	}

	base := "/api/" + app.Config.Server.APIVersion + "/server/reports"
	for _, name := range publicReportNames {
		if !registered[http.MethodPost+" "+base+"/"+name] {
			t.Errorf("missing explicit report route POST %s/%s", base, name)
		}
	}
	if !registered[http.MethodPost+" "+base+"/{name}"] {
		t.Errorf("missing generic report route POST %s/{name}", base)
	}
}

func TestPublicReportAPIWritesSanitizedLogWithoutDatabaseRateLimit(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", []byte("0123456789abcdef0123456789abcdef"))
	app.LogDir = t.TempDir()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/csp", strings.NewReader(`{"csp-report":{"document-uri":"https://example.test/page?token=hidden","blocked-uri":"https://example.test/assets/abcdefghijklmnopqrstuvwxyz0123456789","script-sample":"bad input","unapproved":"must not persist"}}`))
	request.RemoteAddr = "198.51.100.10:4312"
	request.Header.Set("Content-Type", "application/csp-report")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("report response = %d %q, want empty 204", response.Code, response.Body.String())
	}
	data, err := os.ReadFile(filepath.Join(app.LogDir, "security.log"))
	if err != nil {
		t.Fatal(err)
	}
	var entry map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(data), &entry); err != nil {
		t.Fatalf("decode report log entry: %v", err)
	}
	encoded := string(data)
	for _, forbidden := range []string{"token=hidden", "must not persist", "198.51.100.10", "abcdefghijklmnopqrstuvwxyz0123456789"} {
		if strings.Contains(encoded, forbidden) {
			t.Errorf("report log contains unsanitized value %q: %s", forbidden, encoded)
		}
	}
	report, ok := entry["report"].(map[string]any)
	if !ok || report["document-uri"] != "https://example.test/page" || report["unapproved"] != nil {
		t.Fatalf("sanitized report = %#v", entry["report"])
	}
	if entry["source_ip"] == "" || entry["source_ip"] == "198.51.100.10" {
		t.Fatalf("source IP was not daily-hashed: %#v", entry["source_ip"])
	}
	var rateLimitRows int
	err = database.Read(context.Background(), store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rate_limits`).Scan(&rateLimitRows)
	})
	if err != nil {
		t.Fatal(err)
	}
	if rateLimitRows != 0 {
		t.Fatalf("report intake wrote %d database rate-limit rows", rateLimitRows)
	}
	info, err := os.Stat(filepath.Join(app.LogDir, "security.log"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0077 != 0 {
		t.Fatalf("report log permissions = %o, want owner-only", info.Mode().Perm())
	}
}

func TestPublicReportAPIRejectsBadMediaTypeAndRateLimitsInMemory(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.LogDir = t.TempDir()
	badType := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/nel", strings.NewReader(`[]`))
	badType.Header.Set("Content-Type", "application/json")
	badTypeResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(badTypeResponse, badType)
	if badTypeResponse.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("unsupported media type returned %d", badTypeResponse.Code)
	}
	for index := 0; index < publicReportBurst+1; index++ {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/reports/default", strings.NewReader(`[{"type":"default","body":{}}]`))
		request.RemoteAddr = "198.51.100.11:4312"
		request.Header.Set("Content-Type", "application/reports+json")
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		want := http.StatusNoContent
		if index == publicReportBurst {
			want = http.StatusTooManyRequests
		}
		if response.Code != want {
			t.Fatalf("request %d returned %d, want %d", index+1, response.Code, want)
		}
	}
}

func TestSanitizeErrorReportUsesItsExplicitFieldAllowlist(t *testing.T) {
	report := sanitizePublicReport("error", map[string]any{
		"message":    "failure",
		"source":     "https://example.test/app.js?token=secret",
		"lineno":     json.Number("12"),
		"colno":      json.Number("4"),
		"stack":      "at run (/srv/private/app.js:1:2)",
		"url":        "https://example.test/?private=1",
		"user_agent": "browser",
		"extra":      "must be dropped",
	})
	if len(report) != 5 || report["message"] != "failure" || report["lineno"] != json.Number("12") || report["colno"] != json.Number("4") {
		t.Fatalf("sanitized error report = %#v", report)
	}
	if report["source"] != "https://example.test/app.js" || strings.Contains(report["stack"].(string), "/srv/private") {
		t.Fatalf("error report retained a query or absolute path: %#v", report)
	}
}

func TestReportIPHashRotatesDailyAndHonorsPrivacySetting(t *testing.T) {
	app := &App{Config: config.Default(), installationKey: []byte("0123456789abcdef0123456789abcdef")}
	address := "198.51.100.12"
	first := app.hashedReportIP(address, mustReportTime(t, "2026-11-30T12:00:00Z"))
	if first == "" || first == address {
		t.Fatalf("hashed report IP = %q", first)
	}
	if sameDay := app.hashedReportIP(address, mustReportTime(t, "2026-11-30T23:59:59Z")); sameDay != first {
		t.Fatalf("same-day report hash changed: %q != %q", sameDay, first)
	}
	if nextDay := app.hashedReportIP(address, mustReportTime(t, "2026-12-01T00:00:00Z")); nextDay == first {
		t.Fatal("report IP hash did not rotate on the next UTC day")
	}
	app.Config.Server.Privacy.HashReportIPs = false
	if raw := app.hashedReportIP(address, time.Now()); raw != address {
		t.Fatalf("raw report IP setting returned %q, want original address", raw)
	}
}

func mustReportTime(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
