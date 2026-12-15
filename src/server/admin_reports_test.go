package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminReportsPageFiltersAndEscapesSanitizedEntries(t *testing.T) {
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
	admin := store.Admin{Username: "report-admin", Email: "report-admin@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	apiToken := "adm_reports-read-test"
	if err := database.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: admin.ID, Name: "reports read", TokenHash: service.HashToken(apiToken), TokenPrefix: apiToken[:12], Scope: "read"}); err != nil {
		t.Fatal(err)
	}
	sessionToken := "report-page-session"
	if err := database.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken("report-page-csrf"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.LogDir = t.TempDir()
	if err := app.appendPublicReportLog("security.log", map[string]any{
		"timestamp":  time.Now().UTC().Format(time.RFC3339Nano),
		"type":       "csp",
		"source_ip":  strings.Repeat("a", 64),
		"user_agent": "browser",
		"report": map[string]any{
			"document-uri":  "https://example.test/page?token=never-show",
			"script-sample": "<script>alert(1)</script>",
			"unknown":       "never-show",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := app.appendPublicReportLog("server.log", map[string]any{
		"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
		"type":      "default",
		"source_ip": strings.Repeat("b", 64),
		"report":    map[string]any{"type": "default"},
	}); err != nil {
		t.Fatal(err)
	}
	unauthorized := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "/server/administration/reports", nil))
	if unauthorized.Code != http.StatusSeeOther {
		t.Fatalf("unauthenticated reports page returned %d", unauthorized.Code)
	}
	request := httptest.NewRequest(http.MethodGet, "/server/administration/reports?type=csp&source=example.test", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("reports page returned %d: %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, want := range []string{"Browser reports", "example.test", `\u003cscript\u003e`, "Source IP"} {
		if !strings.Contains(body, want) {
			t.Errorf("reports page is missing %q", want)
		}
	}
	for _, unwanted := range []string{"never-show", "<script>alert", "<h3>default ·"} {
		if strings.Contains(body, unwanted) {
			t.Errorf("filtered reports page contains %q", unwanted)
		}
	}
	unauthorizedAPI := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthorizedAPI, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/reports", nil))
	if unauthorizedAPI.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated reports API returned %d", unauthorizedAPI.Code)
	}
	apiRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/reports?type=csp", nil)
	apiRequest.Header.Set("Authorization", "Bearer "+apiToken)
	apiResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || !strings.Contains(apiResponse.Body.String(), "example.test") || strings.Contains(apiResponse.Body.String(), "never-show") {
		t.Fatalf("authenticated reports API returned %d: %s", apiResponse.Code, apiResponse.Body.String())
	}
}

func TestReadPublicReportEntriesRequiresAnExplicitLogDirectory(t *testing.T) {
	if _, err := readPublicReportEntries("", publicReportFilter{}); err == nil {
		t.Fatal("empty report log directory was accepted")
	}
}
