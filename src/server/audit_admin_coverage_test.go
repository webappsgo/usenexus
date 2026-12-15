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

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/backup"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAuditRecordsAndFilterParsing(t *testing.T) {
	tempDir, err := backup.NewProjectTempDir("webappsgo", "usenexus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tempDir) })
	database, err := store.Open(context.Background(), "sqlite", "", filepath.Join(tempDir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	createdAt := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	if err := database.Write(context.Background(), store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		if _, err := tx.ExecContext(ctx, `CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id TEXT NOT NULL DEFAULT '', event TEXT NOT NULL, resource_type TEXT NOT NULL DEFAULT '', resource_id TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO audit_log (actor_id, event, resource_type, resource_id, details, created_at) VALUES (?, ?, ?, ?, ?, ?)`, "admin-1", "admin.login", "authentication", "session-1", `{"id":"audit-1","category":"authentication","severity":"warn","result":"failure"}`, createdAt)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	admin := store.Admin{Username: "audit-admin", Email: "audit-admin@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(context.Background(), admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(context.Background(), admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrfToken := "audit-admin-session", "audit-admin-csrf-token-123456"
	if err := database.CreateSession(context.Background(), store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/server/administration/logs/audit", nil)
	pageRequest.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	page := httptest.NewRecorder()
	app.Handler().ServeHTTP(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Audit log") || !strings.Contains(page.Body.String(), "admin.login") {
		t.Fatalf("audit page returned %d: %s", page.Code, page.Body.String())
	}
	exportRequest := httptest.NewRequest(http.MethodGet, "/server/administration/logs/audit?format=csv&export_range=current", nil)
	exportRequest.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	export := httptest.NewRecorder()
	app.Handler().ServeHTTP(export, exportRequest)
	if export.Code != http.StatusOK || !strings.Contains(export.Body.String(), "admin.login") || export.Header().Get("Content-Type") != "text/csv; charset=utf-8" {
		t.Fatalf("audit CSV export returned %d: %s", export.Code, export.Body.String())
	}
	records, err := app.auditRecords(httptest.NewRequest("GET", "/", nil))
	if err != nil || len(records) != 1 {
		t.Fatalf("audit records = %+v, %v", records, err)
	}
	entry := records[0].Entry
	if entry.ID != "audit-1" || entry.Category != "authentication" || entry.Severity != "warn" || entry.Result != "failure" || entry.Actor.ID != "admin-1" || entry.Target["id"] != "session-1" {
		t.Fatalf("reconstructed audit entry = %+v", entry)
	}
	filters := readAuditFilters(httptest.NewRequest("GET", "/?actor=%20admin-1%20&ip=%20192.0.2.1%20&q=%20login%20", nil).URL.Query())
	if filters.Actor != "admin-1" || filters.IP != "192.0.2.1" || filters.Search != "login" {
		t.Fatalf("trimmed audit filters = %+v", filters)
	}
	if !strings.Contains(records[0].CreatedAt.Format(time.RFC3339), "2026-01-02") {
		t.Fatal("audit record timestamp was malformed")
	}
}

func TestAuditDisplayStatisticsAndPageURL(t *testing.T) {
	record := auditRecord{CreatedAt: time.Date(2026, time.March, 4, 5, 6, 7, 0, time.UTC), Entry: audit.Entry{
		Event: "admin.login", Category: "authentication", Severity: "warn", Result: "failure",
		Actor:   audit.Actor{Type: "admin", ID: "alice", IP: "192.0.2.4"},
		Details: map[string]any{"password": "secret", "note": "check"},
	}}
	stats := auditRecordStats([]auditRecord{record})
	if len(stats) != 2 {
		t.Fatalf("audit statistics = %+v", stats)
	}
	view := displayAuditRecord(record)
	if view.Actor != "alice" || view.Event != "admin.login" || strings.Contains(view.Details, "secret") {
		t.Fatalf("audit display = %+v", view)
	}
	masked := displayAuditRecordWithOptions(record, true, false)
	if masked.Actor != "a****" {
		t.Fatalf("masked audit actor = %q", masked.Actor)
	}
	page := auditPageURL(url.Values{"category": {"security"}, "format": {"csv"}, "page": {"4"}}, 2)
	if !strings.Contains(page, "category=security") || !strings.Contains(page, "page=2") || strings.Contains(page, "format=") {
		t.Fatalf("audit page URL = %q", page)
	}
}
