package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestReadAdminLogFiltersPaginatesNewestFirst(t *testing.T) {
	logDir := t.TempDir()
	var contents strings.Builder
	for index := 1; index <= 225; index++ {
		if index%2 == 0 {
			contents.WriteString("MATCH ")
		}
		contents.WriteString("entry-")
		contents.WriteString(strconv.Itoa(index))
		contents.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(logDir, "access.log"), []byte(contents.String()), 0600); err != nil {
		t.Fatal(err)
	}
	entries, pages, err := readAdminLog(config.ServerLogsConfig{}, logDir, "access", "match", 1)
	if err != nil {
		t.Fatal(err)
	}
	if pages != 2 || len(entries) != 100 || !strings.Contains(entries[0], "entry-224") {
		t.Fatalf("first filtered page = %d entries, %d pages, newest %q", len(entries), pages, entries[0])
	}
	entries, pages, err = readAdminLog(config.ServerLogsConfig{}, logDir, "access", "match", 2)
	if err != nil {
		t.Fatal(err)
	}
	if pages != 2 || len(entries) != 12 || !strings.Contains(entries[0], "entry-24") {
		t.Fatalf("second filtered page = %d entries, %d pages, newest %q", len(entries), pages, entries[0])
	}
}

func TestAdminLogsAPICannotDeleteAuditLog(t *testing.T) {
	app := newPreferenceTestApp(t)
	logDir := t.TempDir()
	app.SetLogDir(logDir)
	auditPath := filepath.Join(logDir, "audit.log")
	const entry = "retained audit record\n"
	if err := os.WriteFile(auditPath, []byte(entry), 0600); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "audit-log-admin", Email: "audit-log@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(t.Context(), "audit-log-admin")
	if err != nil {
		t.Fatal(err)
	}
	const token = "adm_audit-log-test-token"
	if err := app.Store.CreateAdminAPIToken(t.Context(), store.AdminAPIToken{AdminID: admin.ID, Name: "audit log", TokenHash: service.HashToken(token), TokenPrefix: token[:8], TokenLast4: token[len(token)-4:], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	request := negotiatedTestRequest(http.MethodDelete, "/api/v1/server/administration/logs/audit", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("audit log delete returned %d: %s", response.Code, response.Body.String())
	}
	contents, err := os.ReadFile(auditPath)
	if err != nil || string(contents) != entry {
		t.Fatalf("audit log contents after refused delete = %q, %v", contents, err)
	}
}

func TestTruncateAdminLogClearsOnlyRequestedFile(t *testing.T) {
	logDir := t.TempDir()
	path := filepath.Join(logDir, "access.log")
	if err := os.WriteFile(path, []byte("request record\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := truncateAdminLog(path); err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(path)
	if err != nil || len(contents) != 0 {
		t.Fatalf("truncated log contents = %q, %v", contents, err)
	}
	if err := truncateAdminLog(filepath.Join(logDir, "missing.log")); !os.IsNotExist(err) {
		t.Fatalf("missing log truncation error = %v, want not-exist", err)
	}
}

func TestAdminLogPathUsesConfiguredAuditFilenameAndRejectsUnknownTypes(t *testing.T) {
	logDir := t.TempDir()
	path, err := adminLogPath(config.ServerLogsConfig{Audit: config.AuditLogConfig{Filename: "security-events.jsonl"}}, logDir, "audit")
	if err != nil || path != filepath.Join(logDir, "security-events.jsonl") {
		t.Fatalf("audit path = %q, %v", path, err)
	}
	if _, err := adminLogPath(config.ServerLogsConfig{}, logDir, "../../server.yml"); err == nil {
		t.Fatal("unknown log type was accepted")
	}
	if _, err := adminLogPath(config.ServerLogsConfig{}, "", "access"); err == nil {
		t.Fatal("empty log directory was accepted")
	}
}
