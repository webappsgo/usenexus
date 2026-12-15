package server

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
)

func TestFilterAuditRecordsAppliesCategorySeverityActorIPAndSearch(t *testing.T) {
	now := time.Date(2026, 11, 26, 14, 0, 0, 0, time.UTC)
	records := []auditRecord{
		{Event: "auth.login", CreatedAt: now.Add(-time.Hour), Entry: audit.Entry{Event: "auth.login", Category: "authentication", Severity: "info", Result: "success", Actor: audit.Actor{Type: "admin", ID: "admin-1", IP: "192.0.2.4"}}},
		{Event: "security.rate_limited", CreatedAt: now.Add(-48 * time.Hour), Entry: audit.Entry{Event: "security.rate_limited", Category: "security", Severity: "warn", Result: "failure", Actor: audit.Actor{Type: "anonymous", IP: "198.51.100.9"}}},
	}
	got := filterAuditRecords(records, auditFilters{Category: "security", Severity: "warn", Result: "failure", Range: "7d", IP: "198.51", Search: "rate_limited"}, now)
	if len(got) != 1 || got[0].Event != "security.rate_limited" {
		t.Fatalf("expected one matching record, got %#v", got)
	}
	got = filterAuditRecords(records, auditFilters{Actor: "admin-1"}, now)
	if len(got) != 1 || got[0].Event != "auth.login" {
		t.Fatalf("actor filter returned %#v", got)
	}
}

func TestAuditExportSanitizesJSONAndCSV(t *testing.T) {
	record := auditRecord{CreatedAt: time.Date(2026, 11, 26, 14, 0, 0, 0, time.UTC), Entry: audit.Entry{
		ID: "audit_1", Event: "user.updated", Category: "users", Severity: "info", Result: "success",
		Actor:   audit.Actor{Type: "admin", ID: "jane@example.com", IP: "192.0.2.1"},
		Details: map[string]any{"email": "jane@example.com", "api_token": "secret-value"},
	}}
	jsonResponse := httptest.NewRecorder()
	if !writeAuditExport(jsonResponse, []auditRecord{record}, "json") {
		t.Fatal("JSON export failed")
	}
	if !strings.Contains(jsonResponse.Header().Get("Content-Disposition"), "attachment") || strings.Contains(jsonResponse.Body.String(), "jane@example.com") || strings.Contains(jsonResponse.Body.String(), "secret-value") {
		t.Fatalf("JSON export was not safely masked: %s", jsonResponse.Body.String())
	}
	var entries []audit.Entry
	if err := json.Unmarshal(jsonResponse.Body.Bytes(), &entries); err != nil || len(entries) != 1 {
		t.Fatalf("invalid JSON export: entries=%d err=%v", len(entries), err)
	}
	csvResponse := httptest.NewRecorder()
	if !writeAuditExport(csvResponse, []auditRecord{record}, "csv") || !strings.Contains(csvResponse.Body.String(), "user.updated") || strings.Contains(csvResponse.Body.String(), "secret-value") {
		t.Fatalf("CSV export failed or was not masked: %s", csvResponse.Body.String())
	}
}

func TestAuditExportURLPreservesFiltersAndCurrentPage(t *testing.T) {
	query := url.Values{"category": {"security"}, "page": {"3"}, "format": {"csv"}}
	current := auditExportURL(query, "current")
	if !strings.Contains(current, "category=security") || !strings.Contains(current, "page=3") || strings.Contains(current, "format=") {
		t.Fatalf("current-view export URL lost scope: %s", current)
	}
	full := auditExportURL(query, "full")
	if strings.Contains(full, "page=3") {
		t.Fatalf("full-log export retained pagination: %s", full)
	}
}
