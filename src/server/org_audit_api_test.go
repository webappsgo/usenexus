package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestOrganizationAuditFilterFromRequest(t *testing.T) {
	request := httptest.NewRequest("GET", "/?page=3&per_page=20&event=org.member_joined&actor=alice&q=member&from=2026-01-01T00:00:00Z&to=2026-01-31T00:00:00Z", nil)
	filter, page, err := organizationAuditFilterFromRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	if page != 3 || filter.Limit != 20 || filter.Offset != 40 || filter.Event != "org.member_joined" || filter.Actor != "alice" || filter.Search != "member" {
		t.Fatalf("filter = %+v, page = %d", filter, page)
	}
	for _, target := range []string{"/?page=0", "/?per_page=101", "/?from=bad", "/?from=2026-02-01T00:00:00Z&to=2026-01-01T00:00:00Z"} {
		if _, _, err := organizationAuditFilterFromRequest(httptest.NewRequest("GET", target, nil)); err == nil {
			t.Errorf("invalid filter %q was accepted", target)
		}
	}
}

func TestRenderOrganizationAuditExportFormats(t *testing.T) {
	now := time.Date(2026, time.January, 15, 10, 0, 0, 0, time.UTC)
	org := store.Organization{ID: "org-1", Slug: "acme-corp"}
	events := []store.OrganizationAuditEvent{{ID: "event-1", Event: "org.member_joined", Actor: "user-1", Target: json.RawMessage(`{"type":"member"}`), Details: json.RawMessage(`{"role":"member"}`), CreatedAt: now}}
	jsonExport, err := renderOrganizationAuditExport("json", org, "user-1", now, now.Add(-time.Hour), now, events)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Info struct {
			OrgID       string `json:"org_id"`
			OrgSlug     string `json:"org_slug"`
			TotalEvents int    `json:"total_events"`
			Hash        string `json:"hash"`
		} `json:"export_info"`
		Events []store.OrganizationAuditEvent `json:"events"`
	}
	if err := json.Unmarshal(jsonExport, &document); err != nil {
		t.Fatal(err)
	}
	if document.Info.OrgID != org.ID || document.Info.OrgSlug != org.Slug || document.Info.TotalEvents != 1 || !strings.HasPrefix(document.Info.Hash, "sha256:") || len(document.Events) != 1 {
		t.Fatalf("JSON export metadata/events = %+v / %+v", document.Info, document.Events)
	}
	csvExport, err := renderOrganizationAuditExport("csv", org, "user-1", now, time.Time{}, time.Time{}, events)
	if err != nil || !strings.Contains(string(csvExport), "event-1") || !strings.Contains(string(csvExport), "org.member_joined") {
		t.Fatalf("CSV export = %q, err %v", csvExport, err)
	}
	pdfExport, err := renderOrganizationAuditExport("pdf", org, "user-1", now, time.Time{}, time.Time{}, events)
	if err != nil || !strings.HasPrefix(string(pdfExport), "%PDF-1.4") || !strings.Contains(string(pdfExport), "org.member_joined") {
		t.Fatalf("PDF export is invalid or omits its event: err %v", err)
	}
}

func TestPDFLiteralEscapesAndNormalizesText(t *testing.T) {
	if got, want := pdfLiteral(`event (changed) ✓`), `event \(changed\) ?`; got != want {
		t.Fatalf("pdfLiteral() = %q, want %q", got, want)
	}
}

func TestOrganizationAuditAPIRequiresOrgAdminAndSupportsOwnerRetention(t *testing.T) {
	ctx := context.Background()
	data, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := data.Close(); err != nil {
			t.Errorf("close test store: %v", err)
		}
	})
	for _, user := range []store.User{
		{Username: "audit-owner", Email: "audit-owner@example.test", PasswordHash: "hash", Verified: true},
		{Username: "audit-outsider", Email: "audit-outsider@example.test", PasswordHash: "hash", Verified: true},
	} {
		if err := data.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
	}
	owner, err := data.UserByUsername(ctx, "audit-owner")
	if err != nil {
		t.Fatal(err)
	}
	outsider, err := data.UserByUsername(ctx, "audit-outsider")
	if err != nil {
		t.Fatal(err)
	}
	org, err := data.CreateOrganization(ctx, store.Organization{Slug: "audit-team", Name: "Audit Team", Visibility: "public"}, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := data.AppendOrganizationAudit(ctx, org.ID, store.OrganizationAuditEvent{ID: "audit-entry", Event: "org.member_joined", Actor: owner.ID, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	ownerToken := "audit-owner-session"
	ownerCSRF := signedTestCSRF(t, data)
	if err := data.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(ownerToken), CSRFHash: service.HashToken(ownerCSRF), UserID: owner.ID, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	outsiderToken := "audit-outsider-session"
	if err := data.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(outsiderToken), CSRFHash: service.HashToken("outsider-csrf"), UserID: outsider.ID, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), data, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	request := organizationAuditRequest(http.MethodGet, ownerToken, "")
	response := httptest.NewRecorder()
	app.organizationAuditAPI(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), "audit-entry") {
		t.Fatalf("owner audit read returned %d: %s", response.Code, response.Body.String())
	}
	request = organizationAuditRequest(http.MethodGet, outsiderToken, "")
	response = httptest.NewRecorder()
	app.organizationAuditAPI(response, request)
	if response.Code != 403 {
		t.Fatalf("non-member audit read returned %d: %s", response.Code, response.Body.String())
	}
	request = organizationAuditRequest(http.MethodPost, ownerToken, `{"format":"json"}`)
	request.Header.Set("X-CSRF-Token", "owner-csrf")
	response = httptest.NewRecorder()
	app.organizationAuditAPI(response, request)
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("POST to audit list returned %d with Allow %q: %s", response.Code, response.Header().Get("Allow"), response.Body.String())
	}
	request = organizationAuditRequest(http.MethodPost, ownerToken, `{"format":"json"}`)
	request.Header.Set("X-CSRF-Token", "owner-csrf")
	response = httptest.NewRecorder()
	app.organizationAuditExportAPI(response, request)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"status":"ready"`) {
		t.Fatalf("owner export request returned %d: %s", response.Code, response.Body.String())
	}
	request = organizationAuditRequest(http.MethodPatch, ownerToken, `{"retention_days":90}`)
	request.Header.Set("X-CSRF-Token", "owner-csrf")
	response = httptest.NewRecorder()
	app.organizationAuditRetentionAPI(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"retention_days":90`) {
		t.Fatalf("owner retention update returned %d: %s", response.Code, response.Body.String())
	}
	web := httptest.NewRequest(http.MethodGet, "/orgs/audit-team/security/audit/export", nil)
	web.AddCookie(&http.Cookie{Name: userSessionCookie, Value: ownerToken})
	web.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: ownerCSRF})
	webResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(webResponse, web)
	if webResponse.Code != http.StatusOK || !strings.Contains(webResponse.Body.String(), `action="/orgs/audit-team/security/audit/export"`) {
		t.Fatalf("organization export page returned %d: %s", webResponse.Code, webResponse.Body.String())
	}
	web = httptest.NewRequest(http.MethodPost, "/orgs/audit-team/security/audit/export", strings.NewReader("format=json&csrf_token="+ownerCSRF))
	web.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	web.AddCookie(&http.Cookie{Name: userSessionCookie, Value: ownerToken})
	web.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: ownerCSRF})
	webResponse = httptest.NewRecorder()
	app.Handler().ServeHTTP(webResponse, web)
	if webResponse.Code != http.StatusSeeOther || !strings.Contains(webResponse.Header().Get("Location"), "?export=") {
		t.Fatalf("organization export form returned %d: %s", webResponse.Code, webResponse.Body.String())
	}
	web = httptest.NewRequest(http.MethodGet, webResponse.Header().Get("Location"), nil)
	web.AddCookie(&http.Cookie{Name: userSessionCookie, Value: ownerToken})
	web.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: ownerCSRF})
	webResponse = httptest.NewRecorder()
	app.Handler().ServeHTTP(webResponse, web)
	if webResponse.Code != http.StatusOK || !strings.Contains(webResponse.Body.String(), "Download JSON audit export") {
		t.Fatalf("organization export status page returned %d: %s", webResponse.Code, webResponse.Body.String())
	}
}

func organizationAuditRequest(method, session, body string) *http.Request {
	request := httptest.NewRequest(method, "/api/v1/orgs/audit-team/security/audit", strings.NewReader(body))
	if session != "" {
		csrf := "owner-csrf"
		if strings.Contains(session, "outsider") {
			csrf = "outsider-csrf"
		}
		request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: session})
		request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrf})
	}
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("slug", "audit-team")
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
}
