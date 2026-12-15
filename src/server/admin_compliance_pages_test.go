package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminCompliancePagesSupportNoJavaScriptBreachLifecycle(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	admin := store.Admin{Username: "compliance-page-admin", Email: "compliance-page@example.test", PasswordHash: "unused"}
	if err := app.Store.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	const sessionToken, csrf = "compliance-page-session", "compliance-page-csrf"
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	app.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(app.ConfigPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	base := "/server/" + app.Config.Server.AdminPath + "/compliance"
	call := func(method, path string, values url.Values) *httptest.ResponseRecorder {
		var body io.Reader
		if values != nil {
			body = strings.NewReader(values.Encode())
		}
		request := negotiatedTestRequest(method, path, body)
		request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
		request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrf})
		if method == http.MethodPost {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	dashboard := call(http.MethodGet, base, nil)
	if dashboard.Code != http.StatusOK || !strings.Contains(dashboard.Body.String(), `action="`+base+`/standards"`) || strings.Contains(dashboard.Body.String(), "<script") {
		t.Fatalf("compliance dashboard = %d: %s", dashboard.Code, dashboard.Body.String())
	}
	breaches := call(http.MethodGet, base+"/breaches", nil)
	if breaches.Code != http.StatusOK || !strings.Contains(breaches.Body.String(), `name="occurred_at"`) || !strings.Contains(breaches.Body.String(), `name="affected_count"`) {
		t.Fatalf("breach list/form = %d: %s", breaches.Code, breaches.Body.String())
	}
	form := url.Values{
		"csrf_token": {csrf}, "occurred_at": {"2026-12-02T12:00:00Z"}, "discovered_at": {"2026-12-02T13:00:00Z"},
		"severity": {"high"}, "type": {"unauthorized_access"}, "summary": {"Unexpected access"},
		"description": {"An account was accessed without authorization."}, "affected_data": {"credentials\nprofile"},
		"affected_count": {"2"}, "detection_method": {"manual"}, "containment": {"Access disabled."},
	}
	created := call(http.MethodPost, base+"/breaches", form)
	if created.Code != http.StatusSeeOther || !strings.HasPrefix(created.Header().Get("Location"), base+"/breaches/") {
		t.Fatalf("breach form create = %d location=%q: %s", created.Code, created.Header().Get("Location"), created.Body.String())
	}
	breachID := strings.TrimPrefix(created.Header().Get("Location"), base+"/breaches/")
	detail := call(http.MethodGet, base+"/breaches/"+breachID, nil)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "Affected count") || !strings.Contains(detail.Body.String(), `name="status"`) {
		t.Fatalf("breach detail = %d: %s", detail.Code, detail.Body.String())
	}
	updated := call(http.MethodPost, base+"/breaches/"+breachID+"/investigate", url.Values{"csrf_token": {csrf}})
	if updated.Code != http.StatusSeeOther {
		t.Fatalf("investigate form = %d: %s", updated.Code, updated.Body.String())
	}
	item, err := app.Store.SecurityBreachByID(ctx, breachID)
	if err != nil || item.Status != "investigating" || item.AffectedCount != 2 {
		t.Fatalf("breach after investigation = %+v, %v", item, err)
	}
	const reportID = "compliance-download-test"
	if err := app.Store.CreateComplianceReport(ctx, store.ComplianceReport{ID: reportID, Status: "queued", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	reportURL := base + "/report/" + reportID
	queued := call(http.MethodGet, reportURL, nil)
	if queued.Code != http.StatusAccepted || queued.Header().Get("Retry-After") != "2" || queued.Body.Len() != 0 {
		t.Fatalf("queued compliance download = %d retry-after=%q body=%q", queued.Code, queued.Header().Get("Retry-After"), queued.Body.String())
	}
	const snapshot = `{"id":"compliance-download-test","standards":[],"scores":{},"findings":[]}`
	if err := app.Store.CompleteComplianceReport(ctx, reportID, snapshot, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	ready := call(http.MethodGet, reportURL, nil)
	if ready.Code != http.StatusOK || ready.Header().Get("Content-Type") != "application/json" || !strings.Contains(ready.Header().Get("Content-Disposition"), "attachment") || ready.Header().Get("Cache-Control") != "no-store" || ready.Body.String() != snapshot {
		t.Fatalf("completed compliance download = %d headers=%v body=%s", ready.Code, ready.Header(), ready.Body.String())
	}
}
