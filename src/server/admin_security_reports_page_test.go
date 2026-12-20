package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminSecurityReportsPageDisclosesAndCreditsResearcher(t *testing.T) {
	app := newPrivacyTestApp(t)
	csrf := signedTestCSRF(t, app.Store)
	if err := app.Store.UpdateSessionCSRF(t.Context(), service.HashToken("privacy-session"), service.HashToken(csrf), time.Now()); err != nil {
		t.Fatal(err)
	}
	setSecurityReportTestKey(app)
	trackingID, _, err := app.createSecurityReport(context.Background(), 1, securityReportSubmission{
		Name: "Researcher", Email: "researcher@example.test", Component: "web", Severity: "medium",
		Summary: "private report", Steps: "reproduce", Impact: "impact", Agreement: true, CreditPreference: "anon",
	})
	if err != nil {
		t.Fatal(err)
	}
	values := url.Values{
		"csrf_token": {csrf}, "status": {"disclosed"}, "severity": {"high"},
		"researcher_comment": {"The issue is fixed."}, "disclosure_date": {"2026-12-03"},
	}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/security/reports/"+trackingID, strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: "privacy-session"})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	request = withSecurityReportTrackingID(request, trackingID)
	response := httptest.NewRecorder()
	app.adminSecurityReportsPage(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/security/reports/"+trackingID {
		t.Fatalf("report update page response = %d location=%q body=%s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	var status, credit, severity string
	var closedAt time.Time
	if err := app.Store.Read(context.Background(), store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		if err := db.QueryRowContext(ctx, `SELECT status, closed_at, severity FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&status, &closedAt, &severity); err != nil {
			return err
		}
		return db.QueryRowContext(ctx, `SELECT credit FROM security_thanks WHERE tracking_id = ?`, trackingID).Scan(&credit)
	}); err != nil {
		t.Fatal(err)
	}
	if status != "disclosed" || closedAt.IsZero() || severity != "high" || credit != "Anonymous Researcher #1" {
		t.Fatalf("disclosed report state status=%q closed=%v severity=%q credit=%q", status, closedAt, severity, credit)
	}
}
