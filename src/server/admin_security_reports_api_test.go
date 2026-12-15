package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestAdminSecurityReportsAPIRequiresBearerAndPaginatesWithoutBody(t *testing.T) {
	app := newPrivacyTestApp(t)
	app.operatorToken = "adm_security-report-test"
	setSecurityReportTestKey(app)
	for _, summary := range []string{"first report", "second report"} {
		input := securityReportSubmission{Name: "Researcher", Email: "researcher@example.test", Component: "web", Severity: "low", Summary: summary, Steps: "reproduce", Impact: "impact", Agreement: true, CreditPreference: "no"}
		if _, _, err := app.createSecurityReport(context.Background(), 1, input); err != nil {
			t.Fatal(err)
		}
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/reports?limit=1&offset=1", nil)
	request.Header.Set("Authorization", "Bearer "+app.operatorToken)
	response := httptest.NewRecorder()
	app.adminSecurityReportsAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("report list status = %d: %s", response.Code, response.Body.String())
	}
	var payload struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Data) != 1 || payload.Data[0]["summary"] != "second report" {
		t.Fatalf("paginated report data = %#v", payload.Data)
	}
	if _, exists := payload.Data[0]["body"]; exists {
		t.Fatal("report list exposed the decrypted body")
	}
	cookieOnly := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/reports", nil)
	cookieOnly.AddCookie(&http.Cookie{Name: "admin_session", Value: "privacy-session"})
	unauthorized := httptest.NewRecorder()
	app.adminSecurityReportsAPI(unauthorized, cookieOnly)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("cookie-only report API status = %d", unauthorized.Code)
	}
}

func TestAdminSecurityReportsAPIDetailAndCVEUpdate(t *testing.T) {
	app := newPrivacyTestApp(t)
	app.operatorToken = "adm_security-report-test"
	setSecurityReportTestKey(app)
	trackingID, _, err := app.createSecurityReport(context.Background(), 1, securityReportSubmission{Name: "Researcher", Email: "researcher@example.test", Component: "web", Severity: "low", Summary: "private report", Steps: "private body", Impact: "impact", Agreement: true, CreditPreference: "no"})
	if err != nil {
		t.Fatal(err)
	}
	detailRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/reports/"+trackingID, nil)
	detailRequest.Header.Set("Authorization", "Bearer "+app.operatorToken)
	detailRequest = withSecurityReportTrackingID(detailRequest, trackingID)
	detailResponse := httptest.NewRecorder()
	app.adminSecurityReportsAPI(detailResponse, detailRequest)
	if detailResponse.Code != http.StatusOK || !strings.Contains(detailResponse.Body.String(), "private body") {
		t.Fatalf("report detail response = %d %s", detailResponse.Code, detailResponse.Body.String())
	}
	invalid := strings.NewReader(`{"status":"triaged","severity":"medium","researcher_comment":"reviewed","disclosure_date":"","cve_id":"not-a-cve"}`)
	invalidRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/security/reports/"+trackingID, invalid)
	invalidRequest.Header.Set("Authorization", "Bearer "+app.operatorToken)
	invalidRequest = withSecurityReportTrackingID(invalidRequest, trackingID)
	invalidResponse := httptest.NewRecorder()
	app.adminSecurityReportsAPI(invalidResponse, invalidRequest)
	if invalidResponse.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid CVE update status = %d: %s", invalidResponse.Code, invalidResponse.Body.String())
	}
	valid := strings.NewReader(`{"status":"triaged","severity":"medium","researcher_comment":"reviewed","disclosure_date":"","cve_id":"CVE-2026-N1234"}`)
	validRequest := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/security/reports/"+trackingID, valid)
	validRequest.Header.Set("Authorization", "Bearer "+app.operatorToken)
	validRequest.Header.Set("Content-Type", "application/json")
	validRequest = withSecurityReportTrackingID(validRequest, trackingID)
	validResponse := httptest.NewRecorder()
	app.adminSecurityReportsAPI(validResponse, validRequest)
	if validResponse.Code != http.StatusOK {
		t.Fatalf("valid report update status = %d: %s", validResponse.Code, validResponse.Body.String())
	}
	readRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/reports/"+trackingID, nil)
	readRequest.Header.Set("Authorization", "Bearer "+app.operatorToken)
	readRequest = withSecurityReportTrackingID(readRequest, trackingID)
	readResponse := httptest.NewRecorder()
	app.adminSecurityReportsAPI(readResponse, readRequest)
	if !strings.Contains(readResponse.Body.String(), `"cve_id":"CVE-2026-N1234"`) {
		t.Fatalf("updated CVE missing from report detail: %s", readResponse.Body.String())
	}
}

func setSecurityReportTestKey(app *App) {
	app.updateConfig(func(cfg *appConfig) {
		cfg.Server.Security.EncryptionKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("k"), 32))
	})
}

func withSecurityReportTrackingID(request *http.Request, trackingID string) *http.Request {
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("tracking_id", trackingID)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
}
