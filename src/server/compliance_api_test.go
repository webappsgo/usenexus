package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComplianceAPIRequiresServerAdmin(t *testing.T) {
	app := newPreferenceTestApp(t)
	request := negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/compliance/standards", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated standards request = %d: %s", response.Code, response.Body.String())
	}
}

func TestComplianceStandardsRejectMalformedAndUnknownPatch(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.operatorToken = "adm_compliance-test-token"
	for _, body := range []string{`{"standard":"unknown","enabled":true}`, `{"standard":"gdpr","enabled":"yes"}`, `{"standard":"gdpr","enabled":true,"extra":1}`} {
		request := negotiatedTestRequest(http.MethodPatch, "/api/v1/server/administration/compliance/standards", strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+app.operatorToken)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusUnprocessableEntity {
			t.Errorf("invalid standards patch %s = %d: %s", body, response.Code, response.Body.String())
		}
	}
}

func TestComplianceBreachRejectsInvalidInput(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.operatorToken = "adm_compliance-test-token"
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/compliance/breaches", strings.NewReader(`{"occurred_at":"yesterday"}`))
	request.Header.Set("Authorization", "Bearer "+app.operatorToken)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid breach = %d: %s", response.Code, response.Body.String())
	}
}

func TestComplianceBreachCanBeCreatedAndUpdated(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.operatorToken = "adm_compliance-test-token"
	app.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(app.ConfigPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/compliance/breaches", strings.NewReader(`{"occurred_at":"2026-11-30T12:00:00Z","discovered_at":"2026-11-30T13:00:00Z","severity":"high","type":"unauthorized_access","summary":"Unexpected access","description":"Access was detected.","detection_method":"manual","affected_data":["credentials"],"affected_count":4}`))
	request.Header.Set("Authorization", "Bearer "+app.operatorToken)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create breach = %d: %s", response.Code, response.Body.String())
	}
	var created struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	patch := negotiatedTestRequest(http.MethodPatch, fmt.Sprintf("/api/v1/server/administration/compliance/breaches/%s", created.Data.ID), strings.NewReader(`{"status":"investigating","containment":"Access revoked."}`))
	patch.Header.Set("Authorization", "Bearer "+app.operatorToken)
	patch.Header.Set("Content-Type", "application/json")
	updated := httptest.NewRecorder()
	app.Handler().ServeHTTP(updated, patch)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"status":"investigating"`) {
		t.Fatalf("update breach = %d: %s", updated.Code, updated.Body.String())
	}
}
