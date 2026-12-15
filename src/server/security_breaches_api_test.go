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

	"github.com/webappsgo/usenexus/src/config"
)

func TestSecurityBreachLifecycleAPI(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.operatorToken = "adm_security-breach-test-token"
	app.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(app.ConfigPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.SaveComplianceStandard(app.ConfigPath, "gdpr", true); err != nil {
		t.Fatal(err)
	}
	app.Config.Server.Contact.Security.Email = "security@example.test"
	app.EmailSender = configuredTestEmailSender{}
	const base = "/api/v1/server/administration/compliance/breaches"
	call := func(method, path, body string) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(method, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+app.operatorToken)
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	created := call(http.MethodPost, base, `{"occurred_at":"2026-11-30T12:00:00Z","discovered_at":"2026-11-30T13:00:00Z","severity":"high","type":"unauthorized_access","summary":"Unexpected account access","description":"An account was accessed without authorization.","detection_method":"manual","affected_data":["credentials","profile"],"affected_count":2}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create breach = %d: %s", created.Code, created.Body.String())
	}
	var result struct {
		Data struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &result); err != nil || result.Data.ID == "" || result.Data.Status != "detected" {
		t.Fatalf("created breach response = %+v, %v", result, err)
	}
	id := result.Data.ID
	for _, action := range []string{"investigate", "contain", "notify"} {
		response := call(http.MethodPost, base+"/"+id+"/"+action, "")
		if response.Code != http.StatusOK {
			t.Fatalf("%s breach = %d: %s", action, response.Code, response.Body.String())
		}
	}
	updated := call(http.MethodPatch, base+"/"+id, `{"status":"remediated","containment":"Revoked the token and reset access."}`)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"status":"remediated"`) {
		t.Fatalf("remediate breach = %d: %s", updated.Code, updated.Body.String())
	}
	resolved := call(http.MethodPost, base+"/"+id+"/resolve", "")
	if resolved.Code != http.StatusOK {
		t.Fatalf("resolve breach = %d: %s", resolved.Code, resolved.Body.String())
	}
	for _, view := range []string{"timeline", "affected"} {
		response := call(http.MethodGet, base+"/"+id+"/"+view, "")
		if response.Code != http.StatusOK {
			t.Fatalf("breach %s = %d: %s", view, response.Code, response.Body.String())
		}
	}
	report := call(http.MethodGet, base+"/"+id+"/report?authority=gdpr&format=json", "")
	if report.Code != http.StatusOK || !strings.Contains(report.Header().Get("Content-Disposition"), ".json") || !strings.Contains(report.Body.String(), `"breach_id":"`+id+`"`) {
		t.Fatalf("breach report = %d: %s", report.Code, report.Body.String())
	}
	invalidReport := call(http.MethodGet, base+"/"+id+"/report?authority=not-enabled", "")
	if invalidReport.Code != http.StatusUnprocessableEntity || !strings.Contains(invalidReport.Body.String(), "AUTHORITY_NOT_ENABLED") {
		t.Fatalf("disabled authority report = %d: %s", invalidReport.Code, invalidReport.Body.String())
	}
	listed := call(http.MethodGet, base, "")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), id) {
		t.Fatalf("breach list = %d: %s", listed.Code, listed.Body.String())
	}
	item := call(http.MethodGet, fmt.Sprintf("%s/%s", base, id), "")
	if item.Code != http.StatusOK || !strings.Contains(item.Body.String(), `"status":"resolved"`) {
		t.Fatalf("breach detail = %d: %s", item.Code, item.Body.String())
	}
}
