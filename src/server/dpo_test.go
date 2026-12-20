package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDPOPageAndAPIUseConfiguredContactFallbacks(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.Config.Server.Contact.DPO.Name = "Privacy Office"
	app.Config.Server.Contact.General.Email = "privacy@example.test"

	apiRequest := negotiatedTestRequest(http.MethodGet, "/api/v1/server/dpo", nil)
	apiResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || !strings.Contains(apiResponse.Body.String(), `"name":"Privacy Office"`) || !strings.Contains(apiResponse.Body.String(), `"email":"privacy@example.test"`) || !strings.Contains(apiResponse.Body.String(), `"privacy_url":"http://example.com/server/privacy"`) {
		t.Fatalf("DPO API response = %d %s", apiResponse.Code, apiResponse.Body.String())
	}

	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, negotiatedTestRequest(http.MethodGet, "/server/dpo", nil))
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "Privacy Office") || !strings.Contains(pageResponse.Body.String(), `href="mailto:privacy@example.test"`) || !strings.Contains(pageResponse.Body.String(), `href="/server/privacy"`) {
		t.Fatalf("DPO page response = %d %s", pageResponse.Code, pageResponse.Body.String())
	}

	app.Config.Server.Contact.General.Email = ""
	apiResponse = httptest.NewRecorder()
	app.Handler().ServeHTTP(apiResponse, negotiatedTestRequest(http.MethodGet, "/api/v1/server/dpo", nil))
	if apiResponse.Code != http.StatusOK || !strings.Contains(apiResponse.Body.String(), `"email":""`) {
		t.Fatalf("empty DPO contact response = %d %s", apiResponse.Code, apiResponse.Body.String())
	}
	pageResponse = httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, negotiatedTestRequest(http.MethodGet, "/server/dpo", nil))
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), `href="/server/security"`) || strings.Contains(pageResponse.Body.String(), "mailto:") {
		t.Fatalf("empty DPO page response = %d %s", pageResponse.Code, pageResponse.Body.String())
	}

	t.Setenv("DOMAIN", "")
	t.Setenv("HOSTNAME", "")
	apiResponse = httptest.NewRecorder()
	app.Handler().ServeHTTP(apiResponse, negotiatedTestRequest(http.MethodGet, "/api/v1/server/dpo", nil))
	if apiResponse.Code != http.StatusOK || !strings.Contains(apiResponse.Body.String(), `"privacy_url":null`) {
		t.Fatalf("DPO API unresolved privacy URL = %d %s, want null", apiResponse.Code, apiResponse.Body.String())
	}
}
