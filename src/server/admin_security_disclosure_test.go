package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminSecurityPolicyAPIReadReplaceAndReset(t *testing.T) {
	app := newPreferenceTestApp(t)
	useTestConfigFile(t, app)
	app.operatorToken = "policy-admin-test-token"
	path := "/api/v1/server/administration/security/policy"
	call := func(method, body string, token bool) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(method, path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		if token {
			request.Header.Set("Authorization", "Bearer "+app.operatorToken)
		}
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	decode := func(response *httptest.ResponseRecorder) (map[string]any, error) {
		var payload map[string]any
		err := json.Unmarshal(response.Body.Bytes(), &payload)
		return payload, err
	}

	unauthorized := call(http.MethodGet, "", false)
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET returned %d: %s", unauthorized.Code, unauthorized.Body.String())
	}
	initial := call(http.MethodGet, "", true)
	payload, err := decode(initial)
	if initial.Code != http.StatusOK || err != nil {
		t.Fatalf("initial GET returned %d: %s (%v)", initial.Code, initial.Body.String(), err)
	}
	data := payload["data"].(map[string]any)
	if data["is_default"] != true || !strings.Contains(data["policy"].(string), "## Scope") {
		t.Fatalf("initial policy data = %#v", data)
	}

	updated := call(http.MethodPut, `{"policy":"## Scope\n\nCustom policy."}`, true)
	payload, err = decode(updated)
	if updated.Code != http.StatusOK || err != nil {
		t.Fatalf("PUT returned %d: %s (%v)", updated.Code, updated.Body.String(), err)
	}
	data = payload["data"].(map[string]any)
	if data["policy"] != "## Scope\n\nCustom policy." || data["is_default"] != false {
		t.Fatalf("updated policy data = %#v", data)
	}
	if app.configSnapshot().Web.Security.Policy != "## Scope\n\nCustom policy." {
		t.Fatalf("live config policy = %q", app.configSnapshot().Web.Security.Policy)
	}
	loadedConfig, err := config.Load(app.ConfigPath)
	if err != nil || loadedConfig.Web.Security.Policy != "## Scope\n\nCustom policy." {
		t.Fatalf("saved config policy = %q (error %v)", loadedConfig.Web.Security.Policy, err)
	}

	oversized, _ := json.Marshal(map[string]string{"policy": strings.Repeat("x", 65537)})
	invalid := call(http.MethodPut, string(oversized), true)
	if invalid.Code != http.StatusUnprocessableEntity {
		t.Fatalf("oversized request returned %d: %s", invalid.Code, invalid.Body.String())
	}
	invalidUTF8 := call(http.MethodPut, "{\"policy\":\""+string([]byte{0xff})+"\"}", true)
	if invalidUTF8.Code != http.StatusBadRequest {
		t.Fatalf("invalid UTF-8 request returned %d: %s", invalidUTF8.Code, invalidUTF8.Body.String())
	}

	reset := call(http.MethodDelete, "", true)
	payload, err = decode(reset)
	if reset.Code != http.StatusOK || err != nil {
		t.Fatalf("DELETE returned %d: %s (%v)", reset.Code, reset.Body.String(), err)
	}
	data = payload["data"].(map[string]any)
	if data["is_default"] != true || !strings.Contains(data["policy"].(string), "## Scope") {
		t.Fatalf("reset policy data = %#v", data)
	}
}

func TestAdminSecurityPolicyPageRendersDefaultAndCSRFProtectedReset(t *testing.T) {
	app := newPreferenceTestApp(t)
	useTestConfigFile(t, app)
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "policy-admin", Email: "policy-admin@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(t.Context(), "policy-admin")
	if err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRecorder()
	if err := app.startSession(login, negotiatedTestRequest(http.MethodPost, "/", nil), admin); err != nil {
		t.Fatal(err)
	}
	cookies := login.Result().Cookies()
	csrf := ""
	for _, cookie := range cookies {
		if cookie.Name == "usenexus_csrf" {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("administrator session did not issue a CSRF cookie")
	}
	page := negotiatedTestRequest(http.MethodGet, "/server/administration/security/policy", nil)
	page.Header.Set("Accept", "text/html")
	for _, cookie := range cookies {
		page.AddCookie(cookie)
	}
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), `name="policy"`) || !strings.Contains(pageResponse.Body.String(), "## Scope") || !strings.Contains(pageResponse.Body.String(), `action="/server/administration/security/policy/reset"`) {
		t.Fatalf("policy editor returned %d: %s", pageResponse.Code, pageResponse.Body.String())
	}
	form := url.Values{"csrf_token": {csrf}}
	reset := negotiatedTestRequest(http.MethodPost, "/server/administration/security/policy/reset", strings.NewReader(form.Encode()))
	reset.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range cookies {
		reset.AddCookie(cookie)
	}
	resetResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(resetResponse, reset)
	if resetResponse.Code != http.StatusSeeOther {
		t.Fatalf("CSRF-protected reset returned %d: %s", resetResponse.Code, resetResponse.Body.String())
	}
	stored, err := app.storedSecurityPolicy(t.Context())
	if err != nil || stored != "" {
		t.Fatalf("reset left policy %q (error %v)", stored, err)
	}
	if app.configSnapshot().Web.Security.Policy != "" {
		t.Fatalf("reset left live config policy %q", app.configSnapshot().Web.Security.Policy)
	}
}
