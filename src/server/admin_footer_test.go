package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func useTestConfigFile(t *testing.T, app *App) {
	t.Helper()
	path, err := config.EnsureFile(filepath.Join(t.TempDir(), "config"))
	if err != nil {
		t.Fatal(err)
	}
	app.ConfigPath = path
}

func TestAdminFooterAPIStoresAndSanitizesContent(t *testing.T) {
	app := newPreferenceTestApp(t)
	useTestConfigFile(t, app)
	app.operatorToken = "adm_footer-test-token"
	call := func(method, body string) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(method, "/api/v1/server/administration/footer", strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+app.operatorToken)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	updated := call(http.MethodPatch, `{"html":"<p>Service notice <strong>here</strong><script>alert(1)</script></p>"}`)
	if updated.Code != http.StatusOK {
		t.Fatalf("footer update returned %d: %s", updated.Code, updated.Body.String())
	}
	var payload struct {
		HTML    string `json:"html"`
		Preview string `json:"preview"`
	}
	if err := json.Unmarshal(updated.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.HTML != "<p>Service notice <strong>here</strong><script>alert(1)</script></p>" || !strings.Contains(payload.Preview, "<strong>here</strong>") || strings.Contains(payload.Preview, "<script") || strings.Contains(payload.Preview, "alert(1)") {
		t.Fatalf("footer content/preview = %q / %q", payload.HTML, payload.Preview)
	}
	if got := app.configSnapshot().Server.Branding.Content.Footer.Body["default"]; got != payload.HTML {
		t.Fatalf("stored footer = %q, want %q", got, payload.HTML)
	}
	read := call(http.MethodGet, "")
	var readPayload struct {
		HTML    string `json:"html"`
		Preview string `json:"preview"`
	}
	if read.Code != http.StatusOK || json.Unmarshal(read.Body.Bytes(), &readPayload) != nil || readPayload.HTML != payload.HTML || strings.Contains(readPayload.Preview, "<script") || strings.Contains(readPayload.Preview, "alert(1)") {
		t.Fatalf("footer GET returned %d: %s", read.Code, read.Body.String())
	}
	for _, body := range []string{`{"html":17}`, `{"html":null}`, `{"html":[]}`} {
		if response := call(http.MethodPatch, body); response.Code != http.StatusUnprocessableEntity {
			t.Errorf("non-string footer %s returned %d: %s", body, response.Code, response.Body.String())
		}
	}
	if response := call(http.MethodPatch, `{"html":""}`); response.Code != http.StatusOK {
		t.Fatalf("footer reset returned %d: %s", response.Code, response.Body.String())
	}
	if got := app.configSnapshot().Server.Branding.Content.Footer; len(got.Body) != 0 || got.Format != "" {
		t.Fatalf("empty footer did not reset to defaults: %+v", got)
	}
}

func TestAdminFooterPageIsCSRFProtectedAndWorksWithoutJavaScript(t *testing.T) {
	app := newPreferenceTestApp(t)
	useTestConfigFile(t, app)
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "footer-admin", Email: "footer-admin@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(t.Context(), "footer-admin")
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
	page := negotiatedTestRequest(http.MethodGet, "/server/administration/footer", nil)
	page.Header.Set("Accept", "text/html")
	for _, cookie := range cookies {
		page.AddCookie(cookie)
	}
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), `method="post" action="/server/administration/footer"`) || !strings.Contains(pageResponse.Body.String(), `name="csrf_token"`) || !strings.Contains(pageResponse.Body.String(), "Sanitized HTML") || !strings.Contains(pageResponse.Body.String(), "Rendered preview") {
		t.Fatalf("footer page returned %d: %s", pageResponse.Code, pageResponse.Body.String())
	}
	form := url.Values{"csrf_token": {csrf}, "html": {"<p>Custom footer</p>"}}
	request := negotiatedTestRequest(http.MethodPost, "/server/administration/footer", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("footer form update returned %d: %s", response.Code, response.Body.String())
	}
	if got := app.configSnapshot().Server.Branding.Content.Footer.Body["default"]; got != "<p>Custom footer</p>" {
		t.Fatalf("footer form stored %q", got)
	}
	unauthorized := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthorized, negotiatedTestRequest(http.MethodPost, "/server/administration/footer", strings.NewReader(form.Encode())))
	if unauthorized.Code != http.StatusSeeOther {
		t.Fatalf("unauthenticated footer form returned %d", unauthorized.Code)
	}
}
