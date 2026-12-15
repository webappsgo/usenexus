package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUsernameReminderPageAndAPIUseGenericResponses(t *testing.T) {
	app := newPreferenceTestApp(t)
	page := httptest.NewRecorder()
	app.Handler().ServeHTTP(page, negotiatedTestRequest(http.MethodGet, "/server/auth/username/forgot", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="email"`) || !strings.Contains(page.Body.String(), `method="post"`) {
		t.Fatalf("username reminder page = %d: %s", page.Code, page.Body.String())
	}
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/username/forgot", strings.NewReader(`{"email":"nobody@example.test"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), "If a verified account matches this email") || strings.Contains(response.Body.String(), "nobody@example.test") {
		t.Fatalf("username reminder API = %d: %s", response.Code, response.Body.String())
	}
}
