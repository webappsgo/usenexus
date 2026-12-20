package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminRestartAPIQueuesGracefulRestart(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := t.Context()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "restart-admin", Email: "restart@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "restart-admin")
	if err != nil {
		t.Fatal(err)
	}
	const token = "adm_restart-test-token"
	if err := app.Store.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: admin.ID, Name: "restart test", TokenHash: service.HashToken(token), TokenPrefix: token[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	signal := make(chan struct{}, 1)
	app.SetRestartSignal(signal)
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/restart", strings.NewReader(`{"confirm":"NO"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unconfirmed restart API returned %d: %s", response.Code, response.Body.String())
	}
	select {
	case <-signal:
		t.Fatal("unconfirmed restart API signaled the runtime")
	default:
	}
	request = negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/restart", strings.NewReader(`{"confirm":"RESTART"}`))
	request.Header.Set("Authorization", "Bearer "+token)
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"restarting":true`) {
		t.Fatalf("restart API returned %d: %s", response.Code, response.Body.String())
	}
	select {
	case <-signal:
	default:
		t.Fatal("restart API did not signal the runtime")
	}
}

func TestAdminRestartPageQueuesRestartWithSessionCSRF(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := t.Context()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "restart-page-admin", Email: "restart-page@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "restart-page-admin")
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrf := "restart-page-session", signedTestCSRF(t, app.Store)
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	signal := make(chan struct{}, 1)
	app.SetRestartSignal(signal)
	request := negotiatedTestRequest(http.MethodPost, "/server/administration/restart", strings.NewReader("csrf_token="+csrf+"&confirm=RESTART"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "/server/administration") {
		t.Fatalf("restart page returned %d: %s", response.Code, response.Body.String())
	}
	select {
	case <-signal:
	default:
		t.Fatal("restart page did not signal the runtime")
	}
}
