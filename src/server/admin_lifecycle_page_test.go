package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminLifecycleDeletePageRequiresTypedUsernameAndProtectsAccounts(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "delete-primary", Email: "delete-primary@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateAdmin(ctx, store.Admin{Username: "delete-target", Email: "delete-target@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateAdmin(ctx, store.Admin{Username: "delete-actor", Email: "delete-actor@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	actor, err := app.Store.AdminByUsername(ctx, "delete-actor")
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrf := "delete-admin-session", signedTestCSRF(t, app.Store)
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: actor.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	call := func(username, confirmation string) *httptest.ResponseRecorder {
		form := url.Values{"csrf_token": {csrf}, "confirm": {confirmation}}
		request := negotiatedTestRequest(http.MethodPost, "/server/administration/admins/"+username+"/delete", strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("username", username)
		request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
		response := httptest.NewRecorder()
		app.adminLifecycleDeletePage(response, request)
		return response
	}
	if response := call("delete-target", "wrong-name"); response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "confirmation-required") {
		t.Fatalf("wrong confirmation returned %d: %q", response.Code, response.Header().Get("Location"))
	}
	if _, err := app.Store.AdminByUsername(ctx, "delete-target"); err != nil {
		t.Fatalf("wrong confirmation changed the target account: %v", err)
	}
	if response := call("delete-primary", "delete-primary"); response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "primary-admin") {
		t.Fatalf("primary deletion returned %d: %q", response.Code, response.Header().Get("Location"))
	}
	if _, err := app.Store.AdminByUsername(ctx, "delete-primary"); err != nil {
		t.Fatalf("primary administrator was removed: %v", err)
	}
	if response := call("delete-actor", "delete-actor"); response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "self-management") {
		t.Fatalf("self deletion returned %d: %q", response.Code, response.Header().Get("Location"))
	}
	if response := call("delete-target", "delete-target"); response.Code != http.StatusSeeOther || !strings.Contains(response.Header().Get("Location"), "deleted") {
		t.Fatalf("valid deletion returned %d: %q", response.Code, response.Header().Get("Location"))
	}
	if _, err := app.Store.AdminByUsername(ctx, "delete-target"); err == nil {
		t.Fatal("deleted administrator still exists")
	}
}

func TestAdminLifecycleDeletePageRequiresSessionCSRF(t *testing.T) {
	app := newPreferenceTestApp(t)
	request := negotiatedTestRequest(http.MethodPost, "/server/administration/admins/target/delete", strings.NewReader("confirm=target"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("username", "target")
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	app.adminLifecycleDeletePage(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login?admin=1" {
		t.Fatalf("unauthenticated deletion returned %d: %s", response.Code, response.Body.String())
	}
}

func TestAdminAccountsPageManagesOnlyKnownAdministratorNames(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "manage-primary", Email: "manage-primary@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	for _, admin := range []store.Admin{
		{Username: "manage-target", Email: "manage-target@example.test", PasswordHash: "hash"},
		{Username: "manage-actor", Email: "manage-actor@example.test", PasswordHash: "hash"},
	} {
		if err := app.Store.CreateAdmin(ctx, admin); err != nil {
			t.Fatal(err)
		}
	}
	actor, err := app.Store.AdminByUsername(ctx, "manage-actor")
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrf := "manage-admin-session", signedTestCSRF(t, app.Store)
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: actor.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	request := func(method, body string) *httptest.ResponseRecorder {
		req := negotiatedTestRequest(method, "/server/administration/admins/manage", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
		req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, req)
		return response
	}
	get := negotiatedTestRequest(http.MethodGet, "/server/administration/admins", nil)
	get.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	get.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	page := httptest.NewRecorder()
	app.Handler().ServeHTTP(page, get)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `action="/server/administration/admins/manage"`) || strings.Contains(page.Body.String(), "manage-target") {
		t.Fatalf("administrator management page violated its form or privacy contract: %d %s", page.Code, page.Body.String())
	}
	form := url.Values{"csrf_token": {csrf}, "username": {"manage-target"}, "action": {"disable"}, "reason": {"Administrator access is no longer required"}}
	if response := request(http.MethodPost, form.Encode()); response.Code != http.StatusSeeOther {
		t.Fatalf("disable administrator returned %d: %s", response.Code, response.Body.String())
	}
	target, err := app.Store.AdminByUsername(ctx, "manage-target")
	if err != nil || !target.Disabled {
		t.Fatalf("target admin state after disable = %+v, %v", target, err)
	}
	form.Set("action", "enable")
	if response := request(http.MethodPost, form.Encode()); response.Code != http.StatusSeeOther {
		t.Fatalf("enable administrator returned %d: %s", response.Code, response.Body.String())
	}
	target, err = app.Store.AdminByUsername(ctx, "manage-target")
	if err != nil || target.Disabled {
		t.Fatalf("target admin state after enable = %+v, %v", target, err)
	}
	form.Set("action", "delete")
	form.Set("confirm", "manage-target")
	if response := request(http.MethodPost, form.Encode()); response.Code != http.StatusSeeOther {
		t.Fatalf("delete administrator returned %d: %s", response.Code, response.Body.String())
	}
	if _, err := app.Store.AdminByUsername(ctx, "manage-target"); err == nil {
		t.Fatal("target administrator was not deleted")
	}
}
