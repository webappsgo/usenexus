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

func TestAdminCountAPIReturnsOnlyAggregateCount(t *testing.T) {
	app := newPreferenceTestApp(t)
	if err := app.Store.CreatePrimaryAdmin(t.Context(), store.Admin{Username: "primary-count", Email: "primary-count@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateAdmin(t.Context(), store.Admin{Username: "secondary-count", Email: "secondary-count@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	app.operatorToken = "adm_test-admin-count-token"
	request := negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/admins/count", nil)
	request.Header.Set("Authorization", "Bearer "+app.operatorToken)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"data":2`) {
		t.Fatalf("administrator count response = %d %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "primary-count") || strings.Contains(response.Body.String(), "secondary-count") {
		t.Fatalf("administrator count response exposed account details: %s", response.Body.String())
	}
}

func TestAdminAccountsPageShowsOnlyCurrentAdminAndAggregateCount(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := t.Context()
	primary := store.Admin{Username: "visible-admin", Email: "visible@example.test", PasswordHash: "hash"}
	if err := app.Store.CreatePrimaryAdmin(ctx, primary); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateAdmin(ctx, store.Admin{Username: "private-admin", Email: "private@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	primary, err := app.Store.AdminByUsername(ctx, primary.Username)
	if err != nil {
		t.Fatal(err)
	}
	const sessionToken = "admin-accounts-page-session"
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: primary.ID, CSRFHash: service.HashToken("csrf"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	request := negotiatedTestRequest(http.MethodGet, "/server/administration/admins", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	body := response.Body.String()
	for _, expected := range []string{"Your account", "visible-admin", "visible@example.test", "Total administrators: <strong>2</strong>", "/server/administration/admins/invite"} {
		if response.Code != http.StatusOK || !strings.Contains(body, expected) {
			t.Errorf("admin accounts page missing %q (status %d)", expected, response.Code)
		}
	}
	if strings.Contains(body, "private-admin") || strings.Contains(body, "private@example.test") {
		t.Fatal("admin accounts page disclosed another administrator")
	}
}
