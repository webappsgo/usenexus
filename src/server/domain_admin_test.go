package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestCustomDomainAdminPagesAndAPIActions(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "domain-admin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, store.User{Username: "admin-domain-owner", Email: "owner@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	owner, err := database.UserByUsername(ctx, "admin-domain-owner")
	if err != nil {
		t.Fatal(err)
	}
	first, err := database.CreateCustomDomain(ctx, store.CustomDomain{OwnerType: "user", OwnerID: owner.ID, Domain: "first.example.org", VerificationToken: "verify-first"}, "user", owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.RecordCustomDomainCheck(ctx, first.ID, true); err != nil {
		t.Fatal(err)
	}
	pageDomain, err := database.CreateCustomDomain(ctx, store.CustomDomain{OwnerType: "user", OwnerID: owner.ID, Domain: "page-delete.example.org", VerificationToken: "verify-page-delete"}, "user", owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateAdmin(ctx, store.Admin{Username: "domain-admin", Email: "admin@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(ctx, "domain-admin")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.HTTPSPort = 0
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	session := httptest.NewRecorder()
	if err := app.startSession(session, negotiatedTestRequest(http.MethodPost, "/", nil), admin); err != nil {
		t.Fatal(err)
	}
	var sessionCookie, csrfCookie *http.Cookie
	for _, cookie := range session.Result().Cookies() {
		if cookie.Name == "admin_session" {
			sessionCookie = cookie
		}
		if cookie.Name == csrfCookieName {
			csrfCookie = cookie
		}
	}
	if sessionCookie == nil || csrfCookie == nil {
		t.Fatal("administrator session cookies were not created")
	}
	call := func(method, path, body string, form bool) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(method, path, strings.NewReader(body))
		request.AddCookie(sessionCookie)
		request.AddCookie(csrfCookie)
		if form {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if method != http.MethodGet && !form {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("X-CSRF-Token", csrfCookie.Value)
		}
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	base := "/server/administration/domains"
	if response := call(http.MethodGet, base, "", false); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), first.Domain) {
		t.Fatalf("admin domain list status=%d body=%s", response.Code, response.Body.String())
	}
	if response := call(http.MethodGet, base+"/"+first.Domain, "", false); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Audit log") {
		t.Fatalf("admin domain detail status=%d body=%s", response.Code, response.Body.String())
	}
	if response := call(http.MethodGet, base+"/"+pageDomain.Domain, "", false); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Type page-delete.example.org to confirm deletion") {
		t.Fatalf("admin domain delete form status=%d body=%s", response.Code, response.Body.String())
	}
	deletePath := base + "/" + pageDomain.Domain + "/delete"
	if response := call(http.MethodPost, deletePath, url.Values{"csrf_token": {csrfCookie.Value}}.Encode(), true); response.Code != http.StatusBadRequest {
		t.Fatalf("admin domain delete without typed confirmation status=%d body=%s", response.Code, response.Body.String())
	}
	if response := call(http.MethodPost, deletePath+"?confirm="+url.QueryEscape(pageDomain.Domain), url.Values{"csrf_token": {csrfCookie.Value}}.Encode(), true); response.Code != http.StatusBadRequest {
		t.Fatalf("admin domain delete with confirmation only in query status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := database.CustomDomainByID(ctx, pageDomain.ID); err != nil {
		t.Fatalf("domain was deleted without typed confirmation: %v", err)
	}
	if response := call(http.MethodPost, deletePath, url.Values{"csrf_token": {csrfCookie.Value}, "confirm": {pageDomain.Domain}}.Encode(), true); response.Code != http.StatusSeeOther {
		t.Fatalf("admin domain delete with typed confirmation status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := database.CustomDomainByID(ctx, pageDomain.ID); err == nil {
		t.Fatal("domain remains after typed confirmation")
	}
	form := url.Values{"csrf_token": {csrfCookie.Value}, "reason": {"security"}}
	if response := call(http.MethodPost, base+"/"+first.Domain+"/suspend", form.Encode(), true); response.Code != http.StatusSeeOther {
		t.Fatalf("admin domain suspend status=%d body=%s", response.Code, response.Body.String())
	}
	updated, err := database.CustomDomainByID(ctx, first.ID)
	if err != nil || updated.Status != "suspended" || updated.SuspendedReason != "security" {
		t.Fatalf("suspended domain = %+v, %v", updated, err)
	}
	if response := call(http.MethodPost, base+"/"+first.Domain+"/unsuspend", url.Values{"csrf_token": {csrfCookie.Value}}.Encode(), true); response.Code != http.StatusSeeOther {
		t.Fatalf("admin domain unsuspend status=%d body=%s", response.Code, response.Body.String())
	}
	apiBase := "/api/v1/server/administration/domains"
	if response := call(http.MethodGet, apiBase, "", false); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), first.Domain) {
		t.Fatalf("admin domain API list status=%d body=%s", response.Code, response.Body.String())
	}
	if response := call(http.MethodGet, apiBase+"/"+first.Domain, "", false); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "verified") {
		t.Fatalf("admin domain API detail status=%d body=%s", response.Code, response.Body.String())
	}
	if response := call(http.MethodPost, apiBase+"/"+first.Domain+"/suspend", `{"reason":"abuse"}`, false); response.Code != http.StatusOK {
		t.Fatalf("admin domain API suspend status=%d body=%s", response.Code, response.Body.String())
	}
	apiRequest := negotiatedTestRequest(http.MethodPost, apiBase+"/"+first.Domain+"/unsuspend", strings.NewReader(`{}`))
	apiRequest.Header.Set("Content-Type", "application/json")
	apiRequest.AddCookie(sessionCookie)
	apiResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK {
		t.Fatalf("admin domain API unsuspend without CSRF status=%d body=%s", apiResponse.Code, apiResponse.Body.String())
	}
	if response := call(http.MethodDelete, apiBase+"/"+first.Domain, "", false); response.Code != http.StatusOK {
		t.Fatalf("admin domain API delete status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := database.CustomDomainByID(ctx, first.ID); err == nil {
		t.Fatal("force-deleted domain still exists")
	}
	var retained int
	if err := database.Read(ctx, store.UsersOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, `SELECT COUNT(*) FROM custom_domain_audit WHERE domain_name = ?`, first.Domain).Scan(&retained)
	}); err != nil || retained < 5 {
		t.Fatalf("domain audit history count=%d error=%v", retained, err)
	}
}

func TestCustomDomainAdminAPIAuthorizationAndValidation(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "domain-admin-auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	endpoint := "/api/v1/server/administration/domains/example.org"
	request := negotiatedTestRequest(http.MethodGet, endpoint, nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated domain admin API status=%d", response.Code)
	}
}
