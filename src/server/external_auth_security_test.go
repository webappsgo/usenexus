package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestOIDCCallbackRequiresInitiatingBrowserCookie(t *testing.T) {
	app := newPreferenceTestApp(t)
	state := "state-value-for-test"
	key := service.HashToken(state)
	app.externalAuthMu.Lock()
	app.oidcAuthPending[key] = oidcAuthTransaction{Provider: "test", State: state, Expires: time.Now().Add(time.Minute)}
	app.externalAuthMu.Unlock()
	r := httptest.NewRequest("GET", "/server/auth/oidc/test/callback?state="+url.QueryEscape(state), nil)
	w := httptest.NewRecorder()
	app.oidcCallback(w, r, config.OIDCProvider{Name: "test"})
	if w.Code != 400 {
		t.Fatalf("callback without initiating browser cookie returned %d", w.Code)
	}
	app.externalAuthMu.Lock()
	_, pending := app.oidcAuthPending[key]
	app.externalAuthMu.Unlock()
	if !pending {
		t.Fatal("cross-browser callback consumed the pending OIDC transaction")
	}
}

func TestExternalLoginUsesSharedAdminMFAChallenge(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "external-admin", Email: "admin@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "external-admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.EnableAdminTOTP(ctx, admin.ID, []byte("encrypted-secret"), nil); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	requiresMFA, err := app.startExternalAccountSession(w, r, "admin", admin.ID)
	if err != nil || !requiresMFA {
		t.Fatalf("external login did not require MFA: required=%v err=%v", requiresMFA, err)
	}
	var partial *http.Cookie
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == partialSessionCookie {
			partial = cookie
		}
		if cookie.Name == "admin_session" {
			t.Fatal("external login issued a full admin session before MFA")
		}
	}
	if partial == nil {
		t.Fatal("external login did not issue the shared partial session")
	}
	session, err := app.Store.PartialSessionByHash(ctx, service.HashToken(partial.Value))
	if err != nil || session.AccountType != "admin" || session.AccountID != admin.ID {
		t.Fatalf("partial session did not identify the admin account: %#v, %v", session, err)
	}
}

func TestTestingMissingExternalAuthProviderReturnsNotFound(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "provider-test-admin", Email: "provider-test@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "provider-test-admin")
	if err != nil {
		t.Fatal(err)
	}
	const token = "adm_provider-test-global-token"
	if err := app.Store.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: admin.ID, Name: "provider test", TokenHash: service.HashToken(token), TokenPrefix: token[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/security/auth/saml/providers/missing-provider/test", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("missing provider test returned %d: %s; want 404", response.Code, response.Body.String())
	}
}

func TestExternalAdminGroupRevocationIsAppliedAtLogin(t *testing.T) {
	if externalAdminGroupAllowed([]string{"developers"}, []string{"administrators"}) {
		t.Fatal("linked admin remained authorized after leaving the configured admin group")
	}
	if !externalAdminGroupAllowed([]string{"administrators"}, []string{"administrators"}) {
		t.Fatal("current configured admin group membership was rejected")
	}
}

func TestOIDCIdentityMapsEmailVerificationClaim(t *testing.T) {
	identity := mapOIDCIdentity(config.OIDCProvider{}, "subject", map[string]any{
		"email": "person@example.test", "email_verified": true,
	})
	if !identity.EmailVerified {
		t.Fatal("verified OIDC email claim was not preserved")
	}
	identity = mapOIDCIdentity(config.OIDCProvider{}, "subject", map[string]any{"email": "person@example.test"})
	if identity.EmailVerified {
		t.Fatal("missing OIDC email verification claim was treated as verified")
	}
}
