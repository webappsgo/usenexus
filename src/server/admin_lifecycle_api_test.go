package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminLifecycleAPIDisablesEnablesAndDeletesKnownAdmins(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := t.Context()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "lifecycle-primary", Email: "lifecycle-primary@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateAdmin(ctx, store.Admin{Username: "lifecycle-secondary", Email: "lifecycle-secondary@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	primary, err := app.Store.AdminByUsername(ctx, "lifecycle-primary")
	if err != nil {
		t.Fatal(err)
	}
	secondary, err := app.Store.AdminByUsername(ctx, "lifecycle-secondary")
	if err != nil {
		t.Fatal(err)
	}
	const sessionToken, csrf, apiToken = "lifecycle-admin-session", "lifecycle-admin-csrf", "adm_lifecycle-secondary-token"
	now := time.Now().UTC()
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: primary.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: now.Add(time.Hour), LastActive: now}); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: secondary.ID, Name: "secondary token", TokenHash: service.HashToken(apiToken), TokenPrefix: apiToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken("secondary-session"), AdminID: secondary.ID, CSRFHash: service.HashToken("secondary-csrf"), ExpiresAt: now.Add(time.Hour), LastActive: now}); err != nil {
		t.Fatal(err)
	}
	call := func(method, suffix, body string) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(method, "/api/v1/server/administration/admins/lifecycle-secondary"+suffix, strings.NewReader(body))
		request.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
		request.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrf})
		request.Header.Set("X-CSRF-Token", csrf)
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	if response := call(http.MethodPost, "/disable", `{"reason":"Compromised administrator account"}`); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"disabled"`) || !strings.Contains(response.Body.String(), `"changed":true`) || !strings.Contains(response.Body.String(), `"active_sessions_revoked":1`) {
		t.Fatalf("disable returned %d: %s", response.Code, response.Body.String())
	}
	secondary, err = app.Store.AdminByUsername(ctx, secondary.Username)
	if err != nil || !secondary.Disabled {
		t.Fatalf("disabled administrator = %+v, %v", secondary, err)
	}
	if tokens, err := app.Store.ListAdminAPITokensForAdmin(ctx, secondary.ID); err != nil || len(tokens) != 0 {
		t.Fatalf("disabled administrator tokens = %d, %v", len(tokens), err)
	}
	if response := call(http.MethodPost, "/disable", `{"reason":"Compromised administrator account"}`); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"changed":false`) {
		t.Fatalf("idempotent disable returned %d: %s", response.Code, response.Body.String())
	}
	if response := call(http.MethodPost, "/enable", `{"reason":"Investigation is complete"}`); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"active"`) {
		t.Fatalf("enable returned %d: %s", response.Code, response.Body.String())
	}
	if response := call(http.MethodPost, "/enable", `{"reason":"Investigation is complete"}`); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"changed":false`) {
		t.Fatalf("idempotent enable returned %d: %s", response.Code, response.Body.String())
	}
	secondary, err = app.Store.AdminByUsername(ctx, secondary.Username)
	if err != nil || secondary.Disabled {
		t.Fatalf("enabled administrator = %+v, %v", secondary, err)
	}
	if response := call(http.MethodDelete, "", ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"deleted"`) {
		t.Fatalf("delete returned %d: %s", response.Code, response.Body.String())
	}
	if _, err := app.Store.AdminByUsername(ctx, "lifecycle-secondary"); err == nil {
		t.Fatal("deleted administrator still exists")
	}
	if err := app.Store.DeleteAdmin(ctx, primary.ID); !errors.Is(err, store.ErrPrimaryAdmin) {
		t.Fatalf("primary administrator deletion error = %v", err)
	}
}

func TestAdminLifecycleAPIValidatesReasonAndStoreProtectsFinalAdmin(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := t.Context()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "only-admin", Email: "only@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateAdmin(ctx, store.Admin{Username: "target-admin", Email: "target@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(ctx, "only-admin")
	if err != nil {
		t.Fatal(err)
	}
	const token, csrf = "only-admin-session", "only-admin-csrf"
	now := time.Now().UTC()
	if err := app.Store.CreateSession(ctx, store.Session{TokenHash: service.HashToken(token), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: now.Add(time.Hour), LastActive: now}); err != nil {
		t.Fatal(err)
	}
	call := func(body string) *httptest.ResponseRecorder {
		req := negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/admins/target-admin/disable", strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: token})
		req.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrf})
		req.Header.Set("X-CSRF-Token", csrf)
		res := httptest.NewRecorder()
		app.Handler().ServeHTTP(res, req)
		return res
	}
	if res := call(`{"reason":"short"}`); res.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid reason status = %d: %s", res.Code, res.Body.String())
	}
	if res := call(`{"reason":"Policy violation confirmed"}`); res.Code != http.StatusOK {
		t.Fatalf("disable target status = %d: %s", res.Code, res.Body.String())
	}
	if _, _, err := app.Store.SetAdminDisabled(ctx, admin.ID, true); !errors.Is(err, store.ErrLastActiveAdmin) {
		t.Fatalf("final administrator disable error = %v", err)
	}
}

func TestAdminDisableCleanupFailureIsExplicitAndRetryable(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := t.Context()
	if err := app.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: "cleanup-primary", Email: "cleanup-primary@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.CreateAdmin(ctx, store.Admin{Username: "cleanup-target", Email: "cleanup-target@example.test", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	primary, err := app.Store.AdminByUsername(ctx, "cleanup-primary")
	if err != nil {
		t.Fatal(err)
	}
	target, err := app.Store.AdminByUsername(ctx, "cleanup-target")
	if err != nil {
		t.Fatal(err)
	}
	const actorToken, actorCSRF, targetToken = "cleanup-actor-session", "cleanup-actor-csrf", "cleanup-target-session"
	now := time.Now().UTC()
	for _, session := range []store.Session{
		{TokenHash: service.HashToken(actorToken), AdminID: primary.ID, CSRFHash: service.HashToken(actorCSRF), ExpiresAt: now.Add(time.Hour), LastActive: now},
		{TokenHash: service.HashToken(targetToken), AdminID: target.ID, CSRFHash: service.HashToken("target-csrf"), ExpiresAt: now.Add(time.Hour), LastActive: now},
	} {
		if err := app.Store.CreateSession(ctx, session); err != nil {
			t.Fatal(err)
		}
	}
	const bearer = "adm_cleanup-target-bearer"
	if err := app.Store.CreateAdminAPIToken(ctx, store.AdminAPIToken{AdminID: target.ID, Name: "cleanup token", TokenHash: service.HashToken(bearer), TokenPrefix: bearer[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `CREATE TRIGGER fail_admin_session_delete BEFORE DELETE ON admin_sessions BEGIN SELECT RAISE(ABORT, 'injected failure'); END`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	call := func() *httptest.ResponseRecorder {
		req := negotiatedTestRequest(http.MethodPost, "/api/v1/server/administration/admins/cleanup-target/disable", strings.NewReader(`{"reason":"Credential compromise confirmed"}`))
		req.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: actorToken})
		req.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: actorCSRF})
		req.Header.Set("X-CSRF-Token", actorCSRF)
		res := httptest.NewRecorder()
		app.Handler().ServeHTTP(res, req)
		return res
	}
	first := call()
	if first.Code != http.StatusServiceUnavailable || !strings.Contains(first.Body.String(), `"cleanup_pending":true`) || !strings.Contains(first.Body.String(), `"status":"disabled"`) {
		t.Fatalf("cleanup failure returned %d: %s", first.Code, first.Body.String())
	}
	target, err = app.Store.AdminByUsername(ctx, target.Username)
	if err != nil || !target.Disabled {
		t.Fatalf("target disabled state = %+v, %v", target, err)
	}
	if tokens, err := app.Store.ListAdminAPITokensForAdmin(ctx, target.ID); err != nil || len(tokens) != 0 {
		t.Fatalf("target tokens after partial disable = %d, %v", len(tokens), err)
	}
	if err := app.Store.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `DROP TRIGGER fail_admin_session_delete`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	second := call()
	if second.Code != http.StatusOK || !strings.Contains(second.Body.String(), `"changed":false`) || !strings.Contains(second.Body.String(), `"active_sessions_revoked":1`) {
		t.Fatalf("cleanup retry returned %d: %s", second.Code, second.Body.String())
	}
}
