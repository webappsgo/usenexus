package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAccountLockoutProtectsLoginAndAdminCanUnlock(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	passwordHash, err := service.HashPassword("CorrectHorseBattery9")
	if err != nil {
		t.Fatal(err)
	}
	user := store.User{Username: "locked-reader", Email: "locked-reader@example.test", PasswordHash: passwordHash, Verified: true}
	if err := database.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	user, err = database.UserByUsername(ctx, user.Username)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.OperatorToken = "adm_account-lockout-token"
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	login := func(remote, password string) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(`{"identifier":"locked-reader","password":"`+password+`"}`))
		request.RemoteAddr = remote
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	for attempt := 1; attempt <= cfg.Server.Security.AccountLockout.SoftLockAttempts; attempt++ {
		response := login("203.0.113."+string(rune('0'+attempt))+":1234", "incorrect-password")
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("failed login %d status = %d: %s", attempt, response.Code, response.Body.String())
		}
	}
	blocked := login("203.0.113.20:1234", "CorrectHorseBattery9")
	if blocked.Code != http.StatusTooManyRequests || blocked.Header().Get("Retry-After") == "" {
		t.Fatalf("locked account login status = %d, Retry-After=%q: %s", blocked.Code, blocked.Header().Get("Retry-After"), blocked.Body.String())
	}
	list := negotiatedTestRequest(http.MethodGet, "/api/v1/server/administration/security/locked-accounts", nil)
	list.Header.Set("Authorization", "Bearer "+cfg.Server.OperatorToken)
	listed := httptest.NewRecorder()
	app.Handler().ServeHTTP(listed, list)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), user.ID) {
		t.Fatalf("locked accounts GET status = %d: %s", listed.Code, listed.Body.String())
	}
	unlock := negotiatedTestRequest(http.MethodDelete, "/api/v1/server/administration/security/locked-accounts/user/"+user.ID, nil)
	unlock.Header.Set("Authorization", "Bearer "+cfg.Server.OperatorToken)
	unlocked := httptest.NewRecorder()
	app.Handler().ServeHTTP(unlocked, unlock)
	if unlocked.Code != http.StatusOK {
		t.Fatalf("locked account DELETE status = %d: %s", unlocked.Code, unlocked.Body.String())
	}
	accepted := login("203.0.113.21:1234", "CorrectHorseBattery9")
	if accepted.Code != http.StatusOK {
		t.Fatalf("login after unlock status = %d: %s", accepted.Code, accepted.Body.String())
	}
}

func TestAccountLockoutAdminPageRendersWithoutJavaScript(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	admin := store.Admin{Username: "lock-admin", Email: "lock-admin@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	const sessionToken, csrfToken = "lock-admin-session", "lock-admin-csrf"
	if err := database.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.AdminPath = "administration"
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.ConfigPath = filepath.Join(t.TempDir(), "server.yml")
	pagePath := "/server/administration/security/locked-accounts"
	get := negotiatedTestRequest(http.MethodGet, pagePath, nil)
	get.AddCookie(&http.Cookie{Name: app.adminSessionCookieName(), Value: sessionToken})
	get.AddCookie(&http.Cookie{Name: "usenexus_csrf", Value: csrfToken})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, get)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<script") || !strings.Contains(response.Body.String(), "Review account lockout settings") {
		t.Fatalf("locked accounts page status=%d: %s", response.Code, response.Body.String())
	}
}

func TestInvalidSecondFactorCountsTowardAccountLockout(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	key := make([]byte, 32)
	ciphertext, err := service.EncryptSecret(key, []byte("JBSWY3DPEHPK3PXP"))
	if err != nil {
		t.Fatal(err)
	}
	admin := store.Admin{Username: "mfa-lock-admin", Email: "mfa-lock@example.test", PasswordHash: "unused", TOTPSecret: ciphertext}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	partialToken := "partial-mfa-lock-session"
	if err := database.CreatePartialSession(ctx, service.HashToken(partialToken), store.PartialSession{AccountType: "admin", AccountID: admin.ID, ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.Security.AccountLockout.SoftLockAttempts = 1
	cfg.Server.Security.AccountLockout.HardLockAttempts = 2
	cfg.Server.Security.AccountLockout.PermanentLockAttempts = 3
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", key)
	request := func(code string) *httptest.ResponseRecorder {
		req := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/2fa", strings.NewReader(`{"partial_token":"`+partialToken+`","code":"`+code+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.80:1234"
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, req)
		return response
	}
	if response := request("000000"); response.Code != http.StatusUnauthorized {
		t.Fatalf("invalid second factor status = %d: %s", response.Code, response.Body.String())
	}
	lock, active, err := database.AccountLoginLock(ctx, "admin", admin.ID, time.Now().UTC())
	if err != nil || !active || lock.Permanent {
		t.Fatalf("invalid second factor did not create a temporary account lock: active=%v lock=%+v err=%v", active, lock, err)
	}
	if response := request("123456"); response.Code != http.StatusUnauthorized {
		t.Fatalf("locked second factor status = %d: %s", response.Code, response.Body.String())
	}
}
