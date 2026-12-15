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

func TestAdminServerInfoPageRequiresSessionAndRendersEnvironment(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	admin := store.Admin{Username: "info-admin", Email: "info-admin@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	sessionToken := "info-admin-session"
	if err := database.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken("info-csrf"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.SetBuildMetadata("1.2.3", "abc1234", "2026-11-26T00:00:00Z")

	request := negotiatedTestRequest(http.MethodGet, "/server/administration/info", nil)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/login?admin=1" {
		t.Fatalf("unauthenticated info page response = %d, Location %q", response.Code, response.Header().Get("Location"))
	}

	request = negotiatedTestRequest(http.MethodGet, "/server/administration/info", nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
	response = httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	body := response.Body.String()
	for _, expected := range []string{"<!doctype html>", "Server information", "1.2.3", "abc1234", "go1.", "sqlite", "info-admin"} {
		if response.Code != http.StatusOK || !strings.Contains(body, expected) {
			t.Fatalf("authenticated info page missing %q (status %d): %s", expected, response.Code, body)
		}
	}
	if strings.Contains(body, "<script") {
		t.Fatal("server information page requires JavaScript")
	}
}
