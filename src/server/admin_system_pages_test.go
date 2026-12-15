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

func TestAdminNetworkAndMaintenancePagesRequireSessionAndRenderWithoutJavaScript(t *testing.T) {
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
	admin := store.Admin{Username: "systems-admin", Email: "systems-admin@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	sessionToken := "systems-admin-session"
	if err := database.CreateSession(ctx, store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken("systems-csrf"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	for _, test := range []struct {
		path string
		want []string
	}{
		{path: "/server/administration/network", want: []string{"Network", "Listener configuration", "[::]:80", "NNTP over TLS port", "/network/tor", "/network/blocklists"}},
		{path: "/server/administration/maintenance", want: []string{"Maintenance", "Service state", "Recovery guidance", "read-only"}},
	} {
		unauthenticated := httptest.NewRecorder()
		app.Handler().ServeHTTP(unauthenticated, negotiatedTestRequest(http.MethodGet, test.path, nil))
		if unauthenticated.Code != http.StatusSeeOther || unauthenticated.Header().Get("Location") != "/server/auth/login?admin=1" {
			t.Errorf("unauthenticated %s response = %d, Location %q", test.path, unauthenticated.Code, unauthenticated.Header().Get("Location"))
			continue
		}
		request := negotiatedTestRequest(http.MethodGet, test.path, nil)
		request.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		body := response.Body.String()
		for _, expected := range test.want {
			if response.Code != http.StatusOK || !strings.Contains(body, expected) {
				t.Errorf("%s missing %q (status %d): %s", test.path, expected, response.Code, body)
			}
		}
		if strings.Contains(body, "<script") {
			t.Errorf("%s requires JavaScript", test.path)
		}
	}
}
