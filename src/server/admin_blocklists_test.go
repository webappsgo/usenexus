package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminBlocklistSourceForms(t *testing.T) {
	app := newPreferenceTestApp(t)
	admin := store.Admin{Username: "blocklist-form-admin", Email: "blocklist-form-admin@example.test", PasswordHash: "unused"}
	if err := app.Store.CreateAdmin(t.Context(), admin); err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.AdminByUsername(t.Context(), admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	app.ConfigPath = configPath
	sessionToken, csrf := "blocklist-form-session", signedTestCSRF(t, app.Store)
	if err := app.Store.CreateSession(t.Context(), store.Session{TokenHash: service.HashToken(sessionToken), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	request := func(path string, values url.Values) *httptest.ResponseRecorder {
		req := negotiatedTestRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: "admin_session", Value: sessionToken})
		req.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, req)
		return response
	}
	base := "/server/administration/network/blocklists"
	added := request(base+"/sources", url.Values{"csrf_token": {csrf}, "id": {"test_source"}, "type": {"ip"}, "url": {"https://example.test/list"}, "format": {"cidr"}})
	if added.Code != http.StatusSeeOther {
		t.Fatalf("adding source returned %d: %s", added.Code, added.Body.String())
	}
	updated := request(base+"/sources/test_source", url.Values{"csrf_token": {csrf}, "url": {"https://example.test/new"}, "format": {"plain"}, "enabled": {"1"}})
	if updated.Code != http.StatusSeeOther {
		t.Fatalf("updating source returned %d: %s", updated.Code, updated.Body.String())
	}
	badRemove := request(base+"/sources/test_source/remove", url.Values{"csrf_token": {csrf}, "confirm": {"wrong"}})
	if badRemove.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unconfirmed removal returned %d", badRemove.Code)
	}
	removed := request(base+"/sources/test_source/remove", url.Values{"csrf_token": {csrf}, "confirm": {"test_source"}})
	if removed.Code != http.StatusSeeOther {
		t.Fatalf("removing source returned %d: %s", removed.Code, removed.Body.String())
	}
}
