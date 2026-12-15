package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestExternalLDAPAPIListsEnabledProvidersAndRejectsInvalidLogin(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Auth.LDAP.Enabled = true
	cfg.Server.Auth.LDAP.Providers = []config.LDAPProvider{
		{Name: "corp", DisplayName: "Corporate Directory", Enabled: true},
		{Name: "disabled", DisplayName: "Disabled Directory", Enabled: false},
	}
	database, err := store.Open(t.Context(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))

	list := httptest.NewRecorder()
	app.Handler().ServeHTTP(list, negotiatedTestRequest(http.MethodGet, "/api/v1/server/auth/ldap", nil))
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), `"id":"corp"`) || strings.Contains(list.Body.String(), `"id":"disabled"`) {
		t.Fatalf("LDAP provider list returned %d: %s", list.Code, list.Body.String())
	}

	invalid := httptest.NewRecorder()
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/server/auth/ldap/corp", strings.NewReader(`{"username":"","password":""}`))
	request.Header.Set("Content-Type", "application/json")
	app.Handler().ServeHTTP(invalid, request)
	if invalid.Code != http.StatusUnauthorized || !strings.Contains(invalid.Body.String(), `"INVALID_CREDENTIALS"`) {
		t.Fatalf("invalid LDAP credentials returned %d: %s", invalid.Code, invalid.Body.String())
	}

	document, err := app.openAPIDocument()
	if err != nil {
		t.Fatal(err)
	}
	paths := document["paths"].(map[string]any)
	if paths["/server/auth/ldap"] == nil || paths["/server/auth/ldap/{provider}"] == nil {
		t.Fatalf("enabled LDAP routes are absent from OpenAPI (list=%t login=%t)", paths["/server/auth/ldap"] != nil, paths["/server/auth/ldap/{provider}"] != nil)
	}
}

func TestMappedExternalRoleUsesMatchingGroup(t *testing.T) {
	mapping := map[string][]string{"news-admins": {"moderator"}, "writers": {"contributor"}}
	if got := mappedExternalRole(mapping, []string{"members", "writers"}); got != "contributor" {
		t.Fatalf("mappedExternalRole() = %q, want contributor", got)
	}
	if got := mappedExternalRole(mapping, []string{"members"}); got != "" {
		t.Fatalf("unmapped external role = %q, want empty", got)
	}
}
