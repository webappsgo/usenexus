package server

import (
	"net/http"
	"testing"
)

func TestOrganizationTokenRouteConfinementAndScopes(t *testing.T) {
	if !orgTokenPathMatches("/api/v1/orgs/acme", "v1", "acme") || !orgTokenPathMatches("/api/v1/orgs/acme/members", "v1", "acme") {
		t.Fatal("organization token rejected its own organization routes")
	}
	for _, path := range []string{"/api/v1/users/settings", "/api/v1/orgs", "/api/v1/orgs/other/settings", "/api/v2/orgs/acme/settings", "/orgs/acme/settings"} {
		if orgTokenPathMatches(path, "v1", "acme") {
			t.Errorf("organization token accepted out-of-scope path %q", path)
		}
	}
	if !orgTokenScopeAllows("global", http.MethodDelete, "/api/v1/orgs/acme", "v1") {
		t.Fatal("global organization token did not preserve owner delete permission")
	}
	if orgTokenScopeAllows("read-write", http.MethodDelete, "/api/v1/orgs/acme/domains/x", "v1") || orgTokenScopeAllows("read-write", http.MethodPatch, "/api/v1/orgs/acme/settings", "v1") || orgTokenScopeAllows("read-write", http.MethodPost, "/api/v1/orgs/acme/tokens", "v1") {
		t.Fatal("read-write organization token allowed a delete or administrative operation")
	}
	if orgTokenScopeAllows("read-write", http.MethodPost, "/api/v1/orgs/acme/domains", "v1") || !orgTokenScopeAllows("read", http.MethodGet, "/api/v1/orgs/acme/members", "v1") || orgTokenScopeAllows("read", http.MethodPost, "/api/v1/orgs/acme/domains", "v1") {
		t.Fatal("organization token scopes do not keep administrative writes restricted")
	}
}

func TestMCPOrganizationToolFilter(t *testing.T) {
	if !mcpOrgPathForToken("/orgs/{slug}") || !mcpOrgPathForToken("/orgs/{slug}/members") {
		t.Fatal("MCP organization filter rejected org operations")
	}
	for _, path := range []string{"/orgs", "/users/settings", "/orgs/{slug}/tokens", "/orgs/{slug}/secrets"} {
		if mcpOrgPathForToken(path) {
			t.Errorf("MCP organization filter exposed %q", path)
		}
	}
}
