package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMCPHelpUsesSharedPageShellAndHelpBreadcrumb(t *testing.T) {
	app := newPreferenceTestApp(t)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, negotiatedTestRequest(http.MethodGet, "/server/help/mcp", nil))
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("MCP help returned %d", response.Code)
	}
	for _, required := range []string{
		`<main id="main-content" class="site-main">`,
		`<h1 class="page-title">MCP connection help</h1>`,
		`<a href="/server/help">← Help</a>`,
		`class="site-header"`,
		`class="site-footer"`,
		`class="section-card" id="overview"`,
		`class="data-table"`,
	} {
		if !strings.Contains(body, required) {
			t.Errorf("MCP help page is missing %q", required)
		}
	}
	if strings.Contains(body, `href="/server/contact"`) {
		t.Fatal("MCP help unexpectedly links the private contact form")
	}
}
