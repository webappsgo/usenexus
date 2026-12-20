package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func mcpTestRequest(method, token, body string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "http://example.test/api/v1/server/mcp", strings.NewReader(body))
	request.Host = "localhost"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	request.Header.Set("Mcp-Method", method)
	return request
}

func TestMCPRequiresBearerAndReportsUnsupportedProtocolFirst(t *testing.T) {
	app := newPreferenceTestApp(t)
	legacy := httptest.NewRequest(http.MethodPost, "http://example.test/api/v1/server/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	legacy.Host = "localhost"
	legacy.Header.Set("Mcp-Method", "initialize")
	unauthorized := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthorized, legacy)
	if unauthorized.Code != http.StatusUnauthorized || unauthorized.Header().Get("WWW-Authenticate") != `Bearer realm="usenexus"` {
		t.Fatalf("missing-token response = %d, challenge %q", unauthorized.Code, unauthorized.Header().Get("WWW-Authenticate"))
	}

	app.operatorToken = "adm_test-token"
	legacy.Header.Set("Authorization", "Bearer "+app.operatorToken)
	legacyResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(legacyResponse, legacy)
	if legacyResponse.Code != http.StatusBadRequest || !strings.Contains(legacyResponse.Body.String(), "UnsupportedProtocolVersionError") {
		t.Fatalf("legacy initialize response = %d %s", legacyResponse.Code, legacyResponse.Body.String())
	}
}

func TestMCPToolsListAndAliases(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.operatorToken = "adm_test-token"
	for _, path := range []string{"/api/v1/server/mcp", "/api/mcp", "/mcp"} {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`
		request := mcpTestRequest("tools/list", app.operatorToken, body)
		request.URL.Path = path
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("MCP route %s returned %d: %s", path, response.Code, response.Body.String())
		}
		var payload struct {
			Result struct {
				Tools []map[string]any `json:"tools"`
			} `json:"result"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil || len(payload.Result.Tools) == 0 {
			t.Fatalf("MCP route %s returned no tools: %v (%s)", path, err, response.Body.String())
		}
	}
	get := httptest.NewRequest(http.MethodGet, "http://example.test/mcp", nil)
	get.Host = "localhost"
	get.Header.Set("Accept", "text/html")
	getResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusMethodNotAllowed || !strings.Contains(getResponse.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("GET /mcp returned %d with content type %q", getResponse.Code, getResponse.Header().Get("Content-Type"))
	}
}

func TestMCPHeaderMismatchAndScopeSchema(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.operatorToken = "adm_test-token"
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	request := mcpTestRequest("tools/list", app.operatorToken, body)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"code":-32020`) {
		t.Fatalf("missing protocol metadata returned %d: %s", response.Code, response.Body.String())
	}

	operation := map[string]any{
		"parameters": []any{
			map[string]any{"name": "group", "in": "path", "required": true, "schema": map[string]any{"type": "string"}},
			map[string]any{"name": "limit", "in": "query", "required": true, "schema": map[string]any{"type": "integer"}},
		},
	}
	schema := mcpInputSchema(operation)
	properties := schema["properties"].(map[string]any)
	if !containsString(schema["required"].([]string), "path") || !containsString(schema["required"].([]string), "query") {
		t.Fatalf("required parameter groups missing from schema: %+v", schema)
	}
	path := properties["path"].(map[string]any)
	if !containsString(path["required"].([]string), "group") {
		t.Fatalf("required path parameter missing from nested schema: %+v", path)
	}
}

func TestMCPOriginUsesExplicitCORSOriginsAndIgnoresWildcard(t *testing.T) {
	t.Setenv("DOMAIN", "")
	app := newPreferenceTestApp(t)
	request := httptest.NewRequest(http.MethodPost, "http://example.test/mcp", nil)
	request.Header.Set("Origin", "https://remote.example")
	request.Header.Set("X-Forwarded-Proto", "https")
	if app.validMCPOrigin(request) {
		t.Fatal("untrusted forwarded scheme or wildcard CORS authorized a remote Origin")
	}
	request.Header.Set("Origin", "http://remote.example")
	request.Host = "remote.example"
	if app.validMCPOrigin(request) {
		t.Fatal("request Host or informational FQDN authorized a remote Origin")
	}
	request.Host = "example.test"
	request.Header.Set("Origin", "https://remote.example")
	app.Config.Web.CORS = "https://remote.example"
	if !app.validMCPOrigin(request) {
		t.Fatal("explicit CORS origin was rejected")
	}
}

func TestMCPHelpPageAndJSONContract(t *testing.T) {
	app := newPreferenceTestApp(t)
	page := httptest.NewRecorder()
	app.Handler().ServeHTTP(page, negotiatedTestRequest(http.MethodGet, "/server/help/mcp", nil))
	for _, required := range []string{`id="overview"`, `id="endpoint"`, `id="authentication"`, `id="connect"`, `id="tools"`, `id="limits"`, `id="troubleshooting"`, `id="project"`, `data-copy-target`} {
		if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), required) {
			t.Fatalf("MCP help page is missing %q (status %d)", required, page.Code)
		}
	}

	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, negotiatedTestRequest(http.MethodGet, "/api/v1/server/help/mcp", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("MCP help JSON returned %d: %s", response.Code, response.Body.String())
	}
	var payload struct {
		Data struct {
			Enabled bool              `json:"enabled"`
			URL     string            `json:"url"`
			Aliases []string          `json:"aliases"`
			Auth    map[string]string `json:"auth"`
			Project string            `json:"project"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.Data.Enabled || !strings.HasSuffix(payload.Data.URL, "/api/v1/server/mcp") || len(payload.Data.Aliases) != 2 || payload.Data.Auth["scheme"] != "Bearer" || payload.Data.Project == "" {
		t.Fatalf("MCP help JSON contract is incomplete: %+v", payload.Data)
	}
	helpData, err := app.mcpHelpData(httptest.NewRequest(http.MethodGet, "http://example.test/server/help/mcp", nil))
	if err != nil {
		t.Fatal(err)
	}
	var clientConfiguration map[string]any
	if err := json.Unmarshal([]byte(helpData.ClientJSON), &clientConfiguration); err != nil {
		t.Fatalf("generic MCP client configuration is invalid JSON: %v", err)
	}
}
