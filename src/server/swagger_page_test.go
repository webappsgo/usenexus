package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOpenAPIUsesResolvedServerOrOmitsIt(t *testing.T) {
	t.Setenv("DOMAIN", "")
	t.Setenv("HOSTNAME", "")
	app := newPreferenceTestApp(t)
	request := negotiatedTestRequest(http.MethodGet, "/api/v1/server/swagger", nil)
	request.Host = "unconfigured.invalid"
	response := httptest.NewRecorder()
	app.openAPI(response, request)
	var document map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK {
		t.Fatalf("OpenAPI response = %d: %s", response.Code, response.Body.String())
	}
	if _, ok := document["servers"]; ok {
		t.Fatal("OpenAPI document included a server URL when no public origin resolved")
	}

	t.Setenv("DOMAIN", "news.example.com")
	request = httptest.NewRequest(http.MethodGet, "https://news.example.com/api/v1/server/swagger", nil)
	response = httptest.NewRecorder()
	app.openAPI(response, request)
	document = nil
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	servers, ok := document["servers"].([]any)
	if !ok || len(servers) != 1 {
		t.Fatalf("OpenAPI server list = %#v", document["servers"])
	}
	server, ok := servers[0].(map[string]any)
	if !ok || server["url"] != "https://news.example.com" {
		t.Fatalf("OpenAPI server list = %#v", document["servers"])
	}
}

func TestSwaggerPageUsesLocalToolAssetsAndTextFallback(t *testing.T) {
	app := newPreferenceTestApp(t)
	request := negotiatedTestRequest(http.MethodGet, "/server/docs/swagger", nil)
	request.Header.Set("User-Agent", "Mozilla/5.0")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	body := response.Body.String()
	for _, expected := range []string{
		`<main id="main-content" class="site-main">`,
		`<h1 class="page-title">`,
		`class="site-header"`,
		`/static/vendor/swagger-ui/swagger-ui.css`,
		`/static/js/docs-swagger.js`,
		`href="/api/v1/server/swagger"`,
		`id="swagger-ui"`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("Swagger page omitted %q", expected)
		}
	}
	if response.Code != http.StatusOK || strings.Contains(body, "<style") || strings.Contains(body, "/static/js/app.js") {
		t.Fatalf("Swagger page returned %d or included inline style/general startup code", response.Code)
	}

	textRequest := negotiatedTestRequest(http.MethodGet, "/server/docs/swagger", nil)
	textRequest.Header.Set("User-Agent", "Lynx/2.9.0")
	textResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(textResponse, textRequest)
	textBody := textResponse.Body.String()
	if textResponse.Code != http.StatusOK || strings.Contains(textBody, "/static/js/docs-swagger.js") || !strings.Contains(textBody, "API operations") || !strings.Contains(textBody, "GET") {
		t.Fatalf("text-browser Swagger fallback = %d; operation list missing or tool script present", textResponse.Code)
	}

	assetRequest := negotiatedTestRequest(http.MethodGet, "/static/js/docs-swagger.js", nil)
	assetResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(assetResponse, assetRequest)
	if assetResponse.Code != http.StatusOK || !strings.Contains(assetResponse.Header().Get("Content-Type"), "javascript") || !strings.Contains(assetResponse.Body.String(), "SwaggerUIBundle") {
		t.Fatalf("Swagger startup asset response = %d, %q", assetResponse.Code, assetResponse.Header().Get("Content-Type"))
	}
}

func TestSwaggerOperationsSortPathsAndMethods(t *testing.T) {
	document := map[string]any{"paths": map[string]any{
		"/z": map[string]any{"post": map[string]any{"summary": "Create"}, "get": map[string]any{"summary": "Read"}},
		"/a": map[string]any{"delete": map[string]any{"summary": "Remove"}},
	}}
	operations := swaggerOperations(document)
	want := []swaggerOperation{{Method: "DELETE", Path: "/a", Summary: "Remove"}, {Method: "GET", Path: "/z", Summary: "Read"}, {Method: "POST", Path: "/z", Summary: "Create"}}
	if len(operations) != len(want) {
		t.Fatalf("got %d operations, want %d", len(operations), len(want))
	}
	for index := range want {
		if operations[index] != want[index] {
			t.Errorf("operation %d = %+v, want %+v", index, operations[index], want[index])
		}
	}
}
