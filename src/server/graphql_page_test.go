package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGraphQLPageUsesLocalGraphiQLAndTextBrowserFallback(t *testing.T) {
	app := newPreferenceTestApp(t)
	request := negotiatedTestRequest(http.MethodGet, "/server/docs/graphql", nil)
	request.Header.Set("User-Agent", "Mozilla/5.0")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	body := response.Body.String()
	for _, expected := range []string{
		`<main id="main-content" class="site-main">`,
		`<h1 class="page-title">`,
		`class="site-header"`,
		`class="site-footer"`,
		`/static/vendor/graphiql/graphiql.min.css`,
		`/static/vendor/graphiql/graphiql-vendor.js`,
		`/static/css/graphql-theme.css`,
		`/static/js/docs-graphql.js`,
		`id="graphiql"`,
		`/api/v1/server/graphql`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("GraphQL page omitted %q", expected)
		}
	}
	if response.Code != http.StatusOK || strings.Contains(body, "<style") || strings.Contains(body, "/static/js/app.js") {
		t.Fatalf("GraphQL page returned %d or included inline style/general startup code", response.Code)
	}

	textRequest := negotiatedTestRequest(http.MethodGet, "/server/docs/graphql", nil)
	textRequest.Header.Set("User-Agent", "Lynx/2.9.0")
	textResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(textResponse, textRequest)
	textBody := textResponse.Body.String()
	if textResponse.Code != http.StatusOK || strings.Contains(textBody, "/static/js/docs-graphql.js") || !strings.Contains(textBody, `method="get" action="`) || !strings.Contains(textBody, `/api/v1/server/graphql"`) || !strings.Contains(textBody, `name="query"`) {
		t.Fatalf("text-browser GraphQL fallback = %d; GET query form missing or tool script present", textResponse.Code)
	}

	for _, asset := range []struct {
		path, contains string
	}{
		{"/static/vendor/graphiql/graphiql-vendor.js", "GraphiQLVendor"},
		{"/static/vendor/graphiql/graphiql.min.css", ".graphiql-container"},
		{"/static/js/docs-graphql.js", "ReactDOM.render"},
		{"/static/css/graphql-theme.css", "#282a36"},
	} {
		assetRequest := negotiatedTestRequest(http.MethodGet, asset.path, nil)
		assetResponse := httptest.NewRecorder()
		app.Handler().ServeHTTP(assetResponse, assetRequest)
		if assetResponse.Code != http.StatusOK || !strings.Contains(assetResponse.Body.String(), asset.contains) {
			t.Errorf("asset %s response = %d, expected content %q", asset.path, assetResponse.Code, asset.contains)
		}
	}
}
