//go:build e2e

package e2e

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestTier1SSRPublicPagesContainContentAndMetadata(t *testing.T) {
	pages := []struct {
		path    string
		title   string
		content string
	}{
		{path: "/", title: "usenexus · usenexus", content: fixtureGroup},
		{path: "/groups", title: "Newsgroups · usenexus", content: fixtureGroup},
		{path: "/groups/" + fixtureGroup, title: fixtureGroup, content: "E2E fixture group"},
		{path: "/groups/" + fixtureGroup + "/articles", title: fixtureGroup + " archive", content: "No articles are available"},
		{path: "/server/help", title: "usenexus help", content: "usenexus"},
		{path: "/server/about", title: "About usenexus", content: "usenexus"},
		{path: "/server/preferences", title: "Preferences", content: "Appearance"},
		{path: "/server/healthz", title: "usenexus - Health Status", content: "Component checks"},
		{path: "/server/auth/login?admin=1", title: "Administrator sign in", content: "Administrator sign in"},
	}
	for _, page := range pages {
		t.Run(page.path, func(t *testing.T) {
			response, body := getPage(t, page.path, map[string]string{"Accept": "text/html"})
			if response.StatusCode != http.StatusOK {
				t.Fatalf("GET %s returned HTTP %d", page.path, response.StatusCode)
			}
			for _, marker := range []string{"<!doctype html>", `<html lang="en"`, `<meta charset="utf-8">`, `<meta name="viewport"`, "<title>", `id="main-content"`} {
				if !strings.Contains(string(body), marker) {
					t.Errorf("GET %s omitted required SSR marker %q", page.path, marker)
				}
			}
			if !strings.Contains(string(body), page.content) {
				t.Errorf("GET %s omitted real page content %q", page.path, page.content)
			}
			if !strings.Contains(string(body), "<title>"+page.title) {
				t.Errorf("GET %s did not render the expected title prefix %q", page.path, page.title)
			}
		})
	}
}

func TestTier1SSRContentNegotiationAndErrorPages(t *testing.T) {
	response, body := getPage(t, "/server/healthz", map[string]string{"Accept": "text/plain"})
	if response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/plain") || (!strings.Contains(string(body), "HEALTHY") && !strings.Contains(string(body), "DEGRADED") && !strings.Contains(string(body), "RESTART REQUIRED")) || !strings.Contains(string(body), "Component checks") || strings.Contains(string(body), "<html") {
		t.Fatalf("health text negotiation returned %d %q: %s", response.StatusCode, response.Header.Get("Content-Type"), body)
	}
	response, body = getPage(t, "/api/v1/server/healthz", map[string]string{"Accept": "application/json"})
	if response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") || !strings.Contains(string(body), `"status"`) {
		t.Fatalf("health JSON negotiation returned %d %q: %s", response.StatusCode, response.Header.Get("Content-Type"), body)
	}
	response, body = getPage(t, "/api/v1/server/healthz", map[string]string{"Accept": "text/plain"})
	if response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("API text negotiation returned %d %q: %s", response.StatusCode, response.Header.Get("Content-Type"), body)
	}
	client := &http.Client{CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequest(http.MethodGet, suite.baseURL+"/missing-e2e-page", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "text/html")
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown route returned HTTP %d", response.StatusCode)
	}
	missingBody, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if !strings.Contains(string(missingBody), "<!doctype html>") || !strings.Contains(strings.ToLower(string(missingBody)), "not found") || strings.Contains(string(missingBody), "goroutine ") {
		t.Fatalf("unknown route did not render a themed 404 page: %s", missingBody)
	}
	response, body = getPage(t, "/debug/error500", map[string]string{"Accept": "text/html", "Authorization": "Bearer " + suite.operatorToken})
	if response.StatusCode != http.StatusInternalServerError || !strings.Contains(string(body), "<!doctype html>") || strings.Contains(string(body), "goroutine ") {
		t.Fatalf("debug 500 route did not render a themed error page: HTTP %d: %s", response.StatusCode, body)
	}
	response, body = getPage(t, "/debug/components", map[string]string{"Accept": "text/html", "Authorization": "Bearer " + suite.operatorToken})
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), `title="Component gallery: dark theme, ltr"`) || !strings.Contains(string(body), `title="Component gallery: light theme, rtl"`) {
		t.Fatalf("debug component gallery did not render the theme/direction matrix: HTTP %d: %s", response.StatusCode, body)
	}
}

func TestTier1SSRGroupArchiveFeedsAndMachineInterfaces(t *testing.T) {
	checks := []struct {
		path        string
		accept      string
		contentType string
		contains    string
	}{
		{path: "/robots.txt", contentType: "text/plain", contains: "User-agent:"},
		{path: "/sitemap.xml", contentType: "application/xml", contains: "<urlset"},
		{path: "/feed.xml", contentType: "application/atom+xml", contains: "<feed"},
		{path: "/groups/" + fixtureGroup + "/feed.xml", contentType: "application/atom+xml", contains: fixtureGroup},
		{path: "/groups/" + fixtureGroup + "/rss.xml", contentType: "application/rss+xml", contains: fixtureGroup},
		{path: "/api/v1/groups", accept: "application/json", contentType: "application/json", contains: fixtureGroup},
		{path: "/api/v1/groups.txt", contentType: "text/plain", contains: fixtureGroup},
		{path: "/api/v1/server/healthz.txt", contentType: "text/plain", contains: "status: "},
		{path: "/api/v1/server/swagger", accept: "application/json", contentType: "application/json", contains: "openapi"},
		{path: "/server/docs/graphql", contentType: "text/html", contains: "GraphQL explorer"},
		{path: "/metrics", accept: "text/plain", contentType: "text/plain", contains: "usenexus_"},
	}
	for _, check := range checks {
		t.Run(check.path, func(t *testing.T) {
			headers := map[string]string{}
			headers["Accept"] = "text/html"
			if check.accept != "" {
				headers["Accept"] = check.accept
			}
			if check.path == "/metrics" {
				headers["Authorization"] = "Bearer " + suite.metricsToken
			}
			response, body := getPage(t, check.path, headers)
			if response.StatusCode != http.StatusOK {
				t.Fatalf("GET %s returned HTTP %d", check.path, response.StatusCode)
			}
			if !strings.HasPrefix(response.Header.Get("Content-Type"), check.contentType) {
				t.Errorf("GET %s returned Content-Type %q, want prefix %q", check.path, response.Header.Get("Content-Type"), check.contentType)
			}
			if !strings.Contains(strings.ToLower(string(body)), strings.ToLower(check.contains)) {
				t.Errorf("GET %s omitted expected content %q", check.path, check.contains)
			}
		})
	}
	response, body := getPage(t, "/groups", map[string]string{"Accept": "text/plain"})
	if response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/plain") || !strings.Contains(string(body), fixtureGroup) || strings.Contains(strings.ToLower(string(body)), "<html") {
		t.Fatalf("frontend text negotiation failed: HTTP %d %q: %s", response.StatusCode, response.Header.Get("Content-Type"), body)
	}
	response, body = getPage(t, "/groups", map[string]string{"User-Agent": "Lynx/2.9", "Accept": "text/html"})
	if response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/html") || !strings.Contains(string(body), fixtureGroup) {
		t.Fatalf("text-browser HTML alternative failed: HTTP %d %q", response.StatusCode, response.Header.Get("Content-Type"))
	}
}

func TestTier1HTTPGroupAPICompletesCRUD(t *testing.T) {
	client, err := adminHTTPClient()
	if err != nil {
		t.Fatal(err)
	}
	dashboard, err := client.Get(suite.baseURL + "/server/" + suite.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	dashboardBody, err := io.ReadAll(dashboard.Body)
	_ = dashboard.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	csrf := csrfFromHTML(dashboardBody)
	if csrf == "" {
		t.Fatal("administrator dashboard omitted its CSRF token")
	}
	groupName := "comp.e2e-crud"
	createBody := `{"name":"` + groupName + `","description":"CRUD fixture","visibility":"public","posting_policy":"open"}`
	response, body := requestAPI(t, client, http.MethodPost, "/api/v1/groups", csrf, createBody)
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("group create returned HTTP %d: %s", response.StatusCode, body)
	}
	response, body = requestAPI(t, client, http.MethodGet, "/api/v1/groups/"+groupName, "", "")
	if response.StatusCode != http.StatusOK || !strings.Contains(body, "CRUD fixture") {
		t.Fatalf("group read returned HTTP %d: %s", response.StatusCode, body)
	}
	response, body = requestAPI(t, client, http.MethodPatch, "/api/v1/groups/"+groupName, csrf, `{"description":"Updated CRUD fixture"}`)
	if response.StatusCode != http.StatusOK || !strings.Contains(body, "Updated CRUD fixture") {
		t.Fatalf("group update returned HTTP %d: %s", response.StatusCode, body)
	}
	response, body = requestAPI(t, client, http.MethodDelete, "/api/v1/groups/"+groupName, csrf, "")
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		t.Fatalf("group deletion returned HTTP %d: %s", response.StatusCode, body)
	}
	response, _ = requestAPI(t, client, http.MethodGet, "/api/v1/groups/"+groupName, "", "")
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("deleted group remained readable: HTTP %d", response.StatusCode)
	}
}

func requestAPI(t *testing.T, client *http.Client, method, path, csrf, payload string) (*http.Response, string) {
	t.Helper()
	request, err := http.NewRequest(method, suite.baseURL+path, strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "application/json")
	if payload != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if csrf != "" {
		request.Header.Set("X-CSRF-Token", csrf)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatalf("read %s %s response: %v", method, path, err)
	}
	return response, string(body)
}

func TestTier1SSRRequiredAdminPagesUseSessionAuth(t *testing.T) {
	client, err := adminHTTPClient()
	if err != nil {
		t.Fatal(err)
	}
	base := "/server/" + suite.adminPath
	paths := []string{
		"", "settings", "branding", "ssl", "scheduler", "email", "logs",
		"security/auth", "security/tokens", "security/ratelimit", "security/firewall", "security/allowlist",
		"network/i2p", "network/geoip", "network/blocklists", "moderation/users", "users/invites",
		"backup", "maintenance", "updates", "info", "nodes", "nodes/add", "pages/help",
	}
	healthResponse, healthBody := getPage(t, "/api/v1/server/healthz", map[string]string{"Accept": "application/json"})
	if healthResponse.StatusCode == http.StatusOK {
		var health struct {
			Features map[string]struct {
				Enabled bool `json:"enabled"`
			} `json:"features"`
		}
		if json.Unmarshal(healthBody, &health) == nil && health.Features["tor"].Enabled {
			paths = append(paths, "network/tor")
		}
	}
	for _, path := range paths {
		path := path
		t.Run(path, func(t *testing.T) {
			pageURL := base
			if path != "" {
				pageURL += "/" + path
			}
			unauthenticated, err := (&http.Client{Timeout: 10 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}).Get(suite.baseURL + pageURL)
			if err != nil {
				t.Fatalf("anonymous request to %s: %v", pageURL, err)
			}
			_ = unauthenticated.Body.Close()
			if unauthenticated.StatusCode != http.StatusSeeOther && unauthenticated.StatusCode != http.StatusFound && unauthenticated.StatusCode != http.StatusUnauthorized {
				t.Errorf("anonymous %s returned HTTP %d, expected a login redirect or 401", pageURL, unauthenticated.StatusCode)
			}
			response, err := client.Get(suite.baseURL + pageURL)
			if err != nil {
				t.Fatalf("administrator request to %s: %v", pageURL, err)
			}
			body, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != http.StatusOK {
				t.Fatalf("administrator page %s returned HTTP %d", pageURL, response.StatusCode)
			}
			if !strings.HasPrefix(response.Header.Get("Content-Type"), "text/html") || !strings.Contains(string(body), "<h1") || strings.Contains(strings.ToLower(string(body)), "404 page not found") {
				t.Fatalf("administrator page %s did not render its server-side interface", pageURL)
			}
		})
	}
}
