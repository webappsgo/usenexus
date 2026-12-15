package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServerHubPageRegistryMatchesRegisteredGetRoutes(t *testing.T) {
	app := newPreferenceTestApp(t)
	routes, err := pageRegistry(app.routerSnapshot())
	if err != nil {
		t.Fatalf("walk routes: %v", err)
	}
	registeredPaths := make(map[string]struct{})
	for _, hub := range []string{"/server/preferences", "/server/help"} {
		t.Run(hub, func(t *testing.T) {
			pages := app.registeredHubPages(hub)
			if len(pages) == 0 {
				t.Fatalf("hub %q has no registered pages", hub)
			}
			previousOrder := -1
			hubResponse := httptest.NewRecorder()
			app.Handler().ServeHTTP(hubResponse, negotiatedTestRequest(http.MethodGet, hub, nil))
			if hubResponse.Code != http.StatusOK {
				t.Fatalf("hub %q returned %d", hub, hubResponse.Code)
			}
			for _, page := range pages {
				if page.Hub != hub || page.Path == "" || page.TitleKey == "" || page.DescriptionKey == "" {
					t.Errorf("incomplete page registration: %+v", page)
				}
				if page.Order < previousOrder {
					t.Errorf("page %q has order %d after %d", page.Path, page.Order, previousOrder)
				}
				previousOrder = page.Order
				if _, duplicate := registeredPaths[page.Path]; duplicate {
					t.Errorf("page %q is registered more than once", page.Path)
				}
				registeredPaths[page.Path] = struct{}{}
				if count := strings.Count(hubResponse.Body.String(), `href="`+page.Path+`"`); count != 1 {
					t.Errorf("hub %q links registered page %q %d times", hub, page.Path, count)
				}
				routeKey := http.MethodGet + " " + page.Path
				if _, ok := routes[routeKey]; !ok {
					t.Errorf("registered page %q has no GET route", page.Path)
				}
				pageResponse := httptest.NewRecorder()
				app.Handler().ServeHTTP(pageResponse, negotiatedTestRequest(http.MethodGet, page.Path, nil))
				if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Header().Get("Content-Type"), "text/html") {
					t.Errorf("registered page %q returned %d with content type %q", page.Path, pageResponse.Code, pageResponse.Header().Get("Content-Type"))
				}
			}
		})
	}
	for route := range routes {
		path := strings.TrimPrefix(route, http.MethodGet+" ")
		if strings.HasPrefix(path, "/server/preferences/") || strings.HasPrefix(path, "/server/help/") {
			if path == "/server/preferences/sync/import" {
				continue
			}
			if _, ok := registeredPaths[path]; !ok {
				t.Errorf("server subpage route %q is not in the page registry", path)
			}
		}
	}
	var helpJSON struct {
		Data struct {
			Pages []struct {
				Path string `json:"path"`
			} `json:"pages"`
		} `json:"data"`
	}
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, negotiatedTestRequest(http.MethodGet, "/api/v1/server/help", nil))
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &helpJSON) != nil {
		t.Fatalf("help JSON returned %d or invalid JSON: %s", response.Code, response.Body.String())
	}
	if got := len(helpJSON.Data.Pages); got != len(app.registeredHubPages("/server/help")) {
		t.Fatalf("help JSON lists %d pages; registry has %d", got, len(app.registeredHubPages("/server/help")))
	}
	for _, page := range helpJSON.Data.Pages {
		if _, ok := registeredPaths[page.Path]; !ok {
			t.Errorf("help JSON contains unregistered page %q", page.Path)
		}
	}
}
