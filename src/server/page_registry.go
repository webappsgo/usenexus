package server

import (
	"net/http"
	"sort"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/config"
)

type serverHubPageRegistration struct {
	Hub, Path, TitleKey, DescriptionKey string
	Order                               int
	Enabled                             func(config.Config) bool
}

var serverHubPageRegistry = []serverHubPageRegistration{
	{Hub: "/server/preferences", Path: "/server/preferences/sync", TitleKey: "Sync preferences across devices", DescriptionKey: "Move your preferences to another device using a private URL or code.", Order: 10},
	{Hub: "/server/help", Path: "/server/help/mcp", TitleKey: "MCP connection help", DescriptionKey: "Connect an MCP client to this server and understand its tools.", Order: 10},
}

func (a *App) registeredHubPages(hub string) []serverHubPageRegistration {
	router := a.routerSnapshot()
	if router == nil {
		return nil
	}
	routes, err := pageRegistry(router)
	if err != nil {
		return nil
	}
	cfg := a.configSnapshot()
	pages := make([]serverHubPageRegistration, 0)
	for _, page := range serverHubPageRegistry {
		if page.Hub != hub || page.Enabled != nil && !page.Enabled(cfg) {
			continue
		}
		if _, exists := routes[http.MethodGet+" "+page.Path]; !exists {
			continue
		}
		pages = append(pages, page)
	}
	sort.SliceStable(pages, func(i, j int) bool { return pages[i].Order < pages[j].Order })
	return pages
}

// pageRegistry collects server-rendered GET routes while excluding machine feeds, static assets, APIs, and state actions.
func pageRegistry(router chi.Router) (map[string]struct{}, error) {
	pages := make(map[string]struct{})
	err := chi.Walk(router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		method = strings.ToUpper(method)
		if method != http.MethodGet && method != http.MethodHead {
			return nil
		}
		if isNonPageRoute(route) {
			return nil
		}
		pages[method+" "+route] = struct{}{}
		return nil
	})
	return pages, err
}

func isNonPageRoute(route string) bool {
	if strings.HasPrefix(route, "/api/") || route == "/api" || route == "/mcp" || route == "/metrics" || strings.HasPrefix(route, "/metrics/") || strings.HasPrefix(route, "/server/metrics") || strings.HasPrefix(route, "/debug") || strings.HasPrefix(route, "/static/") || route == "/static" || route == "/locales" || strings.HasPrefix(route, "/locales/") || strings.HasPrefix(route, "/sitemap-") || strings.HasSuffix(route, "/ws") {
		return true
	}
	switch route {
	case "/robots.txt", "/sitemap.xml", "/feed.xml", "/rss.xml", "/manifest.json", "/sw.js", "/server/preferences/sync/import":
		return true
	}
	return strings.Contains(route, "/feed.xml") || strings.Contains(route, "/rss.xml")
}
