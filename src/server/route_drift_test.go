package server

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

type contractRoute struct {
	method   string
	path     string
	optional bool
	internal bool
	page     bool
	api      bool
	part     string
}

func TestAPIRouteDriftAgainstAIAndIDEA(t *testing.T) {
	app := newPreferenceTestApp(t)
	root := filepath.Join("..", "..")
	aiData, err := os.ReadFile(filepath.Join(root, "AI.md"))
	if err != nil {
		t.Fatalf("read AI.md route inventory: %v", err)
	}
	ideaData, err := os.ReadFile(filepath.Join(root, "IDEA.md"))
	if err != nil {
		t.Fatalf("read IDEA.md route inventory: %v", err)
	}
	version := app.Config.Server.APIVersion
	adminPath := app.Config.Server.AdminPath
	ideaText := strings.ToLower(string(ideaData))
	agentEnabled := strings.Contains(ideaText, "agent feature") && (strings.Contains(ideaText, "external-node monitoring") || strings.Contains(ideaText, "remote management"))
	ideaCapabilities := map[string]bool{}
	for _, capability := range []string{"org_public_repositories", "org_teams", "user_public_repositories", "user_social_graph"} {
		ideaCapabilities[capability] = strings.Contains(ideaText, capability)
	}
	externalAuth := app.Config.Server.Auth
	externalAuthEnabled := map[string]bool{
		"oidc": hasEnabledOIDCProvider(externalAuth.OIDC),
		"ldap": hasEnabledLDAPProvider(externalAuth.LDAP),
		"saml": hasEnabledSAMLProvider(externalAuth.SAML),
	}
	aiRoutes, prefixes, err := parseContractRouteTables(string(aiData), false, version, adminPath, app.Config.Users.Enabled, app.Config.Server.Orgs.Enabled, agentEnabled, externalAuthEnabled, ideaCapabilities)
	if err != nil {
		t.Fatalf("parse AI.md route inventory: %v", err)
	}
	ideaRoutes, ideaPrefixes, err := parseContractRouteTables(string(ideaData), true, version, adminPath, app.Config.Users.Enabled, app.Config.Server.Orgs.Enabled, agentEnabled, externalAuthEnabled, ideaCapabilities)
	if err != nil {
		t.Fatalf("parse IDEA.md API routes: %v", err)
	}
	if len(ideaRoutes) == 0 {
		t.Fatal("IDEA.md has no parseable `### API routes` inventory")
	}
	expected := mergeContractRoutes(aiRoutes, ideaRoutes)
	for _, route := range []contractRoute{
		{method: http.MethodGet, path: "/sw.js", internal: true, part: "AI.md PART 16 PWA"},
		{method: http.MethodHead, path: "/sw.js", internal: true, part: "AI.md PART 16 PWA"},
		{method: http.MethodHead, path: "/manifest.json", internal: true, part: "AI.md PART 16 PWA"},
	} {
		expected[routeKey(route.method, route.path)] = route
	}
	prefixes = append(prefixes, ideaPrefixes...)
	registered := make(map[string]struct{})
	if err := chi.Walk(app.router, func(method, path string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		path = normalizeRegisteredPath(path, version)
		registered[routeKey(strings.ToUpper(method), path)] = struct{}{}
		return nil
	}); err != nil {
		t.Fatalf("walk registered routes: %v", err)
	}
	registeredPages, err := pageRegistry(app.router)
	if err != nil {
		t.Fatalf("build registered page registry: %v", err)
	}
	normalizedPages := make(map[string]struct{}, len(registeredPages))
	for key := range registeredPages {
		method, path, _ := strings.Cut(key, " ")
		normalizedPages[routeKey(method, normalizeRegisteredPath(path, version))] = struct{}{}
	}
	compareContractToRouter(t, expected, prefixes, registered, normalizedPages)
	compareContractToPageRegistry(t, expected, normalizedPages)
	document, err := app.openAPIDocument()
	if err != nil {
		t.Fatalf("read generated OpenAPI routes: %v", err)
	}
	compareContractToOpenAPI(t, expected, document, adminPath)
}

func TestValidateAdminRootRoutesRejectsUndeclaredSections(t *testing.T) {
	router := chi.NewRouter()
	router.Get("/server/administration/unknown/settings", func(http.ResponseWriter, *http.Request) {})
	if err := validateAdminRootRoutes(router, "administration", "v1"); err == nil {
		t.Fatal("undeclared administrator root section was accepted")
	}

	router = chi.NewRouter()
	router.Get("/server/administration/network/tor", func(http.ResponseWriter, *http.Request) {})
	router.Get("/api/v1/server/administration/{admin_username}/profile", func(http.ResponseWriter, *http.Request) {})
	if err := validateAdminRootRoutes(router, "administration", "v1"); err != nil {
		t.Fatalf("valid administrator section or profile route was rejected: %v", err)
	}
}

func parseContractRouteTables(markdown string, ideaAPIOnly bool, version, adminPath string, usersEnabled, orgsEnabled, agentEnabled bool, externalAuthEnabled, ideaCapabilities map[string]bool) ([]contractRoute, []string, error) {
	lines := strings.Split(markdown, "\n")
	var routes []contractRoute
	var prefixes []string
	var heading string
	part := "IDEA.md API routes"
	var previous []string
	inFence := false
	inIDEAAPI := false
	inIDEAPages := false
	for index := 0; index < len(lines); index++ {
		line := lines[index]
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			heading = strings.ToLower(strings.TrimLeft(trimmed, "# "))
			if !ideaAPIOnly && strings.HasPrefix(trimmed, "# PART ") {
				part = strings.TrimPrefix(strings.TrimSpace(trimmed), "# ")
			}
			if ideaAPIOnly {
				switch strings.TrimSpace(strings.TrimLeft(trimmed, "#")) {
				case "API routes":
					inIDEAAPI, inIDEAPages = true, false
					part = "IDEA.md API routes"
				case "Page routes":
					inIDEAAPI, inIDEAPages = false, true
					part = "IDEA.md Page routes"
				default:
					if strings.Count(trimmed, "#") <= 3 {
						inIDEAAPI, inIDEAPages = false, false
					}
				}
			}
			previous = appendBounded(previous, trimmed)
			continue
		}
		if ideaAPIOnly && !inIDEAAPI && !inIDEAPages {
			previous = appendBounded(previous, trimmed)
			continue
		}
		if !strings.HasPrefix(trimmed, "|") {
			previous = appendBounded(previous, trimmed)
			continue
		}
		header := markdownCells(trimmed)
		pathColumn := headerColumn(header, "path", "endpoint", "route")
		methodColumn := headerColumn(header, "method", "methods")
		webActionColumn := headerColumn(header, "web action")
		webActions := webActionColumn >= 0
		if webActions {
			pathColumn = webActionColumn
		}
		if pathColumn < 0 || (!webActions && methodColumn < 0) || index+1 >= len(lines) || !isMarkdownSeparator(lines[index+1]) {
			previous = appendBounded(previous, trimmed)
			continue
		}
		intro := strings.ToLower(strings.Join(previous, " "))
		illustrative := strings.Contains(heading, "example") || strings.Contains(heading, "illustrative") || strings.Contains(intro, "illustrative route") || strings.Contains(intro, "illustrative example")
		index += 2
		for index < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[index]), "|") {
			cells := markdownCells(strings.TrimSpace(lines[index]))
			if pathColumn >= len(cells) || methodColumn >= len(cells) {
				index++
				continue
			}
			var path string
			var ok bool
			var methods []string
			var methodOK bool
			if webActions {
				value := strings.Trim(strings.TrimSpace(cells[pathColumn]), "`")
				method, route, found := strings.Cut(value, " ")
				if found {
					methods, methodOK = markdownMethods(method)
					path, ok = exactMarkdownPath("`" + route + "`")
				}
			} else {
				path, ok = exactMarkdownPath(cells[pathColumn])
				methods, methodOK = markdownMethods(cells[methodColumn])
			}
			if ok && methodOK && !illustrative {
				unavailableOptional := strings.Contains(path, "/agent/binaries/") && !agentEnabled
				for family, enabled := range externalAuthEnabled {
					if !enabled && strings.Contains(path, "/server/auth/"+family) {
						unavailableOptional = true
						break
					}
				}
				if path == "/server/auth/external/username" && !externalAuthEnabled["oidc"] && !externalAuthEnabled["ldap"] && !externalAuthEnabled["saml"] {
					unavailableOptional = true
				}
				if unavailableOptional {
					index++
					continue
				}
				rowDescription := strings.ToLower(strings.Join(cells, " "))
				optional := strings.Contains(heading, "optional") || strings.Contains(intro, "optional") || strings.Contains(rowDescription, "when server.") || strings.Contains(rowDescription, "when `") || strings.Contains(rowDescription, "mounted only while")
				if strings.Contains(rowDescription, "part 34 multi-user enabled") && !usersEnabled {
					optional = true
				}
				if strings.Contains(rowDescription, "part 35 organizations enabled") && !orgsEnabled {
					optional = true
				}
				if strings.Contains(heading, "scoped agents") || strings.Contains(heading, "agent management") {
					optional = !agentEnabled
				}
				for capability, enabled := range ideaCapabilities {
					if strings.Contains(rowDescription, capability+"`") || strings.Contains(rowDescription, capability+" is declared") {
						optional = !enabled
						break
					}
				}
				path = strings.ReplaceAll(path, "{api_version}", version)
				path = strings.ReplaceAll(path, "{admin_path}", adminPath)
				paths := []string{path}
				if strings.Contains(path, "/security/auth/{kind}") {
					paths = nil
					for _, kind := range []string{"oidc", "ldap", "saml"} {
						paths = append(paths, strings.ReplaceAll(path, "{kind}", kind))
					}
				} else if strings.Contains(path, "/security/locked-accounts/{kind}") {
					paths = nil
					for _, kind := range []string{"user", "admin"} {
						paths = append(paths, strings.ReplaceAll(path, "{kind}", kind))
					}
				} else if strings.Contains(path, "/security/auth/oidc") && strings.Contains(rowDescription, "also `ldap` and `saml`") {
					paths = append(paths, strings.Replace(path, "/oidc", "/ldap", 1), strings.Replace(path, "/oidc", "/saml", 1))
				}
				if strings.HasPrefix(path, "{base}") {
					switch {
					case strings.Contains(heading, "scoped agents") || strings.Contains(intro, "same endpoints for all scopes"):
						paths = []string{"/api/" + version + "/server/" + adminPath + "/agents" + strings.TrimPrefix(path, "{base}")}
						if usersEnabled {
							paths = append(paths, "/api/"+version+"/users/agents"+strings.TrimPrefix(path, "{base}"))
						}
						if orgsEnabled {
							paths = append(paths, "/api/"+version+"/orgs/{slug}/agents"+strings.TrimPrefix(path, "{base}"))
						}
					case strings.Contains(heading, "cli auto-update") || strings.Contains(intro, "cli auto-update"):
						paths = []string{"/api/" + version + strings.TrimPrefix(path, "{base}")}
					default:
						return nil, nil, fmt.Errorf("route table uses {base} outside the Scoped Agents API or CLI Auto-Update tables: %q", path)
					}
				}
				for _, expandedBase := range paths {
					for _, expanded := range expandOptionalPath(expandedBase) {
						if strings.HasSuffix(expanded, ".txt") {
							continue
						}
						if strings.HasSuffix(expanded, "/*") && len(methods) == 1 && methods[0] == "ALL" {
							prefixes = append(prefixes, normalizeContractPath(expanded, version, ideaAPIOnly))
							continue
						}
						if pathIsPrefix(expanded) {
							return nil, nil, fmt.Errorf("ALL is required for prefix route %q", expanded)
						}
						for _, method := range methods {
							pathForCompare := normalizeContractPath(expanded, version, ideaAPIOnly && !inIDEAPages)
							internal := isInternalContractPath(expanded)
							api := (ideaAPIOnly && !inIDEAPages) || isAPIRoute(expanded) || strings.Contains(rowDescription, "websocket")
							routes = append(routes, contractRoute{method: method, path: pathForCompare, optional: optional, internal: internal, page: !webActions && !api && !internal && isPageContractPath(expanded), api: api, part: part})
						}
					}
				}
			}
			index++
		}
		index--
		previous = nil
	}
	if !ideaAPIOnly {
		part := "AI.md"
		inFence := false
		inDelimitedTable := false
		for _, line := range lines {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "```") {
				inFence = !inFence
				continue
			}
			if inFence {
				continue
			}
			if strings.HasPrefix(trimmed, "# PART ") {
				part = strings.TrimPrefix(trimmed, "# ")
				inDelimitedTable = false
				continue
			}
			if !strings.HasPrefix(trimmed, "|") {
				inDelimitedTable = false
				continue
			}
			if isMarkdownSeparator(trimmed) {
				inDelimitedTable = true
				continue
			}
			if inDelimitedTable {
				continue
			}
			cells := markdownCells(trimmed)
			if len(cells) < 3 {
				continue
			}
			path, ok := exactMarkdownPath(cells[0])
			methods, methodOK := markdownMethods(cells[1])
			if !ok || !methodOK || !strings.HasPrefix(path, "/api/") {
				continue
			}
			path = strings.ReplaceAll(path, "{api_version}", version)
			path = strings.ReplaceAll(path, "{admin_path}", adminPath)
			optional := false
			for family, enabled := range externalAuthEnabled {
				if !enabled && strings.Contains(path, "/server/auth/"+family) {
					optional = true
					break
				}
			}
			if path == "/server/auth/external/username" && !externalAuthEnabled["oidc"] && !externalAuthEnabled["ldap"] && !externalAuthEnabled["saml"] {
				optional = true
			}
			paths := []string{path}
			if strings.Contains(path, "/security/auth/{kind}") {
				paths = nil
				for _, kind := range []string{"oidc", "ldap", "saml"} {
					if externalAuthEnabled[kind] {
						paths = append(paths, strings.ReplaceAll(path, "{kind}", kind))
					}
				}
				optional = len(paths) == 0
			} else if strings.Contains(path, "/security/locked-accounts/{kind}") {
				paths = []string{strings.ReplaceAll(path, "{kind}", "user"), strings.ReplaceAll(path, "{kind}", "admin")}
			}
			for _, method := range methods {
				for _, expanded := range paths {
					routes = append(routes, contractRoute{method: method, path: normalizeContractPath(expanded, version, false), optional: optional, api: true, part: part})
				}
			}
		}
		documentedFormPosts := []string{}
		setupPost := regexp.MustCompile("(?i)form POSTs the entered token as `setup_token` to `([^`]+)`")
		totpPosts := regexp.MustCompile("(?i)forms post to `([^`]+)`, `([^`]+)`, and `([^`]+)`")
		for _, match := range setupPost.FindAllStringSubmatch(markdown, -1) {
			documentedFormPosts = append(documentedFormPosts, match[1])
		}
		for _, match := range totpPosts.FindAllStringSubmatch(markdown, -1) {
			documentedFormPosts = append(documentedFormPosts, match[1:]...)
		}
		for _, path := range documentedFormPosts {
			path = strings.ReplaceAll(path, "{admin_path}", adminPath)
			routes = append(routes, contractRoute{method: http.MethodPost, path: normalizeContractPath(path, version, false), part: "PART 17: ADMIN PANEL"})
		}
	}
	return routes, prefixes, nil
}

func markdownCells(row string) []string {
	row = strings.TrimSpace(strings.TrimPrefix(strings.TrimSuffix(row, "|"), "|"))
	cells := strings.Split(row, "|")
	for index := range cells {
		cells[index] = strings.TrimSpace(cells[index])
	}
	return cells
}

func headerColumn(cells []string, names ...string) int {
	for index, cell := range cells {
		cell = strings.ToLower(strings.Trim(strings.ReplaceAll(cell, "*", ""), " `"))
		for _, name := range names {
			if cell == name {
				return index
			}
		}
	}
	return -1
}

func isMarkdownSeparator(row string) bool {
	for _, cell := range markdownCells(row) {
		cell = strings.Trim(cell, ":-")
		if cell != "" {
			return false
		}
	}
	return true
}

func exactMarkdownPath(cell string) (string, bool) {
	cell = strings.TrimSpace(cell)
	if len(cell) < 3 || cell[0] != '`' || cell[len(cell)-1] != '`' || strings.Count(cell, "`") != 2 {
		return "", false
	}
	path := cell[1 : len(cell)-1]
	path, _, _ = strings.Cut(path, "?")
	return path, strings.HasPrefix(path, "/") || strings.HasPrefix(path, "{base}")
}

func TestExactMarkdownPathTreatsQueryAsRequestParameters(t *testing.T) {
	path, ok := exactMarkdownPath("`/server/contact?security_id=...`")
	if !ok || path != "/server/contact" {
		t.Fatalf("exactMarkdownPath() = %q, %v; want /server/contact, true", path, ok)
	}
}

func TestConditionalRouteInventoryFollowsIDEACapabilities(t *testing.T) {
	markdown := "### OPTIONAL: Organization resources\n\n" +
		"| Endpoint | Method | Description |\n|----------|--------|-------------|\n" +
		"| `/api/{api_version}/orgs/{slug}/repos` | GET | `org_public_repositories` is declared in IDEA.md |\n"
	for _, test := range []struct {
		name    string
		enabled bool
		wantOpt bool
	}{{name: "undeclared capability", wantOpt: true}, {name: "declared capability", enabled: true, wantOpt: false}} {
		t.Run(test.name, func(t *testing.T) {
			routes, _, err := parseContractRouteTables(markdown, false, "v1", "administration", false, false, false, map[string]bool{}, map[string]bool{"org_public_repositories": test.enabled})
			if err != nil {
				t.Fatal(err)
			}
			if len(routes) != 1 || routes[0].optional != test.wantOpt {
				t.Fatalf("conditional routes = %+v, want optional=%v", routes, test.wantOpt)
			}
		})
	}
}

func markdownMethods(cell string) ([]string, bool) {
	cell = strings.ToUpper(strings.TrimSpace(cell))
	if cell == "ALL" {
		return []string{"ALL"}, true
	}
	var methods []string
	for _, part := range strings.FieldsFunc(cell, func(r rune) bool { return r == '/' || r == ',' }) {
		method := strings.TrimSpace(part)
		switch method {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
			methods = append(methods, method)
		default:
			return nil, false
		}
	}
	return methods, len(methods) != 0
}

func expandOptionalPath(path string) []string {
	start := strings.Index(path, "[")
	if start < 0 {
		return []string{path}
	}
	end := strings.Index(path[start:], "]")
	if end < 0 {
		return []string{path}
	}
	end += start
	without := path[:start] + path[end+1:]
	with := path[:start] + path[start+1:end] + path[end+1:]
	return append(expandOptionalPath(without), expandOptionalPath(with)...)
}

func pathIsPrefix(path string) bool {
	return strings.HasSuffix(path, "/*")
}

func normalizeContractPath(path, version string, ideaRoute bool) string {
	apiPrefix := "/api/" + version
	if ideaRoute && !strings.HasPrefix(path, "/api/") {
		path = apiPrefix + path
	}
	if path == apiPrefix {
		path = "/"
	} else if strings.HasPrefix(path, apiPrefix+"/") {
		path = strings.TrimPrefix(path, apiPrefix)
	}
	return normalizeParameterNames(path)
}

func normalizeRegisteredPath(path, version string) string {
	apiPrefix := "/api/" + version
	if path == apiPrefix {
		path = "/"
	} else if strings.HasPrefix(path, apiPrefix+"/") {
		path = strings.TrimPrefix(path, apiPrefix)
	}
	return normalizeParameterNames(path)
}

var parameterPattern = regexp.MustCompile(`\{[^{}]+\}`)

func normalizeParameterNames(path string) string {
	return parameterPattern.ReplaceAllString(path, "{}")
}

func isInternalContractPath(path string) bool {
	lower := strings.ToLower(path)
	return strings.HasPrefix(lower, "/debug") || strings.Contains(lower, "/metrics") || strings.Contains(lower, "/tor/control") || strings.Contains(lower, "/tor/hidden-service")
}

func mergeContractRoutes(routeSets ...[]contractRoute) map[string]contractRoute {
	merged := make(map[string]contractRoute)
	for _, routes := range routeSets {
		for _, route := range routes {
			key := routeKey(route.method, route.path)
			previous := merged[key]
			mergedPart := previous.part
			if mergedPart == "" || strings.HasPrefix(mergedPart, "IDEA.md") {
				mergedPart = route.part
			}
			merged[key] = contractRoute{method: route.method, path: route.path, optional: route.optional || previous.optional, internal: route.internal || previous.internal, page: route.page || previous.page, api: route.api || previous.api, part: mergedPart}
		}
	}
	return merged
}

func compareContractToPageRegistry(t *testing.T, expected map[string]contractRoute, registeredPages map[string]struct{}) {
	t.Helper()
	missing := make(map[string]string)
	for key, route := range expected {
		if !route.page {
			continue
		}
		method, _, _ := strings.Cut(key, " ")
		if method != http.MethodGet && method != http.MethodHead {
			continue
		}
		if _, ok := registeredPages[key]; !ok && !route.optional {
			missing[key] = route.part
		}
	}
	if len(missing) != 0 {
		t.Errorf("page registry/inventory drift: missing pages by source section: %s", formatRoutesByPart(missing))
	}
}

func compareContractToRouter(t *testing.T, expected map[string]contractRoute, prefixes []string, registered, registeredPages map[string]struct{}) {
	t.Helper()
	missing := make(map[string]string)
	var unexpected []string
	for key, route := range expected {
		if _, ok := registered[key]; !ok && !route.optional {
			missing[key] = route.part
		}
	}
	for key := range registered {
		if _, page := registeredPages[key]; page {
			continue
		}
		method, path, _ := strings.Cut(key, " ")
		if path == "/static" || strings.HasPrefix(path, "/static/") {
			continue
		}
		if !strings.HasPrefix(path, "/api/") && isNonPageRoute(path) {
			continue
		}
		if !strings.HasPrefix(path, "/api/") && path != "/mcp" && !strings.HasPrefix(path, "/") {
			continue
		}
		if _, ok := expected[key]; ok || hasPrefixRoute(path, prefixes) {
			continue
		}
		if isInternalContractPath(path) {
			continue
		}
		if method == "OPTIONS" {
			continue
		}
		unexpected = append(unexpected, key)
	}
	if len(missing) != 0 || len(unexpected) != 0 {
		t.Errorf("router/API inventory drift: missing registered routes by source section: %s; unlisted registered routes=%v", formatRoutesByPart(missing), sortedStrings(unexpected))
	}
	for _, prefix := range prefixes {
		found := false
		for key := range registered {
			_, path, _ := strings.Cut(key, " ")
			if pathUnderPrefix(path, prefix) {
				found = true
				if _, ok := expected[key]; !ok {
					t.Errorf("route %s under inventory prefix %s has no explicit inventory row", key, prefix)
				}
			}
		}
		if !found {
			t.Errorf("inventory prefix %s has no registered routes", prefix)
		}
	}
}

func compareContractToOpenAPI(t *testing.T, expected map[string]contractRoute, document map[string]any, adminPath string) {
	t.Helper()
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		t.Fatal("generated OpenAPI document has no paths object")
	}
	generated := make(map[string]struct{})
	for path, rawMethods := range paths {
		path = strings.ReplaceAll(path, "{admin_path}", adminPath)
		methods, ok := rawMethods.(map[string]any)
		if !ok {
			continue
		}
		for method := range methods {
			generated[routeKey(strings.ToUpper(method), normalizeParameterNames(path))] = struct{}{}
		}
	}
	if aliases, ok := document["x-unversioned-aliases"].(map[string]any); ok {
		for alias, targetValue := range aliases {
			target, ok := targetValue.(string)
			if !ok {
				continue
			}
			methods, ok := paths[target].(map[string]any)
			if !ok {
				continue
			}
			for method := range methods {
				generated[routeKey(strings.ToUpper(method), normalizeParameterNames(alias))] = struct{}{}
			}
		}
	}
	missing := make(map[string]string)
	var extra []string
	for key, route := range expected {
		if route.internal || route.optional || !route.api {
			continue
		}
		if _, ok := generated[key]; !ok {
			missing[key] = route.part
		}
	}
	for key := range generated {
		if _, ok := expected[key]; !ok {
			extra = append(extra, key)
		}
	}
	if len(missing) != 0 || len(extra) != 0 {
		t.Errorf("generated OpenAPI/inventory drift: missing operations by source section: %s; unlisted operations=%v", formatRoutesByPart(missing), sortedStrings(extra))
	}
}

func formatRoutesByPart(routes map[string]string) string {
	byPart := make(map[string][]string)
	for route, part := range routes {
		if part == "" {
			part = "Unclassified source"
		}
		byPart[part] = append(byPart[part], route)
	}
	parts := make([]string, 0, len(byPart))
	for part := range byPart {
		parts = append(parts, part)
	}
	sort.Strings(parts)
	var sections []string
	for _, part := range parts {
		sections = append(sections, part+"=["+strings.Join(sortedStrings(byPart[part]), ", ")+"]")
	}
	return strings.Join(sections, "; ")
}

func isAPIRoute(path string) bool {
	return strings.HasPrefix(path, "/api/") || path == "/api" || path == "/mcp"
}

func isPageContractPath(path string) bool {
	if isAPIRoute(path) || isInternalContractPath(path) || isNonPageRoute(path) {
		return false
	}
	return true
}

func routeKey(method, path string) string {
	return strings.ToUpper(method) + " " + path
}

func hasPrefixRoute(path string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if pathUnderPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func pathUnderPrefix(path, prefix string) bool {
	root := strings.TrimSuffix(prefix, "/*")
	return path == root || strings.HasPrefix(path, root+"/")
}

func appendBounded(lines []string, line string) []string {
	if strings.TrimSpace(line) == "" {
		return lines
	}
	lines = append(lines, line)
	if len(lines) > 4 {
		lines = lines[len(lines)-4:]
	}
	return lines
}

func sortedStrings(values []string) []string {
	sort.Strings(values)
	return values
}
