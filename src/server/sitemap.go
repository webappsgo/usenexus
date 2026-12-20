package server

import (
	"encoding/xml"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/webappsgo/usenexus/src/config"
)

const sitemapNamespace = "http://www.sitemaps.org/schemas/sitemap/0.9"
const sitemapURLLimit = 50000

var errSitemapPageNotFound = errors.New("sitemap page not found")

type sitemapDocument struct {
	XMLName xml.Name      `xml:"urlset"`
	XMLNS   string        `xml:"xmlns,attr"`
	URLs    []sitemapItem `xml:"url"`
}

type sitemapItem struct {
	Location   string `xml:"loc"`
	LastMod    string `xml:"lastmod,omitempty"`
	ChangeFreq string `xml:"changefreq,omitempty"`
	Priority   string `xml:"priority,omitempty"`
}

type sitemapMetadata struct {
	Priority  string
	Frequency string
	LastMod   string
}

type sitemapIndexDocument struct {
	XMLName  xml.Name           `xml:"sitemapindex"`
	XMLNS    string             `xml:"xmlns,attr"`
	Sitemaps []sitemapIndexItem `xml:"sitemap"`
}

type sitemapIndexItem struct {
	Location string `xml:"loc"`
}

func (a *App) renderSitemap(r *http.Request, page int) ([]byte, error) {
	if _, ok := a.BuildAbsoluteURL(r, "/sitemap.xml"); !ok {
		return nil, errPublicOriginUnavailable
	}
	if a.Store == nil {
		return nil, errors.New("sitemap database is unavailable")
	}
	router := a.routerSnapshot()
	if router == nil {
		return nil, errors.New("sitemap route registry is unavailable")
	}
	routes, err := pageRegistry(router)
	if err != nil {
		return nil, errors.New("sitemap routes could not be collected")
	}
	paths := make(map[string]sitemapMetadata, len(routes))
	cfg := a.configSnapshot()
	adminPath := "/server/" + strings.Trim(cfg.Server.AdminPath, "/")
	for route := range routes {
		method, path, ok := strings.Cut(route, " ")
		if !ok || method != http.MethodGet || !isPublicSitemapPage(path) || path == "/orgs" && !cfg.Server.Orgs.Enabled || strings.ContainsAny(path, "{}*") ||
			path == "/server/contact" || strings.HasPrefix(path, "/server/security/report/") ||
			path == adminPath || strings.HasPrefix(path, adminPath+"/") ||
			path == "/server/auth" || strings.HasPrefix(path, "/server/auth/") ||
			!robotsAllowsPath(path, cfg.Web.Robots) {
			continue
		}
		priority := "0.8"
		changeFrequency := "weekly"
		switch path {
		case "/":
			priority = "1.0"
			changeFrequency = "daily"
		case "/groups":
			priority = "0.8"
		case "/server/docs/swagger", "/server/docs/graphql":
			priority = "0.7"
		}
		paths[path] = sitemapMetadata{Priority: priority, Frequency: changeFrequency}
	}
	groups, err := a.Store.ListGroups(r.Context())
	if err != nil {
		return nil, errors.New("sitemap public groups could not be listed")
	}
	for _, group := range groups {
		if group.Visibility != "public" {
			continue
		}
		path := "/groups/" + url.PathEscape(group.Name)
		if robotsAllowsPath(path, cfg.Web.Robots) {
			paths[path] = sitemapMetadata{Priority: "0.8", Frequency: "weekly"}
		}
	}
	if cfg.Server.Orgs.Enabled {
		organizations, err := a.Store.ListOrganizations(r.Context(), "", false)
		if err != nil {
			return nil, errors.New("sitemap public organizations could not be listed")
		}
		for _, organization := range organizations {
			if organization.Visibility != "public" {
				continue
			}
			path := "/orgs/" + url.PathEscape(organization.Slug)
			if robotsAllowsPath(path, cfg.Web.Robots) {
				paths[path] = sitemapMetadata{Priority: "0.8", Frequency: "weekly"}
			}
		}
	}
	const profilePageSize = 500
	for offset := 0; ; offset += profilePageSize {
		usernames, err := a.Store.ListPublicUsernames(r.Context(), profilePageSize, offset)
		if err != nil {
			return nil, errors.New("sitemap public profiles could not be listed")
		}
		for _, username := range usernames {
			path := "/users/" + url.PathEscape(username)
			if robotsAllowsPath(path, cfg.Web.Robots) {
				paths[path] = sitemapMetadata{Priority: "0.6", Frequency: "weekly"}
			}
		}
		if len(usernames) < profilePageSize {
			break
		}
	}
	articles, err := a.Store.ListPublicArticleSitemapEntries(r.Context())
	if err != nil {
		return nil, errors.New("sitemap public articles could not be listed")
	}
	for _, article := range articles {
		path := "/articles/" + url.PathEscape(article.MessageID)
		if robotsAllowsPath(path, cfg.Web.Robots) {
			paths[path] = sitemapMetadata{
				Priority: "0.6", Frequency: "weekly",
				LastMod: article.CreatedAt.UTC().Format("2006-01-02"),
			}
		}
	}

	ordered := make([]string, 0, len(paths))
	for path := range paths {
		ordered = append(ordered, path)
	}
	sort.Strings(ordered)
	document := sitemapDocument{XMLNS: sitemapNamespace, URLs: make([]sitemapItem, 0, len(ordered))}
	for _, path := range ordered {
		location, absolute := a.BuildAbsoluteURL(r, path)
		if !absolute {
			return nil, errPublicOriginUnavailable
		}
		metadata := paths[path]
		document.URLs = append(document.URLs, sitemapItem{
			Location: location, LastMod: metadata.LastMod,
			Priority: metadata.Priority, ChangeFreq: metadata.Frequency,
		})
	}
	limit := effectiveSitemapURLLimit(a.configSnapshot().Server.SEO.Sitemap.MaxURLs)
	if page == 0 && sitemapPageCount(len(document.URLs), limit) > 0 {
		return a.renderSitemapIndex(r, len(document.URLs), limit)
	}
	if page > 0 {
		start, end, ok := sitemapPageRange(len(document.URLs), page, limit)
		if !ok {
			return nil, errSitemapPageNotFound
		}
		document.URLs = document.URLs[start:end]
	}
	body, err := xml.Marshal(document)
	if err != nil {
		return nil, errors.New("sitemap could not be encoded")
	}
	return append([]byte(xml.Header), body...), nil
}

func isPublicSitemapPage(path string) bool {
	switch path {
	case "/", "/groups", "/orgs", "/users/search",
		"/server/about", "/server/help", "/server/help/mcp",
		"/server/security", "/server/security/policy", "/server/security/thanks",
		"/server/privacy", "/server/dpo", "/server/terms",
		"/server/docs/swagger", "/server/docs/graphql":
		return true
	default:
		return false
	}
}

func effectiveSitemapURLLimit(configured int) int {
	if configured < 1 || configured > sitemapURLLimit {
		return sitemapURLLimit
	}
	return configured
}

func sitemapPageCount(itemCount, configuredLimit int) int {
	limit := effectiveSitemapURLLimit(configuredLimit)
	if itemCount <= limit {
		return 0
	}
	return (itemCount + limit - 1) / limit
}

func sitemapPageRange(itemCount, page, configuredLimit int) (int, int, bool) {
	limit := effectiveSitemapURLLimit(configuredLimit)
	pageCount := sitemapPageCount(itemCount, limit)
	if pageCount == 0 || page < 1 || page > pageCount {
		return 0, 0, false
	}
	start := (page - 1) * limit
	end := start + limit
	if end > itemCount {
		end = itemCount
	}
	return start, end, true
}

func (a *App) renderSitemapIndex(r *http.Request, itemCount, maxURLs int) ([]byte, error) {
	pageCount := sitemapPageCount(itemCount, maxURLs)
	index := sitemapIndexDocument{XMLNS: sitemapNamespace, Sitemaps: make([]sitemapIndexItem, 0, pageCount)}
	for page := 1; page <= pageCount; page++ {
		location, ok := a.BuildAbsoluteURL(r, "/sitemap-"+strconv.Itoa(page)+".xml")
		if !ok {
			return nil, errPublicOriginUnavailable
		}
		index.Sitemaps = append(index.Sitemaps, sitemapIndexItem{Location: location})
	}
	body, err := xml.Marshal(index)
	if err != nil {
		return nil, errors.New("sitemap index could not be encoded")
	}
	return append([]byte(xml.Header), body...), nil
}

func robotsAllowsPath(path string, rules config.RobotsConfig) bool {
	bestSpecificity := -1
	allowed := true
	for _, rule := range rules.Allow {
		if specificity, matches := robotsRuleSpecificity(rule, path); matches && specificity >= bestSpecificity {
			bestSpecificity = specificity
			allowed = true
		}
	}
	for _, rule := range rules.Deny {
		if specificity, matches := robotsRuleSpecificity(rule, path); matches && specificity > bestSpecificity {
			bestSpecificity = specificity
			allowed = false
		}
	}
	return allowed
}

func robotsRuleSpecificity(rule, path string) (int, bool) {
	rule = strings.TrimSpace(rule)
	if rule == "" {
		return 0, false
	}
	exact := strings.HasSuffix(rule, "$")
	if exact {
		rule = strings.TrimSuffix(rule, "$")
	}
	specificity := len(strings.ReplaceAll(rule, "*", ""))
	if !strings.Contains(rule, "*") {
		if exact {
			return specificity, path == rule
		}
		return specificity, strings.HasPrefix(path, rule)
	}
	parts := strings.Split(rule, "*")
	position := 0
	for index, part := range parts {
		if part == "" {
			continue
		}
		found := strings.Index(path[position:], part)
		if found < 0 || index == 0 && found != 0 {
			return specificity, false
		}
		position += found + len(part)
	}
	if exact {
		return specificity, position == len(path)
	}
	return specificity, true
}
