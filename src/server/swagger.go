package server

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/common/i18n"
	graphqlapi "github.com/webappsgo/usenexus/src/graphql"
	swaggerapi "github.com/webappsgo/usenexus/src/swagger"
)

//go:embed static/vendor/swagger-ui/* static/vendor/graphiql/* static/css/* static/js/* static/icons/* static/splash/*
var swaggerStaticFiles embed.FS

var swaggerStaticRoot = func() fs.FS {
	root, err := fs.Sub(swaggerStaticFiles, "static")
	if err != nil {
		panic(err)
	}
	return root
}()

var swaggerStaticAssets = map[string]struct{}{
	"css/common.css":                         {},
	"css/components.css":                     {},
	"css/public.css":                         {},
	"css/swagger-theme.css":                  {},
	"css/graphql-theme.css":                  {},
	"css/admin.css":                          {},
	"js/app.js":                              {},
	"js/docs-swagger.js":                     {},
	"js/docs-graphql.js":                     {},
	"js/email-template-editor.js":            {},
	"vendor/swagger-ui/swagger-ui-bundle.js": {},
	"vendor/swagger-ui/swagger-ui-standalone-preset.js": {},
	"vendor/swagger-ui/swagger-ui.css":                  {},
	"vendor/graphiql/graphiql-vendor.js":                {},
	"vendor/graphiql/graphiql.min.css":                  {},
	"icons/icon-16.png":                                 {}, "icons/icon-32.png": {}, "icons/icon-72.png": {},
	"icons/icon-96.png": {}, "icons/icon-128.png": {}, "icons/icon-144.png": {},
	"icons/icon-152.png": {}, "icons/icon-180.png": {}, "icons/icon-192.png": {},
	"icons/icon-384.png": {}, "icons/icon-512.png": {}, "icons/icon-maskable-192.png": {},
	"icons/icon-maskable-512.png": {}, "icons/favicon-16.png": {}, "icons/favicon-32.png": {}, "icons/shortcut-preferences.png": {},
	"icons/badge-72.png": {}, "splash/iphone-1179x2556.png": {}, "splash/iphone-1284x2778.png": {},
}

var swaggerPageTemplate = template.Must(template.New("swagger").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark light">
  <title>{{t .Lang "REST API documentation · usenexus"}}</title>
  <link rel="stylesheet" href="/static/css/common.css">
  <link rel="stylesheet" href="/static/css/components.css">
  <link rel="stylesheet" href="/static/css/public.css">
  <link rel="stylesheet" href="/static/vendor/swagger-ui/swagger-ui.css">
  <link rel="stylesheet" href="/static/css/swagger-theme.css">
  {{.Tracking}}
  <script defer src="/static/vendor/swagger-ui/swagger-ui-bundle.js"></script>
  <script defer src="/static/vendor/swagger-ui/swagger-ui-standalone-preset.js"></script>
  <script defer src="/static/js/docs-swagger.js"></script>
</head>
<body>
  
  <a class="skip-link" href="#main-content">{{t .Lang "Skip to main content"}}</a>
  <a class="skip-link" href="#main-navigation">{{t .Lang "Skip to navigation"}}</a>
  {{.ConsentBanner}}{{.AnnouncementBanners}}
  <input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="{{t .Lang "Toggle navigation"}}">
  <header class="site-header"><a href="/" class="site-brand">usenexus</a><nav id="main-navigation" class="nav-links" aria-label="{{t .Lang "Main navigation"}}"><a class="nav-link" href="/">{{t .Lang "Home"}}</a><a class="nav-link" href="/groups">{{t .Lang "Groups"}}</a></nav><label for="nav-toggle" class="nav-toggle" aria-label="{{t .Lang "Toggle navigation"}}">☰</label><div class="site-header-actions"><a href="/server/preferences" class="site-header-link" aria-label="{{t .Lang "common.preferences"}}">{{t .Lang "common.preferences"}}</a><form class="theme-toggle-form" action="/server/preferences" method="post"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><input type="hidden" name="theme" value="{{.NextTheme}}"><button class="theme-button" type="submit" aria-label="Switch theme (currently {{.Theme}})" title="Switch theme">{{.ThemeIcon}}</button></form></div>{{.HeaderHTML}}</header>
  <div class="nav-panel" id="nav-panel"><label for="nav-toggle" class="nav-close" aria-label="{{t .Lang "Close menu"}}">{{t .Lang "Close menu"}}</label><a class="nav-link" href="/">{{t .Lang "Home"}}</a><a class="nav-link" href="/groups">{{t .Lang "Groups"}}</a></div><label for="nav-toggle" class="nav-overlay"></label>
  <main id="main-content" class="site-main"><div class="container container-lg">
    <header class="page-header"><h1 class="page-title">{{t .Lang "REST API documentation"}}</h1><p class="page-lead">{{t .Lang "Explore the usenexus HTTP API and inspect its request and response formats."}}</p></header>
    <section class="section-card" aria-labelledby="swagger-explorer-title"><h2 id="swagger-explorer-title">{{t .Lang "Interactive API explorer"}}</h2>{{if .TextBrowser}}<p>{{t .Lang "The interactive explorer is unavailable in this text browser. Use the operation list or open the OpenAPI JSON specification."}} <a href="{{.SpecURL}}">{{t .Lang "OpenAPI JSON specification"}}</a></p><h3>{{t .Lang "API operations"}}</h3>{{template "swagger-operations" .}}{{else}}<div id="swagger-ui" data-spec-url="{{.SpecURL}}" aria-live="polite"></div>{{end}}</section>
    <noscript><section class="section-card" aria-labelledby="swagger-noscript-title"><h2 id="swagger-noscript-title">{{t .Lang "JavaScript is required for the interactive view"}}</h2><p>{{t .Lang "You can still read the OpenAPI JSON specification directly."}} <a href="{{.SpecURL}}">{{t .Lang "OpenAPI JSON specification"}}</a></p></section></noscript>
  </div></main>
  <footer class="site-footer">{{.FooterHTML}}<nav aria-label="{{t .Lang "Footer"}}"><a href="/server/about">{{t .Lang "About"}}</a><a href="/server/help">{{t .Lang "Help"}}</a><a href="/server/privacy">{{t .Lang "Privacy"}}</a><a href="/server/terms">{{t .Lang "Terms"}}</a><a href="/server/preferences">{{t .Lang "common.preferences"}}</a></nav><span>usenexus · {{t .Lang "Self-hosted Usenet and mailing-list bridge"}}</span></footer>
{{.TrackingNoscript}}
</body>
</html>
{{define "swagger-operations"}}<div class="table-wrapper"><table class="data-table"><caption>{{t .Lang "Available API operations"}}</caption><thead><tr><th scope="col">{{t .Lang "Method"}}</th><th scope="col">{{t .Lang "Path"}}</th><th scope="col">{{t .Lang "Summary"}}</th></tr></thead><tbody>{{range .Operations}}<tr><td>{{.Method}}</td><td><code>{{.Path}}</code></td><td>{{.Summary}}</td></tr>{{end}}</tbody></table></div>{{end}}`))

type swaggerOperation struct {
	Method  string
	Path    string
	Summary string
}

func (a *App) swaggerUI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	endpoint := "/api/" + a.configSnapshot().Server.APIVersion + "/server/swagger"
	document, err := a.openAPIDocument()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	theme := preferenceTheme(r)
	data := struct {
		SpecURL, Theme, NextTheme, ThemeIcon, CSRFToken, Lang, Dir string
		TextBrowser                                                bool
		Operations                                                 []swaggerOperation
		Tracking, TrackingNoscript, ConsentBanner                  template.HTML
		AnnouncementBanners, HeaderHTML, FooterHTML                template.HTML
	}{
		SpecURL: endpoint, Theme: theme, NextTheme: nextPreferenceTheme(theme), ThemeIcon: themeIcon(theme), CSRFToken: ensurePreferenceCSRF(w, r),
		Lang: requestLanguage(r), Dir: i18n.Direction(requestLanguage(r)), TextBrowser: isTextBrowser(r.UserAgent()), Operations: swaggerOperations(document),
		Tracking: a.trackingScriptMarkup(r), TrackingNoscript: a.trackingNoscriptMarkup(r),
		ConsentBanner: consentBannerHTML([]*App{a}, r, ensurePreferenceCSRF(w, r)), AnnouncementBanners: announcementBannersHTML([]*App{a}, r, ensurePreferenceCSRF(w, r)),
		HeaderHTML: infoOperatorHTML([]*App{a}, r, "header"), FooterHTML: infoOperatorHTML([]*App{a}, r, "footer"),
	}
	if err := swaggerPageTemplate.Execute(w, data); err != nil {
		if a.Logger != nil {
			a.Logger.Error("render Swagger UI page", "error", err)
		}
	}
}

func swaggerOperations(document map[string]any) []swaggerOperation {
	paths, _ := document["paths"].(map[string]any)
	pathNames := make([]string, 0, len(paths))
	for pathName := range paths {
		pathNames = append(pathNames, pathName)
	}
	sort.Strings(pathNames)
	operations := make([]swaggerOperation, 0)
	for _, pathName := range pathNames {
		methods, _ := paths[pathName].(map[string]any)
		methodNames := make([]string, 0, len(methods))
		for method := range methods {
			methodNames = append(methodNames, method)
		}
		sort.Strings(methodNames)
		for _, method := range methodNames {
			operation, _ := methods[method].(map[string]any)
			if operation == nil {
				continue
			}
			summary, _ := operation["summary"].(string)
			operations = append(operations, swaggerOperation{Method: strings.ToUpper(method), Path: pathName, Summary: summary})
		}
	}
	return operations
}

func isTextBrowser(userAgent string) bool {
	userAgent = strings.ToLower(userAgent)
	for _, browser := range []string{"lynx", "w3m", "links/", "elinks", "browsh"} {
		if strings.Contains(userAgent, browser) {
			return true
		}
	}
	return false
}

func (a *App) swaggerStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/static/")
	name = path.Clean(name)
	if name == "." || strings.HasPrefix(name, "../") {
		http.NotFound(w, r)
		return
	}
	if _, allowed := swaggerStaticAssets[name]; !allowed {
		http.NotFound(w, r)
		return
	}
	content, err := fs.ReadFile(swaggerStaticRoot, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	contentType := mime.TypeByExtension(path.Ext(name))
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", contentType)
	if r.URL.Query().Get("v") == a.assetStamp() {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("ETag", `"`+a.assetStamp()+`"`)
		if r.Header.Get("If-None-Match") == `"`+a.assetStamp()+`"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	http.ServeContent(w, r, path.Base(name), time.Time{}, bytes.NewReader(content))
}

func (a *App) generatedThemeCSS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	mode := preferenceTheme(r)
	var content string
	switch strings.TrimPrefix(path.Clean(r.URL.Path), "/static/css/") {
	case "swagger-theme.css":
		content = string(swaggerapi.ThemeStyles(mode))
	case "graphql-theme.css":
		content = graphqlapi.ThemeStyles(mode)
	default:
		http.NotFound(w, r)
		return
	}
	data := []byte(content)
	etag := `"` + fmt.Sprintf("%x", sha256.Sum256(data)) + `"`
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Vary", "Cookie")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(data)
}
