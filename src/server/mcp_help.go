package server

import (
	"html/template"
	"net/http"
	"strings"

	"github.com/webappsgo/usenexus/src/common/i18n"
)

type mcpHelpTool struct {
	Name        string
	Description string
	HTML        template.HTML
}

type mcpHelpData struct {
	Endpoint, AliasAPI, AliasRoot                              string
	ClaudeCommand, ClientJSON                                  string
	Project                                                    template.HTML
	ProjectMarkdown                                            string
	Tools                                                      []mcpHelpTool
	Theme, NextTheme, ThemeIcon                                string
	PageLang, PageDir, CSRF                                    string
	Tracking, TrackingNoscript                                 template.HTML
	ConsentBanner, AnnouncementBanners, HeaderHTML, FooterHTML template.HTML
}

var mcpHelpTemplate = template.Must(template.New("mcp-help").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html>
<html lang="{{.PageLang}}" dir="{{.PageDir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><meta name="description" content="Connect MCP clients to usenexus with a dedicated bearer token."><title>MCP connection help · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/public.css"><script defer src="/static/js/app.js"></script></head><body><a class="skip-link" href="#main-content">Skip to main content</a><a class="skip-link" href="#main-navigation">Skip to navigation</a>{{.ConsentBanner}}{{.AnnouncementBanners}}<input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="Toggle navigation"><header class="site-header"><a href="/" class="site-brand">usenexus</a><nav id="main-navigation" class="nav-links" aria-label="Main navigation"><a class="nav-link" href="/">Home</a><a class="nav-link" href="/groups">Groups</a></nav><label for="nav-toggle" class="nav-toggle" aria-label="Toggle navigation">☰</label><div class="site-header-actions"><a href="/server/preferences" class="site-header-link">Preferences</a><form class="theme-toggle-form" action="/server/preferences" method="post"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="theme" value="{{.NextTheme}}"><button class="theme-button" type="submit" aria-label="Switch theme (currently {{.Theme}})" title="Switch theme">{{.ThemeIcon}}</button></form></div>{{.HeaderHTML}}</header><div class="nav-panel" id="nav-panel"><label for="nav-toggle" class="nav-close" aria-label="Close menu">Close</label><a class="nav-link" href="/">Home</a><a class="nav-link" href="/groups">Groups</a></div><label for="nav-toggle" class="nav-overlay"></label><main id="main-content" class="site-main"><div class="container container-lg"><header class="page-header"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="/server/help">← Help</a></nav><h1 class="page-title">MCP connection help</h1><p class="page-lead">Connect an MCP client to this server and understand the tools available to your token.</p></header>
<section class="section-card" id="overview" aria-labelledby="overview-heading"><h2 id="overview-heading">What this is</h2><p>This application is a remote MCP server over Streamable HTTP. Every API operation it defines, including authenticated create, read, update, and delete operations, is available as a tool. Every request carries a token, and the token decides which tools are available.</p></section>
<section class="section-card" id="endpoint" aria-labelledby="endpoint-heading"><h2 id="endpoint-heading">Endpoint</h2><p>Canonical endpoint: <code id="mcp-endpoint" class="long-string">{{.Endpoint}}</code> <button type="button" class="btn btn-secondary" data-copy-target="mcp-endpoint">Copy</button></p><p>Aliases: <code>{{.AliasAPI}}</code> and <code>{{.AliasRoot}}</code>.</p></section>
<section class="section-card" id="authentication" aria-labelledby="authentication-heading"><h2 id="authentication-heading">Authentication</h2><p>Send <code>Authorization: Bearer {token}</code> using the same token as the REST API. Every MCP request requires a token; anonymous MCP access is unavailable. Create a dedicated named token for each client with the narrowest useful scope and an expiry. Use an <code>adm_</code> token only for a server-admin tool.</p></section>
<section class="section-card" id="connect" aria-labelledby="connect-heading"><h2 id="connect-heading">Connect a client</h2><h3>Claude Code</h3><div class="code-block"><pre><code id="mcp-claude">{{.ClaudeCommand}}</code></pre><button type="button" class="btn btn-secondary" data-copy-target="mcp-claude">Copy</button></div><h3>Generic client configuration</h3><div class="code-block"><pre><code id="mcp-json">{{.ClientJSON}}</code></pre><button type="button" class="btn btn-secondary" data-copy-target="mcp-json">Copy</button></div><h3>Verify with curl</h3><div class="code-block"><pre><code id="mcp-curl">curl -sS {{.Endpoint}} \
  -H 'Authorization: Bearer $MCP_TOKEN' \
  -H 'Content-Type: application/json' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/list' \
  --data '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}'</code></pre><button type="button" class="btn btn-secondary" data-copy-target="mcp-curl">Copy</button></div></section>
<section class="section-card" id="tools" aria-labelledby="tools-heading"><h2 id="tools-heading">Tools</h2>{{if .Tools}}<div class="table-wrapper"><table class="data-table"><caption>Available tools</caption><thead><tr><th scope="col">Tool</th><th scope="col">Description</th></tr></thead><tbody>{{range .Tools}}<tr><td><code>{{.Name}}</code></td><td>{{.HTML}}</td></tr>{{end}}</tbody></table></div>{{else}}<p>No tools are available to a standard non-operator token.</p>{{end}}<p>Operator tokens may see additional tools.</p></section>
<section class="section-card" id="limits" aria-labelledby="limits-heading"><h2 id="limits-heading">Behavior and limits</h2><p>POST only; no sessions; the same rate limits and audit as the API; request Origin is validated. Supported MCP protocol revision: <code>2026-07-28</code>.</p></section>
<section class="section-card" id="troubleshooting" aria-labelledby="troubleshooting-heading"><h2 id="troubleshooting-heading">Troubleshooting</h2><div class="table-wrapper"><table class="data-table"><caption>Common MCP response statuses</caption><thead><tr><th scope="col">Status</th><th scope="col">Cause and fix</th></tr></thead><tbody><tr><th scope="row">400</th><td>Protocol-version or MCP header mismatch. Use protocol revision 2026-07-28 and matching body metadata and headers.</td></tr><tr><th scope="row">401</th><td>Token missing, invalid, or expired. Send a valid Bearer token in the Authorization header; the response includes WWW-Authenticate: Bearer.</td></tr><tr><th scope="row">403</th><td>Origin is not allowed or token scope does not permit the operation. Use a configured origin and a token with an appropriate scope.</td></tr><tr><th scope="row">405</th><td>GET and DELETE are not supported. Send MCP requests with POST.</td></tr></tbody></table></div></section>
<section class="section-card" id="project" aria-labelledby="project-heading"><h2 id="project-heading">usenexus</h2>{{.Project}}</section></div></main><footer class="site-footer">{{.FooterHTML}}<nav aria-label="Footer"><a href="/server/about">About</a><a href="/server/help">Help</a><a href="/server/privacy">Privacy</a><a href="/server/terms">Terms</a><a href="/server/preferences">Preferences</a></nav><span>usenexus</span></footer></body></html>`))

func (a *App) mcpHelpData(r *http.Request) (mcpHelpData, error) {
	endpoint := a.BuildURL(r, "/api/"+a.configSnapshot().Server.APIVersion+"/server/mcp")
	apiAlias := a.BuildURL(r, "/api/mcp")
	rootAlias := a.BuildURL(r, "/mcp")
	tools, err := a.mcpTools(r, "read-write", false)
	if err != nil {
		return mcpHelpData{}, err
	}
	publicTools := make([]mcpHelpTool, 0, len(tools))
	for _, tool := range tools {
		publicTools = append(publicTools, mcpHelpTool{Name: tool.Name, Description: tool.Description, HTML: renderSafeMarkdown(tool.Description)})
	}
	claude := "claude mcp add --transport http usenexus " + endpoint + " --header \"Authorization: Bearer $MCP_TOKEN\""
	clientJSON := "{\n  \"mcpServers\": {\n    \"usenexus\": {\n      \"type\": \"http\",\n      \"url\": \"" + endpoint + "\",\n      \"headers\": { \"Authorization\": \"Bearer $MCP_TOKEN\" }\n    }\n  }\n}"
	project := strings.TrimSpace(a.configSnapshot().Server.Pages.Help.MCP)
	if project == "" {
		project = "usenexus connects NNTP newsgroups and mailing lists through one article archive. List public groups with GET /groups, inspect recent posts with GET /groups/{group}/articles, and retrieve an article by Message-ID with GET /articles/{message_id}."
	}
	return mcpHelpData{Endpoint: endpoint, AliasAPI: apiAlias, AliasRoot: rootAlias, ClaudeCommand: claude, ClientJSON: clientJSON, Project: renderSafeMarkdown(project), ProjectMarkdown: project, Tools: publicTools, Theme: preferenceTheme(r), NextTheme: nextPreferenceTheme(preferenceTheme(r)), ThemeIcon: themeIcon(preferenceTheme(r)), PageLang: requestLanguage(r), PageDir: i18n.Direction(requestLanguage(r))}, nil
}

func (a *App) mcpHelp(w http.ResponseWriter, r *http.Request) {
	data, err := a.mcpHelpData(r)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	data.CSRF = ensurePreferenceCSRF(w, r)
	data.Tracking = a.trackingScriptMarkup(r)
	data.TrackingNoscript = a.trackingNoscriptMarkup(r)
	data.ConsentBanner = consentBannerHTML([]*App{a}, r, data.CSRF)
	data.AnnouncementBanners = announcementBannersHTML([]*App{a}, r, data.CSRF)
	data.HeaderHTML = infoOperatorHTML([]*App{a}, r, "header")
	data.FooterHTML = infoOperatorHTML([]*App{a}, r, "footer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := mcpHelpTemplate.Execute(w, data); err != nil && a.Logger != nil {
		a.Logger.Error("render MCP help page", "error", err)
	}
}

func (a *App) mcpHelpJSON(w http.ResponseWriter, r *http.Request) {
	data, err := a.mcpHelpData(r)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	tools := make([]map[string]string, 0, len(data.Tools))
	for _, tool := range data.Tools {
		tools = append(tools, map[string]string{"name": tool.Name, "description": tool.Description})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"enabled": true,
		"url":     data.Endpoint,
		"aliases": []string{data.AliasAPI, data.AliasRoot},
		"auth":    map[string]string{"scheme": "Bearer"},
		"tools":   tools,
		"project": data.ProjectMarkdown,
	}})
}
