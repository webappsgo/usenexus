package server

import (
	"context"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) adminTrackingPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	settings := a.configSnapshot().Server.Tracking
	message, code := "", http.StatusOK
	if r.Method == http.MethodPost {
		if parseLimitedForm(w, r, 4096) != nil || !a.validSessionCSRF(r, session) {
			message, code = "The form expired or could not be read.", http.StatusForbidden
		} else {
			settings = config.TrackingConfig{Type: strings.TrimSpace(r.FormValue("type")), ID: strings.TrimSpace(r.FormValue("site_id")), URL: strings.TrimSpace(r.FormValue("url"))}
			if err := config.ValidateTracking(&settings); err != nil {
				message, code = err.Error(), http.StatusUnprocessableEntity
			} else if err := config.SaveTrackingSettings(a.ConfigPath, settings); err != nil {
				a.Logger.Error("save analytics tracking settings", "error", err)
				message, code = "Tracking settings could not be saved.", http.StatusServiceUnavailable
			} else {
				a.updateConfig(func(cfg *appConfig) { cfg.Server.Tracking = settings })
				a.recordAudit(r, audit.Entry{Event: "configuration.tracking_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
				message = "Tracking settings saved."
			}
		}
	}
	a.renderAdminTracking(w, r, session, settings, message, code)
}

func (a *App) adminTrackingTest(w http.ResponseWriter, r *http.Request) {
	session, _, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if parseLimitedForm(w, r, 4096) != nil || !a.validSessionCSRF(r, session) {
		a.renderAdminTracking(w, r, session, a.configSnapshot().Server.Tracking, "The form expired or could not be read.", http.StatusForbidden)
		return
	}
	settings := config.TrackingConfig{Type: strings.TrimSpace(r.FormValue("type")), ID: strings.TrimSpace(r.FormValue("site_id")), URL: strings.TrimSpace(r.FormValue("url"))}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	if err := trackingTest(ctx, settings); err != nil {
		a.renderAdminTracking(w, r, session, settings, "Connection test failed: "+err.Error(), http.StatusUnprocessableEntity)
		return
	}
	a.renderAdminTracking(w, r, session, settings, "Connection test succeeded.", http.StatusOK)
}

func (a *App) renderAdminTracking(w http.ResponseWriter, r *http.Request, session store.Session, settings config.TrackingConfig, message string, status int) {
	csrf := ""
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = cookie.Value
	}
	types := []struct{ Value, Label string }{{"google", "Google Analytics"}, {"matomo", "Matomo"}, {"piwik", "Piwik"}, {"owa", "Open Web Analytics"}, {"fathom", "Fathom"}, {"plausible", "Plausible"}, {"umami", "Umami"}, {"simple", "Simple Analytics"}, {"cloudflare", "Cloudflare Web Analytics"}}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	visible := settings.Type == "matomo" || settings.Type == "piwik" || settings.Type == "owa" || settings.Type == "umami" || settings.Type == "fathom" || settings.Type == "plausible"
	_, admin, ok := a.currentAdmin(r)
	username := ""
	if ok {
		username = admin.Username
	}
	language := requestLanguage(r)
	_ = adminTrackingTemplate.Execute(w, struct {
		AdminPath, CSRF, Message, Username, Lang, Dir, Theme string
		Settings                                             config.TrackingConfig
		Types                                                []struct{ Value, Label string }
		Preview                                              string
		URLVisible                                           bool
	}{
		AdminPath: a.configSnapshot().Server.AdminPath, CSRF: csrf, Message: message, Username: username,
		Lang: language, Dir: i18n.Direction(language), Theme: a.adminPreferenceTheme(r),
		Settings: settings, Types: types, Preview: trackingPreview(settings), URLVisible: visible,
	})
}

var adminTrackingTemplate = template.Must(template.New("admin-tracking").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark light"><title>{{t .Lang "Analytics tracking"}} · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/admin.css"></head>
<body>
<a class="skip-link" href="#main-content">{{t .Lang "Skip to main content"}}</a><a class="skip-link" href="#admin-navigation">{{t .Lang "Skip to navigation"}}</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="{{t .Lang "Toggle administration navigation"}}">
<header class="topbar"><label for="nav-toggle" class="nav-toggle" aria-label="{{t .Lang "Toggle administration navigation"}}">☰</label><a href="/server/{{.AdminPath}}" class="site-brand">usenexus</a><span class="status status-ok" aria-label="{{tf .Lang "Signed in as {username}" "username" .Username}}">{{.Username}}</span><form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">{{t .Lang "Sign out"}}</button></form></header>
<div class="grid"><nav id="admin-navigation" class="sidebar" aria-label="{{t .Lang "Administration"}}"><label for="nav-toggle" class="nav-close" aria-label="{{t .Lang "Close administration navigation"}}">{{t .Lang "Close"}}</label><a class="dropdown-item" href="/server/{{.AdminPath}}">{{t .Lang "Dashboard"}}</a><strong>{{t .Lang "Server"}}</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/groups">{{t .Lang "Groups"}}</a><a class="dropdown-item" href="/server/{{.AdminPath}}/users">{{t .Lang "Users"}}</a><a class="dropdown-item" href="/server/{{.AdminPath}}/domains">{{t .Lang "Domains"}}</a><a class="dropdown-item" href="/server/{{.AdminPath}}/scheduler">{{t .Lang "Scheduler"}}</a><a class="dropdown-item" href="/server/{{.AdminPath}}/email">{{t .Lang "Email"}}</a><a class="dropdown-item" href="/server/{{.AdminPath}}/backup">{{t .Lang "Backup"}}</a><a class="dropdown-item" href="/server/{{.AdminPath}}/nodes">{{t .Lang "Cluster nodes"}}</a><strong>{{t .Lang "Security"}}</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/security">{{t .Lang "Security"}}</a></nav>
<main id="main-content" class="site-main"><div class="container container-lg"><header class="page-header"><nav class="breadcrumb" aria-label="{{t .Lang "Breadcrumb"}}"><a href="/server/{{.AdminPath}}">{{t .Lang "Administration"}}</a></nav><h1 class="page-title">{{t .Lang "Analytics tracking"}}</h1><p class="page-lead">{{t .Lang "Configure the optional analytics provider. Tracking runs only after a visitor grants analytics consent."}}</p></header>
{{if .Message}}<p class="alert alert-info" role="status">{{.Message}}</p>{{end}}
<section class="section-card" aria-labelledby="tracking-settings-heading"><h2 id="tracking-settings-heading">{{t .Lang "Tracking settings"}}</h2><form method="post" action="/server/{{.AdminPath}}/tracking"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="tracking-type">{{t .Lang "Analytics type"}}</label><select class="input" id="tracking-type" name="type"><option value=""{{if eq .Settings.Type ""}} selected{{end}}>{{t .Lang "None"}}</option>{{range .Types}}<option value="{{.Value}}"{{if eq $.Settings.Type .Value}} selected{{end}}>{{.Label}}</option>{{end}}</select><label for="tracking-id">{{t .Lang "Tracking/site ID"}}</label><input class="input" id="tracking-id" name="site_id" value="{{.Settings.ID}}" maxlength="256">{{if .URLVisible}}<label for="tracking-url">{{t .Lang "Analytics URL"}}</label><input class="input" id="tracking-url" name="url" type="url" value="{{.Settings.URL}}" maxlength="2048">{{end}}<div class="form-actions"><button class="btn btn-primary" type="submit">{{t .Lang "Save settings"}}</button><button class="btn btn-secondary" type="submit" formaction="/server/{{.AdminPath}}/tracking/test">{{t .Lang "Test connection"}}</button></div></form></section>
<section class="section-card" aria-labelledby="tracking-preview-heading"><h2 id="tracking-preview-heading">{{t .Lang "Generated script preview"}}</h2><pre><code>{{.Preview}}</code></pre></section>
</div></main></div><footer class="admin-footer"><div class="admin-footer-content"><span><a href="/server/{{.AdminPath}}/info">{{t .Lang "usenexus server information"}}</a></span><span class="admin-footer-separator">·</span><span>{{t .Lang "Server administration"}}</span></div></footer>
</body>
</html>`))

func trackingPreview(cfg config.TrackingConfig) string {
	t := trackingFor(cfg)
	out := t.tags
	if t.body != "" {
		out += `<script async src="/server/tracking.js"></script>`
	}
	return out
}
