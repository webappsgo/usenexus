package server

import (
	"html/template"
	"net/http"
	"runtime"

	"github.com/webappsgo/usenexus/src/common/i18n"
)

type serverInfoAdminData struct {
	AdminPath   string
	BuildCommit string
	BuildDate   string
	Database    string
	GoVersion   string
	Mode        string
	OS          string
	Arch        string
	Theme       string
	Lang        string
	Dir         string
	NextTheme   string
	ThemeIcon   string
	GuestCSRF   string
	CSRF        string
	Username    string
	Version     string
}

var serverInfoAdminTemplate = template.Must(template.New("server-info-admin").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><title>Server information · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/admin.css"></head><body><a class="skip-link" href="#main-content">Skip to main content</a><a class="skip-link" href="#admin-navigation">Skip to navigation</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="Toggle administration navigation"><header class="topbar"><label for="nav-toggle" class="nav-toggle" aria-label="Toggle administration navigation">☰</label><a href="/server/{{.AdminPath}}" class="site-brand">usenexus</a><span class="status status-ok" aria-label="Signed in as {{.Username}}">{{.Username}}</span><form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Sign out</button></form></header><div class="grid"><nav id="admin-navigation" class="sidebar" aria-label="Administration"><label for="nav-toggle" class="nav-toggle" aria-label="Close administration navigation">Close</label><a class="dropdown-item" href="/server/{{.AdminPath}}">Dashboard</a><strong>Server</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/groups">Groups</a><a class="dropdown-item" href="/server/{{.AdminPath}}/users">Users</a><a class="dropdown-item" href="/server/{{.AdminPath}}/domains">Domains</a><a class="dropdown-item" href="/server/{{.AdminPath}}/scheduler">Scheduler</a><a class="dropdown-item" href="/server/{{.AdminPath}}/email">Email</a><a class="dropdown-item" href="/server/{{.AdminPath}}/backup">Backup</a><a class="dropdown-item" href="/server/{{.AdminPath}}/info">Information</a><strong>Security</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/security/ratelimit">Rate limits</a><a class="dropdown-item" href="/server/{{.AdminPath}}/network/geoip">GeoIP</a><a class="dropdown-item" href="/server/{{.AdminPath}}/logs/audit">Audit log</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peers">NNTP peers</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peer-controls">Peer control review</a></nav><main id="main-content" class="site-main"><div class="container container-lg"><header class="page-header"><h1 class="page-title">Server information</h1></header><p>Signed in as {{.Username}}</p><section class="section-card" aria-labelledby="server-info-build-heading"><h2 id="server-info-build-heading">Build</h2><dl class="info-list"><dt>Version</dt><dd><code>{{.Version}}</code></dd><dt>Go version</dt><dd><code>{{.GoVersion}}</code></dd><dt>Commit</dt><dd><code>{{.BuildCommit}}</code></dd><dt>Build date</dt><dd><time>{{.BuildDate}}</time></dd></dl></section><section class="section-card" aria-labelledby="server-info-runtime-heading"><h2 id="server-info-runtime-heading">Runtime environment</h2><dl class="info-list"><dt>Operating system</dt><dd><code>{{.OS}}</code></dd><dt>Architecture</dt><dd><code>{{.Arch}}</code></dd><dt>Server mode</dt><dd>{{.Mode}}</dd><dt>Database driver</dt><dd>{{.Database}}</dd></dl></section></div></main></div><footer class="admin-footer"><div class="admin-footer-content"><span><a href="/server/{{.AdminPath}}/info">usenexus server information</a></span><span class="admin-footer-separator">·</span><span>Server administration</span></div></footer></body></html>`))

func (a *App) adminServerInfoPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	data := serverInfoAdminData{
		AdminPath: a.configSnapshot().Server.AdminPath, BuildCommit: nonempty(a.commitID, "N/A"),
		BuildDate: nonempty(a.buildDate, "N/A"), Database: a.configSnapshot().Database.Driver,
		GoVersion: runtime.Version(), Mode: a.configSnapshot().Server.Mode, OS: runtime.GOOS,
		Arch: runtime.GOARCH, Theme: a.adminPreferenceTheme(r), Lang: requestLanguage(r), Dir: i18n.Direction(requestLanguage(r)),
		NextTheme: nextPreferenceTheme(a.adminPreferenceTheme(r)), ThemeIcon: themeIcon(a.adminPreferenceTheme(r)),
		GuestCSRF: ensurePreferenceCSRF(w, r, a), Username: admin.Username,
		Version: nonempty(a.version, "devel"),
	}
	data.CSRF = a.adminCSRFCookie(w, r, session)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := serverInfoAdminTemplate.Execute(w, data); err != nil {
		a.internalError(w, r, err)
	}
}
