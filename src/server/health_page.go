package server

import (
	"fmt"
	"html/template"
	"net/http"
	"sort"
	"strings"

	"github.com/webappsgo/usenexus/src/common/i18n"
)

type healthFeatureRow struct {
	Name    string
	Enabled bool
	Detail  string
}

type healthCheckRow struct {
	Key    string
	Status string
}

type healthStatRow struct {
	Name  string
	Value string
}

type healthHTMLData struct {
	Response                   healthResponse
	Status                     string
	StatusCSS                  string
	ModeCSS                    string
	Theme                      string
	Lang                       string
	Dir                        string
	NextTheme                  string
	ThemeIcon                  string
	GuestCSRF                  string
	HeaderHTML, FooterHTML     template.HTML
	Tracking, TrackingNoscript template.HTML
	Features                   []healthFeatureRow
	Checks                     []healthCheckRow
	Statistics                 []healthStatRow
}

var healthPageTemplate = template.Must(template.New("health-page").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><meta name="description" content="{{.Response.Project.Description}}"><title>{{.Response.Project.Name}} - Health Status</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/public.css"></head>
<body><a class="skip-link" href="#main-content">Skip to main content</a><a class="skip-link" href="#main-navigation">Skip to navigation</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="Toggle navigation"><header class="site-header"><a href="/" class="site-brand">usenexus</a><nav id="main-navigation" class="nav-links" aria-label="Main navigation"><a class="nav-link" href="/">Home</a><a class="nav-link" href="/groups">Groups</a></nav><label for="nav-toggle" class="nav-toggle" aria-label="Toggle navigation">☰</label><div class="site-header-actions"><a href="/server/preferences" class="site-header-link" aria-label="Preferences">Preferences</a><form class="theme-toggle-form" action="/server/preferences" method="post"><input type="hidden" name="csrf_token" value="{{.GuestCSRF}}"><input type="hidden" name="theme" value="{{.NextTheme}}"><button class="theme-button" type="submit" aria-label="Switch theme (currently {{.Theme}})" title="Switch theme">{{.ThemeIcon}}</button></form></div>{{.HeaderHTML}}</header><div class="nav-panel" id="nav-panel"><label for="nav-toggle" class="nav-close" aria-label="Close menu">Close</label><a class="nav-link" href="/">Home</a><a class="nav-link" href="/groups">Groups</a></div><label for="nav-toggle" class="nav-overlay"></label>
<main id="main-content" class="health-page site-main"><div class="container container-lg"><header class="page-header"><h1 class="page-title">{{.Response.Project.Name}}</h1><p>{{.Response.Project.Tagline}}</p><p>{{.Response.Project.Description}}</p></header>
<section class="section-card" aria-labelledby="health-status-heading"><h2 id="health-status-heading">Health status</h2><div class="status-banner status-{{.StatusCSS}}" role="status">{{.Status}}</div></section>
<section class="section-card" aria-labelledby="health-build-heading"><h2 id="health-build-heading">Version and build</h2><dl class="info-list"><dt>Version</dt><dd><code>{{.Response.Version}}</code></dd><dt>Go version</dt><dd><code>{{.Response.GoVersion}}</code></dd><dt>Build commit</dt><dd><code>{{.Response.Build.Commit}}</code></dd><dt>Build date</dt><dd><time datetime="{{.Response.Build.Date}}">{{.Response.Build.Date}}</time></dd></dl></section>
<section class="section-card" aria-labelledby="health-runtime-heading"><h2 id="health-runtime-heading">Runtime</h2><dl class="info-list"><dt>Uptime</dt><dd>{{.Response.Uptime}}</dd><dt>Mode</dt><dd><span class="badge badge-{{.ModeCSS}}">{{.Response.Mode}}</span></dd><dt>Timestamp</dt><dd><time datetime="{{.Response.Timestamp.Format "2006-01-02T15:04:05Z07:00"}}">{{.Response.Timestamp.Format "January 2, 2006 at 15:04:05 MST"}}</time></dd></dl></section>
<section class="section-card" aria-labelledby="health-cluster-heading"><h2 id="health-cluster-heading">Cluster</h2><dl class="info-list"><dt>Enabled</dt><dd>{{.Response.Cluster.Enabled}}</dd></dl></section>
<section class="section-card" aria-labelledby="health-features-heading"><h2 id="health-features-heading">Features</h2><ul class="feature-list">{{range .Features}}<li class="{{if .Enabled}}feature-enabled{{else}}feature-disabled{{end}}">{{.Name}}: {{if .Enabled}}enabled{{else}}disabled{{end}}{{if .Detail}} <code>{{.Detail}}</code>{{end}}</li>{{end}}</ul></section>
<section class="section-card" aria-labelledby="health-checks-heading"><h2 id="health-checks-heading">Component checks</h2><div class="table-wrapper"><table class="data-table"><caption class="visually-hidden">Component health status</caption><thead><tr><th scope="col">Check</th><th scope="col">Status</th></tr></thead><tbody>{{range .Checks}}<tr><th scope="row">{{.Key}}</th><td><span class="status status-{{.Status}}">{{if eq .Status "ok"}}OK{{else if eq .Status "degraded"}}Degraded{{else}}Error{{end}}</span></td></tr>{{end}}</tbody></table></div></section>
<section class="section-card" aria-labelledby="health-statistics-heading"><h2 id="health-statistics-heading">Statistics</h2><dl class="info-list">{{range .Statistics}}<dt>{{.Name}}</dt><dd>{{.Value}}</dd>{{end}}</dl></section></div>
</main><footer class="site-footer">{{.FooterHTML}}<nav aria-label="Footer"><a href="/server/about">About</a><a href="/server/help">Help</a><a href="/server/privacy">Privacy</a><a href="/server/terms">Terms</a><a href="/server/preferences">Preferences</a></nav><span>usenexus · Self-hosted Usenet and mailing-list bridge</span></footer></body></html>`))

func writeHealthText(w http.ResponseWriter, response healthResponse) {
	status := http.StatusOK
	if response.Status == "unhealthy" {
		status = http.StatusServiceUnavailable
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if _, err := fmt.Fprintf(w, "project.name: %s\nproject.tagline: %s\nproject.description: %s\n", response.Project.Name, response.Project.Tagline, response.Project.Description); err != nil {
		return
	}
	if _, err := fmt.Fprintf(w, "status: %s\nversion: %s\ngo_version: %s\nbuild.commit: %s\nbuild.date: %s\n", response.Status, response.Version, response.GoVersion, response.Build.Commit, response.Build.Date); err != nil {
		return
	}
	if _, err := fmt.Fprintf(w, "uptime: %s\nmode: %s\ntimestamp: %s\ncluster.enabled: %t\n", response.Uptime, response.Mode, response.Timestamp.Format("2006-01-02T15:04:05Z07:00"), response.Cluster.Enabled); err != nil {
		return
	}
	if _, err := fmt.Fprintf(w, "features.geoip: %t\nfeatures.tor.status: %s\nfeatures.i2p.status: %s\n", response.Features.GeoIP, response.Features.Tor.Status, response.Features.I2P.Status); err != nil {
		return
	}
	if _, err := fmt.Fprintf(w, "features.cache.fallback: %t\n", response.Features.Cache.Fallback); err != nil {
		return
	}
	if _, err := fmt.Fprintf(w, "features.multi_user: %t\nfeatures.organizations: %t\nfeatures.custom_domains: %t\n", response.Features.MultiUser, response.Features.Organizations, response.Features.CustomDomains); err != nil {
		return
	}
	for _, key := range response.Checks.order {
		if value, exists := response.Checks.values[key]; exists {
			if _, err := fmt.Fprintf(w, "checks.%s: %s\n", key, value); err != nil {
				return
			}
		}
	}
	keys := make([]string, 0, len(response.Checks.values))
	seen := make(map[string]bool, len(response.Checks.order))
	for _, key := range response.Checks.order {
		seen[key] = true
	}
	for key := range response.Checks.values {
		if !seen[key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		if _, err := fmt.Fprintf(w, "checks.%s: %s\n", key, response.Checks.values[key]); err != nil {
			return
		}
	}
	if _, err := fmt.Fprintf(w, "stats.requests_total: %d\nstats.requests_24h: %d\nstats.active_connections: %d\n", response.Stats.RequestsTotal, response.Stats.Requests24h, response.Stats.ActiveConns); err != nil {
		return
	}
}

func writeHealthHTML(a *App, w http.ResponseWriter, r *http.Request, response healthResponse) {
	data := healthHTMLData{
		Response: response, Status: strings.ToUpper(strings.ReplaceAll(response.Status, "_", " ")),
		StatusCSS: map[string]string{"healthy": "ok", "degraded": "warning", "unhealthy": "error"}[response.Status],
		ModeCSS:   map[string]string{"production": "production", "development": "development", "debug": "debug"}[response.Mode],
		Theme:     preferenceTheme(r), Lang: requestLanguage(r), Dir: i18n.Direction(requestLanguage(r)), NextTheme: nextPreferenceTheme(preferenceTheme(r)),
		ThemeIcon: themeIcon(preferenceTheme(r)), GuestCSRF: ensurePreferenceCSRF(w, r),
		HeaderHTML: a.operatorHTML(r, "header"), FooterHTML: a.operatorHTML(r, "footer"),
	}
	data.Features = []healthFeatureRow{
		{Name: "Cache local fallback", Enabled: response.Features.Cache.Fallback},
		{Name: "GeoIP", Enabled: response.Features.GeoIP},
		{Name: "Tor", Enabled: response.Features.Tor.Enabled, Detail: response.Features.Tor.Hostname},
		{Name: "I2P", Enabled: response.Features.I2P.Enabled, Detail: response.Features.I2P.Hostname},
		{Name: "User accounts", Enabled: response.Features.MultiUser},
		{Name: "Organizations", Enabled: response.Features.Organizations},
		{Name: "Custom domains", Enabled: response.Features.CustomDomains},
	}
	for _, key := range response.Checks.order {
		if value, exists := response.Checks.values[key]; exists {
			data.Checks = append(data.Checks, healthCheckRow{Key: key, Status: value})
		}
	}
	data.Statistics = []healthStatRow{
		{Name: "Requests total", Value: formatCount(response.Stats.RequestsTotal)},
		{Name: "Requests in the last 24 hours", Value: formatCount(response.Stats.Requests24h)},
		{Name: "Active connections", Value: formatCount(response.Stats.ActiveConns)},
	}
	status := http.StatusOK
	if response.Status == "unhealthy" {
		status = http.StatusServiceUnavailable
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data.Tracking = a.trackingScriptMarkup(r)
	data.TrackingNoscript = a.trackingNoscriptMarkup(r)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := healthPageTemplate.Execute(w, data); err != nil {
		return
	}
}

func formatCount(value int64) string {
	text := fmt.Sprintf("%d", value)
	if len(text) < 4 {
		return text
	}
	var grouped strings.Builder
	for index, digit := range text {
		if index > 0 && (len(text)-index)%3 == 0 {
			grouped.WriteByte(',')
		}
		grouped.WriteRune(digit)
	}
	return grouped.String()
}
