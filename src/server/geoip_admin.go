package server

import (
	"html/template"
	"net/http"
	"sort"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
)

func (a *App) adminGeoIPSettingsAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": a.geoIPSettings()})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH.")
		return
	}
	var settings config.GeoIPConfig
	if err := decodeAdminJSON(w, r, 1<<20, &settings); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The GeoIP settings document is invalid.")
		return
	}
	if err := config.ValidateGeoIPSettings(settings); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}
	if err := config.SaveGeoIPSettings(a.SMTPConfigPath, settings); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "SAVE_FAILED", "GeoIP settings could not be saved.")
		return
	}
	a.updateGeoIPSettings(settings)
	a.recordAudit(r, audit.Entry{Event: "admin.geoip_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": a.geoIPSettings()})
}

func (a *App) adminGeoIPUpdateAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use POST to update the GeoIP databases.")
		return
	}
	if err := a.runSchedulerTaskNow("geoip_update"); err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "TASK_UNAVAILABLE", "The GeoIP update task is not available.")
		return
	}
	a.recordAudit(r, audit.Entry{Event: "geoip.update_requested", Category: "security", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]string{"task": "geoip_update", "status": "queued"}})
}

func (a *App) adminGeoIPUpdatePage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost || parseLimitedForm(w, r, 4096) != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "request verification failed", http.StatusForbidden)
		return
	}
	if err := a.runSchedulerTaskNow("geoip_update"); err != nil {
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/network/geoip?error=GeoIP+update+task+unavailable", http.StatusSeeOther)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "geoip.update_requested", Category: "security", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/network/geoip?status=GeoIP+database+update+queued", http.StatusSeeOther)
}

type geoIPPresetPage struct {
	Name      string
	Countries string
}

type geoIPSettingsPageData struct {
	Username       string
	AdminPath      string
	CSRF           string
	Theme          string
	Lang           string
	Dir            string
	NextTheme      string
	ThemeIcon      string
	GuestCSRF      string
	Enabled        bool
	DenyCountries  string
	AllowCountries string
	Presets        []geoIPPresetPage
	Status         string
	Error          string
}

func (a *App) adminGeoIPSettingsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost && (parseLimitedForm(w, r, 16*1024) != nil || !a.validSessionCSRF(r, session)) {
		http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
		return
	}
	settings := a.geoIPSettings()
	data := geoIPSettingsPageData{
		Username: admin.Username, AdminPath: a.configSnapshot().Server.AdminPath,
		Theme: a.adminPreferenceTheme(r), NextTheme: nextPreferenceTheme(a.adminPreferenceTheme(r)),
		Lang: requestLanguage(r), Dir: i18n.Direction(requestLanguage(r)),
		ThemeIcon: themeIcon(a.adminPreferenceTheme(r)), GuestCSRF: ensurePreferenceCSRF(w, r, a),
		Enabled: settings.Enabled, DenyCountries: strings.Join(settings.DenyCountries, ", "),
		AllowCountries: strings.Join(settings.AllowCountries, ", "), Presets: geoIPPresetRows(settings.Presets),
	}
	if cookie, err := r.Cookie(csrfCookieName); err == nil {
		data.CSRF = cookie.Value
	}
	if r.Method == http.MethodPost {
		data.DenyCountries = strings.TrimSpace(r.FormValue("deny_countries"))
		data.AllowCountries = strings.TrimSpace(r.FormValue("allow_countries"))
		switch r.FormValue("action") {
		case "apply_preset":
			preset, exists := settings.Presets[strings.TrimSpace(r.FormValue("preset"))]
			if !exists {
				data.Error = "Choose an existing country preset."
			} else {
				switch r.FormValue("target") {
				case "deny":
					data.DenyCountries = strings.Join(preset, ", ")
				case "allow":
					data.AllowCountries = strings.Join(preset, ", ")
				default:
					data.Error = "Choose whether to prefill the allow or deny list."
				}
				if data.Error == "" {
					data.Status = "Preset copied into the form. Review the list and save the country settings to apply it."
				}
			}
		case "save_settings":
			updated := config.GeoIPConfig{
				Enabled:        r.FormValue("enabled") == "1",
				DenyCountries:  parseCountryForm(data.DenyCountries),
				AllowCountries: parseCountryForm(data.AllowCountries),
				Presets:        settings.Presets,
			}
			if err := config.ValidateGeoIPSettings(updated); err != nil {
				data.Error = err.Error()
			} else if err := config.SaveGeoIPSettings(a.SMTPConfigPath, updated); err != nil {
				data.Error = "Could not save GeoIP settings. Check the server configuration file and permissions."
			} else {
				a.updateGeoIPSettings(updated)
				settings = updated
				data.Enabled = updated.Enabled
				data.DenyCountries = strings.Join(updated.DenyCountries, ", ")
				data.AllowCountries = strings.Join(updated.AllowCountries, ", ")
				data.Status = "GeoIP settings saved and applied."
			}
		case "save_preset":
			name := strings.TrimSpace(r.FormValue("preset_name"))
			source := r.FormValue("preset_source")
			var countries []string
			switch source {
			case "deny":
				countries = parseCountryForm(data.DenyCountries)
			case "allow":
				countries = parseCountryForm(data.AllowCountries)
			default:
				data.Error = "Choose which current list to save as a preset."
			}
			updated := settings
			if updated.Presets == nil {
				updated.Presets = make(map[string][]string)
			}
			updated.Presets[name] = countries
			if data.Error == "" {
				if err := config.ValidateGeoIPSettings(updated); err != nil {
					data.Error = err.Error()
				} else if err := config.SaveGeoIPSettings(a.SMTPConfigPath, updated); err != nil {
					data.Error = "Could not save the country preset. Check the server configuration file and permissions."
				} else {
					a.updateGeoIPSettings(updated)
					settings = updated
					data.Presets = geoIPPresetRows(updated.Presets)
					data.Status = "Country preset saved. It will not affect access until you apply and save it."
				}
			}
		default:
			data.Error = "Choose a GeoIP settings action."
		}
		if data.Error != "" {
			data.Enabled = r.FormValue("enabled") == "1"
			data.Presets = geoIPPresetRows(settings.Presets)
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := geoIPSettingsPageTemplate.Execute(w, data); err != nil {
		a.Logger.Error("render GeoIP settings page", "request_id", RequestIDFromContext(r.Context()), "error", err)
	}
}

func parseCountryForm(value string) []string {
	parts := strings.FieldsFunc(value, func(character rune) bool {
		return character == ',' || character == ' ' || character == '\n' || character == '\r' || character == '\t'
	})
	countries := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		code := strings.ToUpper(strings.TrimSpace(part))
		if code == "" {
			continue
		}
		if _, exists := seen[code]; exists {
			continue
		}
		seen[code] = struct{}{}
		countries = append(countries, code)
	}
	sort.Strings(countries)
	return countries
}

func geoIPPresetRows(presets map[string][]string) []geoIPPresetPage {
	names := make([]string, 0, len(presets))
	for name := range presets {
		names = append(names, name)
	}
	sort.Strings(names)
	rows := make([]geoIPPresetPage, 0, len(names))
	for _, name := range names {
		rows = append(rows, geoIPPresetPage{Name: name, Countries: strings.Join(presets[name], ", ")})
	}
	return rows
}

var geoIPSettingsPageTemplate = template.Must(template.New("admin-geoip-settings").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>GeoIP settings · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/admin.css"></head>
<body><a class="skip-link" href="#main-content">Skip to main content</a><a class="skip-link" href="#admin-navigation">Skip to navigation</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="Toggle administration navigation"><header class="topbar"><label for="nav-toggle" class="nav-toggle" aria-label="Toggle administration navigation">☰</label><a href="/server/{{.AdminPath}}" class="site-brand">usenexus</a><span class="status status-ok" aria-label="Signed in as {{.Username}}">{{.Username}}</span><form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Sign out</button></form></header><div class="grid"><nav id="admin-navigation" class="sidebar" aria-label="Administration"><label for="nav-toggle" class="nav-toggle" aria-label="Close administration navigation">Close</label><a class="dropdown-item" href="/server/{{.AdminPath}}">Dashboard</a><strong>Server</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/groups">Groups</a><a class="dropdown-item" href="/server/{{.AdminPath}}/users">Users</a><a class="dropdown-item" href="/server/{{.AdminPath}}/domains">Domains</a><a class="dropdown-item" href="/server/{{.AdminPath}}/scheduler">Scheduler</a><a class="dropdown-item" href="/server/{{.AdminPath}}/email">Email</a><a class="dropdown-item" href="/server/{{.AdminPath}}/backup">Backup</a><a class="dropdown-item" href="/server/{{.AdminPath}}/info">Information</a><strong>Security</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/security/ratelimit">Rate limits</a><a class="dropdown-item" href="/server/{{.AdminPath}}/network/geoip">GeoIP</a><a class="dropdown-item" href="/server/{{.AdminPath}}/logs/audit">Audit log</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peers">NNTP peers</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peer-controls">Peer control review</a></nav><main id="main-content" class="site-main"><div class="container container-lg"><header class="page-header"><h1 class="page-title">GeoIP country controls</h1></header><p>Signed in as {{.Username}}</p>{{if .Status}}<p class="status" role="status">{{.Status}}</p>{{end}}{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
<p>Country is a deny-only risk signal. Missing or stale databases fail open. Allowlisted IPs bypass country blocking but still require authentication.</p>
<form class="stack" method="post"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="save_settings"><label class="check"><input type="checkbox" name="enabled" value="1" {{if .Enabled}}checked{{end}}><span class="check-box"></span><span class="check-label">Enable GeoIP country checks</span></label><div class="form-group"><label class="form-group-label" for="deny-countries">Countries to deny</label><textarea class="input" id="deny-countries" name="deny_countries" rows="3" autocomplete="off">{{.DenyCountries}}</textarea></div><div class="form-group"><label class="form-group-label" for="allow-countries">Countries to allow exclusively</label><textarea class="input" id="allow-countries" name="allow_countries" rows="3" autocomplete="off">{{.AllowCountries}}</textarea></div><p>Use uppercase ISO 3166-1 alpha-2 codes separated by commas or spaces. A nonempty allow list takes precedence over the deny list.</p><button class="btn btn-primary" type="submit">Save country settings</button></form>
<form class="stack" method="post" action="/server/{{.AdminPath}}/network/geoip/update"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Update GeoIP databases now</button></form>
<section><h2>Country presets</h2>{{if .Presets}}<ul>{{range .Presets}}<li><strong>{{.Name}}</strong>: {{.Countries}}</li>{{end}}</ul>{{else}}<p>No country presets are saved.</p>{{end}}
<form class="stack" method="post"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="apply_preset"><input type="hidden" name="enabled" value="{{if .Enabled}}1{{else}}0{{end}}"><input type="hidden" name="deny_countries" value="{{.DenyCountries}}"><input type="hidden" name="allow_countries" value="{{.AllowCountries}}"><div class="form-group"><label class="form-group-label" for="preset">Preset</label><select class="input" id="preset" name="preset" required>{{if .Presets}}{{range .Presets}}<option value="{{.Name}}">{{.Name}}</option>{{end}}{{else}}<option value="" disabled selected>No saved presets</option>{{end}}</select></div><div class="form-group"><label class="form-group-label" for="target">Prefill list</label><select class="input" id="target" name="target"><option value="deny">Deny</option><option value="allow">Allow</option></select></div><button class="btn btn-secondary" type="submit" {{if not .Presets}}disabled{{end}}>Copy preset into form</button></form>
<form class="stack" method="post"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="save_preset"><input type="hidden" name="enabled" value="{{if .Enabled}}1{{else}}0{{end}}"><div class="form-group"><label class="form-group-label" for="preset-name">Preset name</label><input class="input" id="preset-name" name="preset_name" maxlength="64" required></div><div class="form-group"><label class="form-group-label" for="preset-source">Save current list</label><select class="input" id="preset-source" name="preset_source"><option value="deny">Deny list</option><option value="allow">Allow list</option></select></div><input type="hidden" name="deny_countries" value="{{.DenyCountries}}"><input type="hidden" name="allow_countries" value="{{.AllowCountries}}"><button class="btn btn-primary" type="submit">Save preset</button></form></section>
</div></main></div><footer class="admin-footer"><div class="admin-footer-content"><span><a href="/server/{{.AdminPath}}/info">usenexus server information</a></span><span class="admin-footer-separator">·</span><span>Server administration</span></div></footer></body></html>`))
