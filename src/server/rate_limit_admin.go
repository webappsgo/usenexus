package server

import (
	"errors"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
)

type rateLimitFormRow struct {
	Name     string
	Label    string
	Requests int
	Window   int
}

type rateLimitSettingsPageData struct {
	Username  string
	AdminPath string
	CSRF      string
	Theme     string
	Lang      string
	Dir       string
	NextTheme string
	ThemeIcon string
	GuestCSRF string
	Rows      []rateLimitFormRow
	Global    int
	Status    string
	Error     string
}

func (a *App) adminRateLimitSettingsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost && (parseLimitedForm(w, r, 8192) != nil || !a.validSessionCSRF(r, session)) {
		http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
		return
	}
	currentSettings := a.rateLimitSettings()
	data := rateLimitSettingsPageData{
		Username: admin.Username, AdminPath: a.configSnapshot().Server.AdminPath,
		Theme: a.adminPreferenceTheme(r), NextTheme: nextPreferenceTheme(a.adminPreferenceTheme(r)),
		Lang: requestLanguage(r), Dir: i18n.Direction(requestLanguage(r)),
		ThemeIcon: themeIcon(a.adminPreferenceTheme(r)), GuestCSRF: ensurePreferenceCSRF(w, r),
		Rows: rateLimitFormRows(currentSettings), Global: currentSettings.GlobalBurst,
	}
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil {
		data.CSRF = cookie.Value
	}
	if r.Method == http.MethodPost {
		settings, err := parseRateLimitForm(r, currentSettings)
		if err != nil {
			data.Error = err.Error()
			data.Rows = rateLimitFormRows(settings)
			data.Global = settings.GlobalBurst
		} else {
			if err := validateRateLimitForm(settings); err != nil {
				data.Error = err.Error()
			} else if err := config.SaveRateLimitSettings(a.SMTPConfigPath, settings); err != nil {
				data.Error = "Could not save rate limit settings. Check the server configuration file and permissions."
			} else {
				a.updateRateLimitSettings(settings)
				data.Status = "Rate limit settings saved and applied."
			}
		}
		if data.Error != "" {
			if settings, err := parseRateLimitForm(r, currentSettings); err == nil {
				data.Rows = rateLimitFormRows(settings)
				data.Global = settings.GlobalBurst
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := rateLimitSettingsTemplate.Execute(w, data); err != nil {
		a.Logger.Error("render rate limit settings page", "request_id", RequestIDFromContext(r.Context()), "error", err)
	}
}

func rateLimitFormRows(settings config.RateLimitConfig) []rateLimitFormRow {
	return []rateLimitFormRow{
		{Name: "read", Label: "Read requests", Requests: settings.Read.Requests, Window: settings.Read.Window},
		{Name: "write", Label: "Write requests", Requests: settings.Write.Requests, Window: settings.Write.Window},
		{Name: "health", Label: "Health and status requests", Requests: settings.Health.Requests, Window: settings.Health.Window},
		{Name: "strict", Label: "Strict token and restore actions", Requests: settings.Strict.Requests, Window: settings.Strict.Window},
		{Name: "auth_failures", Label: "Authentication failures", Requests: settings.AuthFailures.Requests, Window: settings.AuthFailures.Window},
		{Name: "auth_login", Label: "Login requests", Requests: settings.Auth.Login.Requests, Window: settings.Auth.Login.Window},
		{Name: "auth_password_reset", Label: "Password reset requests", Requests: settings.Auth.PasswordReset.Requests, Window: settings.Auth.PasswordReset.Window},
		{Name: "auth_registration", Label: "Registration requests", Requests: settings.Auth.Registration.Requests, Window: settings.Auth.Registration.Window},
		{Name: "auth_file_upload", Label: "File uploads", Requests: settings.Auth.FileUpload.Requests, Window: settings.Auth.FileUpload.Window},
	}
}

func parseRateLimitForm(r *http.Request, current config.RateLimitConfig) (config.RateLimitConfig, error) {
	settings := current
	classes := map[string]*config.RateLimitClassConfig{
		"read": &settings.Read, "write": &settings.Write, "health": &settings.Health,
		"strict": &settings.Strict, "auth_failures": &settings.AuthFailures,
		"auth_login": &settings.Auth.Login, "auth_password_reset": &settings.Auth.PasswordReset,
		"auth_registration": &settings.Auth.Registration, "auth_file_upload": &settings.Auth.FileUpload,
	}
	for name, class := range classes {
		requests, err := strconv.Atoi(strings.TrimSpace(r.FormValue(name + "_requests")))
		if err != nil {
			return settings, errors.New("enter a valid request limit for " + strings.ReplaceAll(name, "_", " "))
		}
		window, err := strconv.Atoi(strings.TrimSpace(r.FormValue(name + "_window")))
		if err != nil {
			return settings, errors.New("enter a valid window in seconds for " + strings.ReplaceAll(name, "_", " "))
		}
		class.Requests = requests
		class.Window = window
	}
	global, err := strconv.Atoi(strings.TrimSpace(r.FormValue("global_burst")))
	if err != nil {
		return settings, errors.New("enter a valid global per-client ceiling")
	}
	settings.GlobalBurst = global
	if err := validateRateLimitForm(settings); err != nil {
		return settings, err
	}
	return settings, nil
}

func validateRateLimitForm(settings config.RateLimitConfig) error {
	probe := config.Default()
	probe.Server.RateLimit = settings
	if err := probe.Validate(); err != nil {
		return err
	}
	return nil
}

func (a *App) adminRateLimitSettingsAPI(w http.ResponseWriter, r *http.Request) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(header, "Bearer adm_") {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
	apiToken, err := a.Store.AdminAPITokenByHash(r.Context(), service.HashToken(token), time.Now())
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, "TOKEN_INVALID", "Administrator authentication is required.")
		return
	}
	if r.Method != http.MethodGet && apiToken.Scope == "read" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
		return
	}
	if err := a.Store.TouchAdminAPIToken(r.Context(), apiToken.TokenHash, time.Now()); err != nil {
		a.internalError(w, r, err)
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": a.rateLimitSettings()})
		return
	}
	var request struct {
		RateLimit config.RateLimitConfig `json:"rate_limit"`
	}
	if err := decodeEmailAdminRequest(w, r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid rate limit settings request.")
		return
	}
	if err := validateRateLimitForm(request.RateLimit); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Rate limit settings are invalid.")
		return
	}
	if err := config.SaveRateLimitSettings(a.SMTPConfigPath, request.RateLimit); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "CONFIG_SAVE_FAILED", "Rate limit settings could not be saved.")
		return
	}
	a.updateRateLimitSettings(request.RateLimit)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": request.RateLimit})
}

var rateLimitSettingsTemplate = template.Must(template.New("admin-rate-limits").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Security settings · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/admin.css"></head>
<body><a class="skip-link" href="#main-content">Skip to main content</a><a class="skip-link" href="#admin-navigation">Skip to navigation</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="Toggle administration navigation"><header class="topbar"><label for="nav-toggle" class="nav-toggle" aria-label="Toggle administration navigation">☰</label><a href="/server/{{.AdminPath}}" class="site-brand">usenexus</a><span class="status status-ok" aria-label="Signed in as {{.Username}}">{{.Username}}</span><form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Sign out</button></form></header><div class="grid"><nav id="admin-navigation" class="sidebar" aria-label="Administration"><label for="nav-toggle" class="nav-toggle" aria-label="Close administration navigation">Close</label><a class="dropdown-item" href="/server/{{.AdminPath}}">Dashboard</a><strong>Server</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/groups">Groups</a><a class="dropdown-item" href="/server/{{.AdminPath}}/users">Users</a><a class="dropdown-item" href="/server/{{.AdminPath}}/domains">Domains</a><a class="dropdown-item" href="/server/{{.AdminPath}}/scheduler">Scheduler</a><a class="dropdown-item" href="/server/{{.AdminPath}}/email">Email</a><a class="dropdown-item" href="/server/{{.AdminPath}}/backup">Backup</a><a class="dropdown-item" href="/server/{{.AdminPath}}/info">Information</a><strong>Security</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/security/ratelimit">Rate limits</a><a class="dropdown-item" href="/server/{{.AdminPath}}/network/geoip">GeoIP</a><a class="dropdown-item" href="/server/{{.AdminPath}}/logs/audit">Audit log</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peers">NNTP peers</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peer-controls">Peer control review</a></nav><main id="main-content" class="site-main"><div class="container container-lg"><header class="page-header"><h1 class="page-title">Security and rate limits</h1></header><p>Signed in as {{.Username}}. Limits are always enabled; windows are measured in seconds.</p>{{if .Status}}<p class="message" role="status">{{.Status}}</p>{{end}}{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
<form class="stack" method="post" action="/server/{{.AdminPath}}/security/ratelimit"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><div class="form-group"><label class="form-group-label" for="global_burst">Global per-client ceiling</label><input class="input" id="global_burst" name="global_burst" type="number" min="1" max="1000000" required value="{{.Global}}"></div>
{{range .Rows}}<fieldset class="section-card"><legend>{{.Label}}</legend><div class="form-group"><label class="form-group-label" for="{{.Name}}_requests">Requests</label><input class="input" id="{{.Name}}_requests" name="{{.Name}}_requests" type="number" min="1" max="1000000" required value="{{.Requests}}"></div><div class="form-group"><label class="form-group-label" for="{{.Name}}_window">Window (seconds)</label><input class="input" id="{{.Name}}_window" name="{{.Name}}_window" type="number" min="1" max="31536000" required value="{{.Window}}"></div></fieldset>{{end}}
<button class="btn btn-primary" type="submit">Save settings</button></form><p>Limits apply to the active server immediately and are persisted to server.yml.</p></div></main></div><footer class="admin-footer"><div class="admin-footer-content"><span><a href="/server/{{.AdminPath}}/info">usenexus server information</a></span><span class="admin-footer-separator">·</span><span>Server administration</span></div></footer></body></html>`))
