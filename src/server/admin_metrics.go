package server

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type adminMetricsPatch struct {
	Enabled              *bool   `json:"enabled"`
	RootEnabled          *bool   `json:"root_enabled"`
	IncludeSystem        *bool   `json:"include_system"`
	IncludeRuntime       *bool   `json:"include_runtime"`
	AllowUnauthenticated *bool   `json:"allow_unauthenticated"`
	LokiMaxEntries       *int    `json:"loki_max_entries"`
	LokiMaxAge           *string `json:"loki_max_age"`
	PrometheusToken      *string `json:"prometheus_token"`
	GrafanaToken         *string `json:"grafana_token"`
	LokiToken            *string `json:"loki_token"`
}

var adminMetricsTemplate = template.Must(template.New("admin-metrics").Parse(`<section class="section-card"><h2>Metrics endpoints</h2>{{if .Message}}<p role="status" class="alert alert-info">{{.Message}}</p>{{end}}{{if .Error}}<p role="alert" class="alert alert-error">{{.Error}}</p>{{end}}<form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label><input type="hidden" name="enabled" value="0"><input type="checkbox" name="enabled" value="1"{{if .Settings.Enabled}} checked{{end}}> Enable metrics</label><label><input type="hidden" name="root_enabled" value="0"><input type="checkbox" name="root_enabled" value="1"{{if .Settings.Root.Enabled}} checked{{end}}> Enable root aliases</label><label><input type="hidden" name="include_system" value="0"><input type="checkbox" name="include_system" value="1"{{if .Settings.IncludeSystem}} checked{{end}}> Include system metrics</label><label><input type="hidden" name="include_runtime" value="0"><input type="checkbox" name="include_runtime" value="1"{{if .Settings.IncludeRuntime}} checked{{end}}> Include runtime metrics</label><label><input type="hidden" name="allow_unauthenticated" value="0"><input type="checkbox" name="allow_unauthenticated" value="1"{{if .Settings.Auth.AllowUnauthenticated}} checked{{end}}> Allow unauthenticated metrics access (trusted networks only)</label>{{range .Tokens}}<label for="token-{{.Name}}">{{.Label}} bearer token (currently xxxxx; leave blank to generate a new token)</label><input class="input" id="token-{{.Name}}" type="password" name="{{.Name}}_token" autocomplete="new-password">{{end}}<p>Prometheus scrape URL: <code>{{.PrometheusURL}}</code></p><button class="btn btn-primary" type="submit">Save metrics settings</button></form></section>`))

type adminMetricsPageData struct {
	Settings      config.MetricsConfig
	Tokens        []struct{ Name, Label string }
	CSRF          string
	Action        string
	Message       string
	Error         string
	PrometheusURL string
}

func (a *App) adminMetricsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	settings := a.configSnapshot().Server.Metrics
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
			a.renderAdminMetricsPage(w, r, session, settings, "", "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		settings.Enabled = formCheckbox(r, "enabled")
		settings.Root.Enabled = formCheckbox(r, "root_enabled")
		settings.IncludeSystem = formCheckbox(r, "include_system")
		settings.IncludeRuntime = formCheckbox(r, "include_runtime")
		settings.Auth.AllowUnauthenticated = formCheckbox(r, "allow_unauthenticated")
		tokens := settings.Auth.Tokens
		if tokens == nil {
			tokens = map[string]string{}
		}
		for _, name := range []string{"prometheus", "grafana", "loki"} {
			tokens[name] = strings.TrimSpace(r.FormValue(name + "_token"))
		}
		if err := config.ValidateMetricsSettings(settings); err != nil {
			a.renderAdminMetricsPage(w, r, session, settings, "", err.Error(), http.StatusUnprocessableEntity)
			return
		}
		if a.ConfigPath == "" {
			a.renderAdminMetricsPage(w, r, session, settings, "", "Server configuration path is unavailable.", http.StatusServiceUnavailable)
			return
		}
		if err := config.SaveMetricsSettings(a.ConfigPath, settings); err != nil {
			a.renderAdminMetricsPage(w, r, session, settings, "", "Metrics settings could not be saved.", http.StatusServiceUnavailable)
			return
		}
		tokens, err := config.SaveMetricsTokens(a.ConfigPath, tokens)
		if err != nil {
			a.renderAdminMetricsPage(w, r, session, settings, "", "Metrics credentials could not be saved.", http.StatusServiceUnavailable)
			return
		}
		settings.Auth.Tokens = tokens
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Metrics = settings })
		a.recordAudit(r, audit.Entry{Event: "admin.metrics_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"enabled": settings.Enabled, "root_aliases": settings.Root.Enabled, "include_system": settings.IncludeSystem, "include_runtime": settings.IncludeRuntime}, Result: "success"})
		http.Redirect(w, r, r.URL.Path+"?status="+url.QueryEscape("Metrics settings saved."), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	a.renderAdminMetricsPage(w, r, session, settings, r.URL.Query().Get("status"), "", http.StatusOK)
}

func (a *App) renderAdminMetricsPage(w http.ResponseWriter, r *http.Request, session store.Session, settings config.MetricsConfig, message, problem string, status int) {
	csrf := ""
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = cookie.Value
	}
	data := adminMetricsPageData{Settings: settings, CSRF: csrf, Action: "/server/" + a.configSnapshot().Server.AdminPath + "/metrics", Message: message, Error: problem, PrometheusURL: "/server/metrics/prometheus"}
	data.Tokens = append(data.Tokens,
		struct{ Name, Label string }{Name: "prometheus", Label: "Prometheus"},
		struct{ Name, Label string }{Name: "grafana", Label: "Grafana"},
		struct{ Name, Label string }{Name: "loki", Label: "Loki"},
	)
	var body strings.Builder
	if err := adminMetricsTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Metrics", Body: template.HTML(body.String())}, status)
}

func (a *App) adminMetricsAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	settings := a.configSnapshot().Server.Metrics
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"enabled": settings.Enabled, "root_enabled": settings.Root.Enabled, "include_system": settings.IncludeSystem, "include_runtime": settings.IncludeRuntime, "allow_unauthenticated": settings.Auth.AllowUnauthenticated, "loki_max_entries": settings.Loki.MaxEntries, "loki_max_age": settings.Loki.MaxAge, "tokens": map[string]string{"prometheus": "xxxxx", "grafana": "xxxxx", "loki": "xxxxx"}}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not allowed.")
		return
	}
	if token.Scope == "read" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
		return
	}
	var patch adminMetricsPatch
	if err := decodeAdminJSON(w, r, 8192, &patch); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid metrics settings object is required.")
		return
	}
	if patch.Enabled != nil {
		settings.Enabled = *patch.Enabled
	}
	if patch.RootEnabled != nil {
		settings.Root.Enabled = *patch.RootEnabled
	}
	if patch.IncludeSystem != nil {
		settings.IncludeSystem = *patch.IncludeSystem
	}
	if patch.IncludeRuntime != nil {
		settings.IncludeRuntime = *patch.IncludeRuntime
	}
	if patch.AllowUnauthenticated != nil {
		settings.Auth.AllowUnauthenticated = *patch.AllowUnauthenticated
	}
	if patch.LokiMaxEntries != nil {
		settings.Loki.MaxEntries = *patch.LokiMaxEntries
	}
	if patch.LokiMaxAge != nil {
		settings.Loki.MaxAge = strings.TrimSpace(*patch.LokiMaxAge)
	}
	if err := config.ValidateMetricsSettings(settings); err != nil {
		writeAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
		return
	}
	tokens := settings.Auth.Tokens
	if tokens == nil {
		tokens = map[string]string{}
	}
	for name, value := range map[string]*string{"prometheus": patch.PrometheusToken, "grafana": patch.GrafanaToken, "loki": patch.LokiToken} {
		if value != nil {
			tokens[name] = strings.TrimSpace(*value)
		}
	}
	if a.ConfigPath == "" {
		writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Server configuration path is unavailable.")
		return
	}
	if err := config.SaveMetricsSettings(a.ConfigPath, settings); err != nil {
		writeAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
		return
	}
	tokens, err := config.SaveMetricsTokens(a.ConfigPath, tokens)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	settings.Auth.Tokens = tokens
	a.updateConfig(func(cfg *appConfig) { cfg.Server.Metrics = settings })
	a.recordAudit(r, audit.Entry{Event: "admin.metrics_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"enabled": settings.Enabled, "root_aliases": settings.Root.Enabled, "include_system": settings.IncludeSystem, "include_runtime": settings.IncludeRuntime}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"saved": true, "enabled": settings.Enabled, "root_enabled": settings.Root.Enabled}})
}
