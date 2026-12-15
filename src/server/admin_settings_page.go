package server

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
)

type adminSettingsPageData struct {
	Settings                     config.ServerAdminSettings
	CSRF, Action, Message, Error string
}

var adminSettingsPageTemplate = template.Must(template.New("admin-server-settings").Parse(`<section class="section-card"><h2>General</h2>{{if .Message}}<p role="status" class="alert alert-info">{{.Message}}</p>{{end}}{{if .Error}}<p role="alert" class="error">{{.Error}}</p>{{end}}<form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="section" value="general"><label>Listen port (one port or HTTP,HTTPS) <input class="input" type="text" inputmode="numeric" name="port" value="{{.Settings.Port}}" required></label><label>Mode <select class="input" name="mode"><option value="production"{{if eq .Settings.Mode "production"}} selected{{end}}>Production</option><option value="development"{{if eq .Settings.Mode "development"}} selected{{end}}>Development</option><option value="debug"{{if eq .Settings.Mode "debug"}} selected{{end}}>Debug</option></select></label><label>FQDN <input class="input" name="fqdn" value="{{.Settings.FQDN}}"></label><label>Listen address <input class="input" name="address" value="{{.Settings.Address}}" required></label><h3>Process</h3><label><input type="checkbox" name="daemonize"{{if .Settings.Daemonize}} checked{{end}}> Detach from terminal on start</label><label><input type="checkbox" name="pidfile"{{if .Settings.PIDFile}} checked{{end}}> Create PID file</label><p>Port, listen address, daemonize and PID-file changes require a service restart. Mode sets the default log level unless a log level is explicitly selected.</p><button class="btn btn-primary" type="submit">Save settings</button></form></section><section class="section-card"><h2>Live runtime settings</h2><p>Timeout and logging-level changes apply without restarting the listener.</p><form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="section" value="runtime"><label>Request read timeout <input class="input" name="read_timeout" value="{{.Settings.ReadTimeout}}" required></label><label>Response write timeout <input class="input" name="write_timeout" value="{{.Settings.WriteTimeout}}" required></label><label>Keep-alive idle timeout <input class="input" name="idle_timeout" value="{{.Settings.IdleTimeout}}" required></label><label>Log level <select class="input" name="log_level"><option value="debug"{{if eq .Settings.LogLevel "debug"}} selected{{end}}>Debug</option><option value="info"{{if eq .Settings.LogLevel "info"}} selected{{end}}>Info</option><option value="warn"{{if eq .Settings.LogLevel "warn"}} selected{{end}}>Warning</option><option value="error"{{if eq .Settings.LogLevel "error"}} selected{{end}}>Error</option></select></label><button class="btn btn-primary" type="submit">Apply live settings</button></form></section>`))

type adminServerSettingsPatch struct {
	Address      *string `json:"address"`
	Port         *string `json:"port"`
	Mode         *string `json:"mode"`
	FQDN         *string `json:"fqdn"`
	Daemonize    *bool   `json:"daemonize"`
	PIDFile      *bool   `json:"pidfile"`
	ReadTimeout  *string `json:"read_timeout"`
	WriteTimeout *string `json:"write_timeout"`
	IdleTimeout  *string `json:"idle_timeout"`
	LogLevel     *string `json:"log_level"`
}

func (p adminServerSettingsPatch) apply(current config.ServerAdminSettings) config.ServerAdminSettings {
	if p.Address != nil {
		current.Address = *p.Address
	}
	if p.Port != nil {
		current.Port = *p.Port
	}
	if p.Mode != nil {
		current.Mode = *p.Mode
	}
	if p.FQDN != nil {
		current.FQDN = *p.FQDN
	}
	if p.Daemonize != nil {
		current.Daemonize = *p.Daemonize
	}
	if p.PIDFile != nil {
		current.PIDFile = *p.PIDFile
	}
	if p.ReadTimeout != nil {
		current.ReadTimeout = *p.ReadTimeout
	}
	if p.WriteTimeout != nil {
		current.WriteTimeout = *p.WriteTimeout
	}
	if p.IdleTimeout != nil {
		current.IdleTimeout = *p.IdleTimeout
	}
	if p.LogLevel != nil {
		current.LogLevel = *p.LogLevel
	}
	return current
}

func (a *App) adminServerSettingsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	settings := config.ServerSettingsFromConfig(a.configSnapshot().Server)
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
			a.renderAdminServerSettings(w, r, settings, "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		if r.FormValue("section") == "runtime" {
			settings.ReadTimeout = strings.TrimSpace(r.FormValue("read_timeout"))
			settings.WriteTimeout = strings.TrimSpace(r.FormValue("write_timeout"))
			settings.IdleTimeout = strings.TrimSpace(r.FormValue("idle_timeout"))
			settings.LogLevel = strings.TrimSpace(r.FormValue("log_level"))
			if err := config.ValidateServerLiveAdminSettings(settings); err != nil {
				a.renderAdminServerSettings(w, r, settings, err.Error(), http.StatusUnprocessableEntity)
				return
			}
			if a.ConfigPath == "" || config.SaveServerLiveSettings(a.ConfigPath, config.ServerLimitsConfig{ReadTimeout: settings.ReadTimeout, WriteTimeout: settings.WriteTimeout, IdleTimeout: settings.IdleTimeout}, settings.LogLevel) != nil {
				a.renderAdminServerSettings(w, r, settings, "Live settings could not be saved.", http.StatusServiceUnavailable)
				return
			}
			a.updateConfig(func(cfg *appConfig) {
				cfg.Server.Limits = config.ServerLimitsConfig{ReadTimeout: settings.ReadTimeout, WriteTimeout: settings.WriteTimeout, IdleTimeout: settings.IdleTimeout}
				cfg.Server.Logs.Level = settings.LogLevel
			})
			a.recordAudit(r, audit.Entry{Event: "admin.server_live_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
			http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/settings?status="+url.QueryEscape("Live settings applied."), http.StatusSeeOther)
			return
		}
		port := strings.TrimSpace(r.FormValue("port"))
		settings = config.ServerAdminSettings{Address: strings.TrimSpace(r.FormValue("address")), Port: port, Mode: r.FormValue("mode"), FQDN: strings.TrimSpace(r.FormValue("fqdn")), Daemonize: r.FormValue("daemonize") == "on", PIDFile: r.FormValue("pidfile") == "on"}
		if err := config.ValidateServerAdminSettings(settings); err != nil {
			a.renderAdminServerSettings(w, r, settings, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		if a.ConfigPath == "" {
			a.renderAdminServerSettings(w, r, settings, "Server configuration path is unavailable.", http.StatusServiceUnavailable)
			return
		}
		if err := config.SaveServerAdminSettings(a.ConfigPath, settings); err != nil {
			a.Logger.Error("save server administration settings", "request_id", RequestIDFromContext(r.Context()), "error", err)
			a.renderAdminServerSettings(w, r, settings, "Settings could not be saved.", http.StatusBadRequest)
			return
		}
		httpPort, httpsPort, _, _ := config.ParsePortSpec(settings.Port)
		a.updateConfig(func(cfg *appConfig) {
			cfg.Server.Address, cfg.Server.Port, cfg.Server.HTTPSPort, cfg.Server.PortSpec, cfg.Server.Mode, cfg.Server.FQDN = settings.Address, httpPort, httpsPort, settings.Port, settings.Mode, settings.FQDN
			cfg.Server.Daemonize, cfg.Server.PIDFile = settings.Daemonize, settings.PIDFile
		})
		a.recordAudit(r, audit.Entry{Event: "admin.server_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/settings?status="+url.QueryEscape("Settings saved. Restart the service to apply listener and process changes."), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.renderAdminServerSettings(w, r, settings, r.URL.Query().Get("status"), http.StatusOK)
}

func (a *App) renderAdminServerSettings(w http.ResponseWriter, r *http.Request, settings config.ServerAdminSettings, message string, status int) {
	csrf := ""
	if session, _, ok := a.currentAdmin(r); ok {
		if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
			csrf = cookie.Value
		}
	}
	var body strings.Builder
	data := adminSettingsPageData{Settings: settings, CSRF: csrf, Action: "/server/" + a.configSnapshot().Server.AdminPath + "/settings", Message: message}
	if err := adminSettingsPageTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Server settings", Body: template.HTML(body.String())}, status)
}

func (a *App) adminServerSettingsAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, config.ServerSettingsFromConfig(a.configSnapshot().Server))
	case http.MethodPatch:
		if token.Scope == "read" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
			return
		}
		var patch adminServerSettingsPatch
		if err := decodeAdminJSON(w, r, 8192, &patch); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid server settings object is required.")
			return
		}
		settings := patch.apply(config.ServerSettingsFromConfig(a.configSnapshot().Server))
		generalChanged := patch.Address != nil || patch.Port != nil || patch.Mode != nil || patch.FQDN != nil || patch.Daemonize != nil || patch.PIDFile != nil
		liveChanged := patch.ReadTimeout != nil || patch.WriteTimeout != nil || patch.IdleTimeout != nil || patch.LogLevel != nil
		if liveChanged {
			if err := config.ValidateServerLiveAdminSettings(settings); err != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
				return
			}
		}
		if generalChanged {
			if err := config.ValidateServerAdminSettings(settings); err != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
				return
			}
			if err := config.SaveServerAdminSettings(a.ConfigPath, settings); err != nil {
				a.Logger.Error("save server settings through administrator API", "error", err)
				writeAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Server settings could not be saved.")
				return
			}
		}
		if liveChanged {
			if err := config.SaveServerLiveSettings(a.ConfigPath, config.ServerLimitsConfig{ReadTimeout: settings.ReadTimeout, WriteTimeout: settings.WriteTimeout, IdleTimeout: settings.IdleTimeout}, settings.LogLevel); err != nil {
				a.Logger.Error("save live server settings through administrator API", "error", err)
				writeAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Live server settings could not be saved.")
				return
			}
		}
		httpPort, httpsPort, _, _ := config.ParsePortSpec(settings.Port)
		a.updateConfig(func(cfg *appConfig) {
			if generalChanged {
				cfg.Server.Address, cfg.Server.Port, cfg.Server.HTTPSPort, cfg.Server.PortSpec, cfg.Server.Mode, cfg.Server.FQDN = settings.Address, httpPort, httpsPort, settings.Port, settings.Mode, settings.FQDN
				cfg.Server.Daemonize, cfg.Server.PIDFile = settings.Daemonize, settings.PIDFile
			}
			if liveChanged {
				cfg.Server.Limits = config.ServerLimitsConfig{ReadTimeout: settings.ReadTimeout, WriteTimeout: settings.WriteTimeout, IdleTimeout: settings.IdleTimeout}
				cfg.Server.Logs.Level = settings.LogLevel
			}
		})
		a.recordAudit(r, audit.Entry{Event: "admin.server_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "settings": settings, "requires_restart": generalChanged})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH for server settings.")
	}
}
