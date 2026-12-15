package server

import (
	"errors"
	"html/template"
	"net/http"
	"net/mail"
	"strconv"
	"strings"

	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
)

type emailSettingsPageData struct {
	Username           string
	AdminPath          string
	CSRF               string
	Theme              string
	Lang               string
	Dir                string
	NextTheme          string
	ThemeIcon          string
	GuestCSRF          string
	SMTP               config.SMTPOutConfig
	From               config.EmailFromConfig
	PasswordConfigured bool
	Enabled            bool
	Status             string
	Error              string
}

func (a *App) adminEmailSettingsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost && (parseLimitedForm(w, r, 16384) != nil || !a.validSessionCSRF(r, session)) {
		http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
		return
	}
	settings := a.configSnapshot().Server.Notifications.Email
	data := emailSettingsPageData{
		Username: admin.Username, AdminPath: a.configSnapshot().Server.AdminPath, SMTP: settings.SMTP, From: settings.From,
		Theme: a.adminPreferenceTheme(r), Lang: requestLanguage(r), Dir: i18n.Direction(requestLanguage(r)), NextTheme: nextPreferenceTheme(a.adminPreferenceTheme(r)), ThemeIcon: themeIcon(a.adminPreferenceTheme(r)), GuestCSRF: ensurePreferenceCSRF(w, r),
		PasswordConfigured: settings.SMTP.Password != "", Enabled: a.emailConfigured(),
	}
	if csrf, err := r.Cookie("usenexus_csrf"); err == nil {
		data.CSRF = csrf.Value
	}
	if r.Method == http.MethodPost {
		port, err := strconv.Atoi(strings.TrimSpace(r.FormValue("smtp_port")))
		if err != nil {
			data.Error = "Enter a valid SMTP port."
		} else {
			data.SMTP = config.SMTPOutConfig{
				Host: strings.TrimSpace(r.FormValue("smtp_host")), Port: port,
				Username: strings.TrimSpace(r.FormValue("smtp_username")), Password: a.configSnapshot().Server.Notifications.Email.SMTP.Password,
				TLS: r.FormValue("smtp_tls"),
			}
			if password := r.FormValue("smtp_password"); password != "" {
				data.SMTP.Password = password
			} else if r.FormValue("clear_password") == "1" {
				data.SMTP.Password = ""
			}
			data.From = config.EmailFromConfig{Name: strings.TrimSpace(r.FormValue("from_name")), Email: strings.TrimSpace(r.FormValue("from_email"))}
			data.Enabled, err = a.UpdateOutboundEmail(r.Context(), data.SMTP, data.From, a.requestFQDN(r))
			if err != nil {
				data.Error = err.Error()
			} else if r.FormValue("action") == "test" {
				if !data.Enabled {
					data.Error = "The SMTP relay could not be reached. Settings were saved, but email remains disabled."
				} else if err := a.deliverTestEmail(r.Context(), strings.TrimSpace(r.FormValue("test_recipient")), a.requestFQDN(r), a.publicURL(r, "/")); err != nil {
					data.Error = "SMTP connected, but the test message could not be delivered: " + err.Error()
				} else {
					data.Status = "SMTP connection succeeded and the test message was sent."
				}
			} else if data.Enabled {
				data.Status = "SMTP settings saved and the relay handshake succeeded. Email features are enabled."
			} else {
				data.Status = "SMTP settings saved. The relay handshake failed, so email features remain disabled."
			}
			data.PasswordConfigured = data.SMTP.Password != ""
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := emailSettingsPageTemplate.Execute(w, data); err != nil {
		a.Logger.Error("render email settings page", "error", err)
	}
}

var emailSettingsPageTemplate = template.Must(template.New("admin-email-settings").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Email settings · usenexus</title>
<link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/admin.css"></head>
<body><a class="skip-link" href="#main-content">Skip to main content</a><a class="skip-link" href="#admin-navigation">Skip to navigation</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="Toggle administration navigation"><header class="topbar"><label for="nav-toggle" class="nav-toggle" aria-label="Toggle administration navigation">☰</label><a href="/server/{{.AdminPath}}" class="site-brand">usenexus</a><span class="status status-ok" aria-label="Signed in as {{.Username}}">{{.Username}}</span><form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Sign out</button></form></header><div class="grid"><nav id="admin-navigation" class="sidebar" aria-label="Administration"><label for="nav-toggle" class="nav-toggle" aria-label="Close administration navigation">Close</label><a class="dropdown-item" href="/server/{{.AdminPath}}">Dashboard</a><strong>Server</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/groups">Groups</a><a class="dropdown-item" href="/server/{{.AdminPath}}/users">Users</a><a class="dropdown-item" href="/server/{{.AdminPath}}/domains">Domains</a><a class="dropdown-item" href="/server/{{.AdminPath}}/scheduler">Scheduler</a><a class="dropdown-item" href="/server/{{.AdminPath}}/email">Email</a><a class="dropdown-item" href="/server/{{.AdminPath}}/backup">Backup</a><a class="dropdown-item" href="/server/{{.AdminPath}}/info">Information</a><strong>Security</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/security/ratelimit">Rate limits</a><a class="dropdown-item" href="/server/{{.AdminPath}}/network/geoip">GeoIP</a><a class="dropdown-item" href="/server/{{.AdminPath}}/logs/audit">Audit log</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peers">NNTP peers</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peer-controls">Peer control review</a></nav><main id="main-content" class="site-main"><div class="container container-lg"><header class="page-header"><h1 class="page-title">Email and SMTP settings</h1></header><p>Signed in as {{.Username}}</p>
{{if .Status}}<p class="status" role="status">{{.Status}}</p>{{end}}{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
<p>{{if .Enabled}}SMTP is connected. Email features are enabled.{{else}}SMTP is not connected. Email features are disabled.{{end}}</p>
<form class="stack" method="post"><input type="hidden" name="csrf_token" value="{{.CSRF}}">
<div class="form-group"><label for="smtp_host">SMTP host</label><input class="input" id="smtp_host" name="smtp_host" value="{{.SMTP.Host}}" autocomplete="url"></div>
<div class="form-group"><label for="smtp_port">SMTP port</label><input class="input" id="smtp_port" name="smtp_port" type="number" min="1" max="65535" value="{{.SMTP.Port}}" required></div>
<div class="form-group"><label for="smtp_username">SMTP username</label><input class="input" id="smtp_username" name="smtp_username" value="{{.SMTP.Username}}" autocomplete="username"></div>
<div class="form-group"><label for="smtp_password">SMTP password</label><input class="input" id="smtp_password" name="smtp_password" type="password" autocomplete="new-password" placeholder="{{if .PasswordConfigured}}Leave blank to keep the saved password{{else}}No password saved{{end}}"></div><label class="check"><input type="checkbox" name="clear_password" value="1"><span class="check-box"></span><span class="check-label"> Clear saved password</span></label>
<div class="form-group"><label for="smtp_tls">TLS mode</label><select class="input" id="smtp_tls" name="smtp_tls"><option value="auto" {{if eq .SMTP.TLS "auto"}}selected{{end}}>Auto</option><option value="starttls" {{if eq .SMTP.TLS "starttls"}}selected{{end}}>STARTTLS required</option><option value="tls" {{if eq .SMTP.TLS "tls"}}selected{{end}}>Implicit TLS</option><option value="none" {{if eq .SMTP.TLS "none"}}selected{{end}}>Plain SMTP</option></select></div>
<div class="form-group"><label for="from_name">From name</label><input class="input" id="from_name" name="from_name" value="{{.From.Name}}"></div>
<div class="form-group"><label for="from_email">From email</label><input class="input" id="from_email" name="from_email" type="email" value="{{.From.Email}}"></div>
<div class="form-group"><label for="test_recipient">Test recipient</label><input class="input" id="test_recipient" name="test_recipient" type="email" autocomplete="email"></div>
<button class="btn btn-primary" name="action" value="save">Save and test connection</button><button class="btn btn-secondary" name="action" value="test">Save and send test email</button></form>
<p><a href="/server/{{.AdminPath}}/email/templates">Manage email templates</a></p></div></main></div><footer class="admin-footer"><div class="admin-footer-content"><span><a href="/server/{{.AdminPath}}/info">usenexus server information</a></span><span class="admin-footer-separator">·</span><span>Server administration</span></div></footer></body></html>`))

func validateEmailRecipient(address string) error {
	parsed, err := mail.ParseAddress(address)
	if err != nil || parsed.Address != address {
		return errors.New("test recipient email address is invalid")
	}
	return nil
}
