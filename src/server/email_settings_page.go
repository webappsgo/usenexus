package server

import (
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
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
	MX                 config.SMTPInConfig
	Submission         config.SMTPSubmissionConfig
	SMTPS              config.SMTPSConfig
	TrustedNetworks    string
	RestartRequired    bool
	PasswordConfigured bool
	Enabled            bool
	Status             string
	Error              string
	DKIMKeys           []dkimKeyView
	DKIMDomains        []dkimDomainView
}

type dkimKeyView struct{ ID, Algorithm, PublicKey, Created string }
type dkimDomainView struct {
	Domain, KeyID, Selector, Record, PreviousRecord, Overlap string
	Enabled                                                  bool
}

func (a *App) adminEmailSettingsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost && (parseLimitedForm(w, r, 16384, "smtp_password") != nil || !a.validSessionCSRF(r, session)) {
		http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
		return
	}
	currentConfig := a.configSnapshot()
	if a.ConfigPath != "" {
		if loaded, err := config.Load(a.ConfigPath); err == nil {
			currentConfig = loaded
		}
	}
	settings := currentConfig.Server.Notifications.Email
	data := emailSettingsPageData{
		Username: admin.Username, AdminPath: currentConfig.Server.AdminPath, SMTP: settings.SMTP, From: settings.From,
		MX: currentConfig.SMTPIn, Submission: currentConfig.SMTPSubmission, SMTPS: currentConfig.SMTPS,
		TrustedNetworks: strings.Join(currentConfig.SMTPIn.TrustedNetworks, "\n"),
		Theme:           a.adminPreferenceTheme(r), Lang: requestLanguage(r), Dir: i18n.Direction(requestLanguage(r)), NextTheme: nextPreferenceTheme(a.adminPreferenceTheme(r)), ThemeIcon: themeIcon(a.adminPreferenceTheme(r)), GuestCSRF: ensurePreferenceCSRF(w, r, a),
		PasswordConfigured: settings.SMTP.Password != "", Enabled: a.emailConfigured(),
	}
	if csrf, err := r.Cookie(csrfCookieName); err == nil {
		data.CSRF = csrf.Value
	}
	if r.Method == http.MethodPost && strings.HasPrefix(r.FormValue("action"), "dkim_") {
		data.Error = a.handleDKIMSettingsAction(r, admin.Username)
		if data.Error == "" {
			data.Status = "DKIM settings saved."
		}
	}
	data.DKIMKeys, data.DKIMDomains = a.dkimSettingsView(r)
	if r.Method == http.MethodPost {
		if strings.HasPrefix(r.FormValue("action"), "dkim_") {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_ = emailSettingsPageTemplate.Execute(w, data)
			return
		}
		mxPort, mxSize, mxRecipients, mxConnections, err := parseSMTPIngressForm(r)
		submissionPort, smtpsPort := parseSMTPPort(r.FormValue("submission_port")), parseSMTPPort(r.FormValue("smtps_port"))
		if err != nil || submissionPort < 0 || smtpsPort < 0 {
			data.Error = "Enter valid SMTP ingress values."
			data.MX, data.Submission, data.SMTPS = currentConfig.SMTPIn, currentConfig.SMTPSubmission, currentConfig.SMTPS
			data.TrustedNetworks = strings.Join(currentConfig.SMTPIn.TrustedNetworks, "\n")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_ = emailSettingsPageTemplate.Execute(w, data)
			return
		}
		mx := config.SMTPInConfig{
			Enabled: r.FormValue("mx_enabled") == "true", Address: strings.TrimSpace(r.FormValue("mx_address")), Port: mxPort,
			Mode: r.FormValue("mx_mode"), TrustedNetworks: parseTrustedNetworkLines(r.FormValue("trusted_networks")),
			RequireSTARTTLS: r.FormValue("mx_require_starttls") == "true", AuthEnabled: r.FormValue("mx_auth_enabled") == "true",
			RequireAuth: r.FormValue("mx_require_auth") == "true", MaxMessageSize: mxSize, MaxRecipients: mxRecipients, MaxConnections: mxConnections,
		}
		submission := config.SMTPSubmissionConfig{Enabled: r.FormValue("submission_enabled") == "true", Address: strings.TrimSpace(r.FormValue("submission_address")), Port: submissionPort}
		smtps := config.SMTPSConfig{Enabled: r.FormValue("smtps_enabled") == "true", Address: strings.TrimSpace(r.FormValue("smtps_address")), Port: smtpsPort}
		candidate := currentConfig
		candidate.SMTPIn, candidate.SMTPSubmission, candidate.SMTPS = mx, submission, smtps
		if err := candidate.Validate(); err != nil {
			data.Error = err.Error()
			data.MX, data.Submission, data.SMTPS = mx, submission, smtps
			data.TrustedNetworks = strings.Join(mx.TrustedNetworks, "\n")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_ = emailSettingsPageTemplate.Execute(w, data)
			return
		}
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
			listenerConfigPath := a.ConfigPath
			if listenerConfigPath == "" {
				listenerConfigPath = a.SMTPConfigPath
			}
			if err == nil {
				err = config.SaveSMTPListenerSettings(listenerConfigPath, mx, submission, smtps)
			}
			if err == nil {
				a.recordAudit(r, audit.Entry{Event: "config.smtp_listeners_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "smtp_listener_settings"}, Details: map[string]any{"keys": []string{"smtp.mx", "smtp.submission", "smtp.smtps"}, "trusted_network_count": len(mx.TrustedNetworks)}, Source: "web", Result: "success"})
			}
			if err != nil {
				data.Error = err.Error()
			} else {
				data.MX, data.Submission, data.SMTPS = mx, submission, smtps
				data.TrustedNetworks = strings.Join(mx.TrustedNetworks, "\n")
				data.RestartRequired = true
			}
			if err == nil && r.FormValue("action") == "test" {
				if !data.Enabled {
					data.Error = "The SMTP relay could not be reached. Settings were saved, but email remains disabled."
				} else if appURL, absolute := a.BuildAbsoluteURL(r, "/"); !absolute {
					a.warnMissingPublicOrigin(r, "test email")
					data.Error = "A public server address is required for email links."
				} else if err := a.deliverTestEmail(r.Context(), strings.TrimSpace(r.FormValue("test_recipient")), a.requestFQDN(r), appURL); err != nil {
					data.Error = "SMTP connected, but the test message could not be delivered: " + err.Error()
				} else {
					data.Status = "SMTP connection succeeded and the test message was sent."
				}
			} else if err == nil && data.Enabled {
				data.Status = "SMTP settings saved and the relay handshake succeeded. Email features are enabled."
			} else if err == nil {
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

func (a *App) dkimSettingsView(r *http.Request) ([]dkimKeyView, []dkimDomainView) {
	if a.Store == nil {
		return nil, nil
	}
	keys, err := a.Store.ListDKIMSigningKeys(r.Context())
	if err != nil {
		return nil, nil
	}
	domains, err := a.Store.ListDKIMDomains(r.Context())
	if err != nil {
		return nil, nil
	}
	keyViews := make([]dkimKeyView, 0, len(keys))
	for _, key := range keys {
		keyViews = append(keyViews, dkimKeyView{ID: key.ID, Algorithm: key.Algorithm, PublicKey: key.PublicKey, Created: key.CreatedAt.UTC().Format(time.RFC3339)})
	}
	domainViews := make([]dkimDomainView, 0, len(domains))
	for _, d := range domains {
		key, err := a.Store.DKIMSigningKey(r.Context(), d.KeyID)
		if err != nil {
			continue
		}
		v := dkimDomainView{Domain: d.Domain, KeyID: d.KeyID, Selector: d.Selector, Enabled: d.Enabled, Record: dkimDNSRecord(d.Selector, d.Domain, key.Algorithm, key.PublicKey)}
		if d.PreviousKeyID != "" {
			if previous, err := a.Store.DKIMSigningKey(r.Context(), d.PreviousKeyID); err == nil {
				v.PreviousRecord = dkimDNSRecord(d.PreviousSelector, d.Domain, previous.Algorithm, previous.PublicKey)
			}
		}
		if d.OverlapUntil != nil {
			v.Overlap = d.OverlapUntil.UTC().Format(time.RFC3339)
		}
		domainViews = append(domainViews, v)
	}
	return keyViews, domainViews
}

func dkimDNSRecord(selector, domain, algorithm, publicKey string) string {
	der, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil {
		return ""
	}
	value := "v=DKIM1; k=" + algorithm + "; p=" + base64.StdEncoding.EncodeToString(der)
	if len(value) <= 255 {
		return selector + "._domainkey." + domain + " TXT \"" + value + "\""
	}
	chunks := make([]string, 0, (len(value)+199)/200)
	for len(value) > 0 {
		size := 200
		if len(value) < size {
			size = len(value)
		}
		chunks = append(chunks, "\""+value[:size]+"\"")
		value = value[size:]
	}
	return selector + "._domainkey." + domain + " TXT (" + strings.Join(chunks, " ") + ")"
}

func parseSMTPIngressForm(r *http.Request) (int, int64, int, int, error) {
	mxPort := parseSMTPPort(r.FormValue("mx_port"))
	mxSize, sizeErr := strconv.ParseInt(strings.TrimSpace(r.FormValue("mx_max_message_size")), 10, 64)
	mxRecipients, recipientsErr := strconv.Atoi(strings.TrimSpace(r.FormValue("mx_max_recipients")))
	mxConnections, connectionsErr := strconv.Atoi(strings.TrimSpace(r.FormValue("mx_max_connections")))
	if mxPort < 0 || sizeErr != nil || recipientsErr != nil || connectionsErr != nil {
		return 0, 0, 0, 0, errors.New("invalid SMTP ingress form values")
	}
	return mxPort, mxSize, mxRecipients, mxConnections, nil
}

func parseSMTPPort(value string) int {
	port, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return -1
	}
	return port
}

func parseTrustedNetworkLines(value string) []string {
	var networks []string
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			networks = append(networks, line)
		}
	}
	return networks
}

var emailSettingsPageTemplate = template.Must(template.New("admin-email-settings").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Email settings · usenexus</title>
<link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/admin.css"></head>
<body><a class="skip-link" href="#main-content">Skip to main content</a><a class="skip-link" href="#admin-navigation">Skip to navigation</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="Toggle administration navigation"><header class="topbar"><label for="nav-toggle" class="nav-toggle" aria-label="Toggle administration navigation">☰</label><a href="/server/{{.AdminPath}}" class="site-brand">usenexus</a><span class="status status-ok" aria-label="Signed in as {{.Username}}">{{.Username}}</span><form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Sign out</button></form></header><div class="grid"><nav id="admin-navigation" class="sidebar" aria-label="Administration"><label for="nav-toggle" class="nav-toggle" aria-label="Close administration navigation">Close</label><a class="dropdown-item" href="/server/{{.AdminPath}}">Dashboard</a><strong>Server</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/groups">Groups</a><a class="dropdown-item" href="/server/{{.AdminPath}}/users">Users</a><a class="dropdown-item" href="/server/{{.AdminPath}}/domains">Domains</a><a class="dropdown-item" href="/server/{{.AdminPath}}/scheduler">Scheduler</a><a class="dropdown-item" href="/server/{{.AdminPath}}/email">Email</a><a class="dropdown-item" href="/server/{{.AdminPath}}/backup">Backup</a><a class="dropdown-item" href="/server/{{.AdminPath}}/info">Information</a><strong>Security</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/security/ratelimit">Rate limits</a><a class="dropdown-item" href="/server/{{.AdminPath}}/network/geoip">GeoIP</a><a class="dropdown-item" href="/server/{{.AdminPath}}/logs/audit">Audit log</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peers">NNTP peers</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peer-controls">Peer control review</a></nav><main id="main-content" class="site-main"><div class="container container-lg"><header class="page-header"><h1 class="page-title">Email and SMTP settings</h1></header><p>Signed in as {{.Username}}</p>
{{if .Status}}<p class="status" role="status">{{.Status}}</p>{{end}}{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
<p>{{if .Enabled}}Outbound SMTP is connected. Email features are enabled.{{else}}Outbound SMTP is not connected. Email features are disabled.{{end}}</p>
<form class="stack" method="post"><input type="hidden" name="csrf_token" value="{{.CSRF}}">
<div class="form-group"><label for="smtp_host">SMTP host</label><input class="input" id="smtp_host" name="smtp_host" value="{{.SMTP.Host}}" autocomplete="url"></div>
<div class="form-group"><label for="smtp_port">SMTP port</label><input class="input" id="smtp_port" name="smtp_port" type="number" min="1" max="65535" value="{{.SMTP.Port}}" required></div>
<div class="form-group"><label for="smtp_username">SMTP username</label><input class="input" id="smtp_username" name="smtp_username" value="{{.SMTP.Username}}" autocomplete="username"></div>
<div class="form-group"><label for="smtp_password">SMTP password</label><input class="input" id="smtp_password" name="smtp_password" type="password" autocomplete="new-password" placeholder="{{if .PasswordConfigured}}Leave blank to keep the saved password{{else}}No password saved{{end}}"></div><label class="check"><input type="checkbox" name="clear_password" value="1"><span class="check-box"></span><span class="check-label"> Clear saved password</span></label>
<div class="form-group"><label for="smtp_tls">TLS mode</label><select class="input" id="smtp_tls" name="smtp_tls"><option value="auto" {{if eq .SMTP.TLS "auto"}}selected{{end}}>Auto</option><option value="starttls" {{if eq .SMTP.TLS "starttls"}}selected{{end}}>STARTTLS required</option><option value="tls" {{if eq .SMTP.TLS "tls"}}selected{{end}}>Implicit TLS</option><option value="none" {{if eq .SMTP.TLS "none"}}selected{{end}}>Plain SMTP</option></select></div>
<div class="form-group"><label for="from_name">From name</label><input class="input" id="from_name" name="from_name" value="{{.From.Name}}"></div>
<div class="form-group"><label for="from_email">From email</label><input class="input" id="from_email" name="from_email" type="email" value="{{.From.Email}}"></div>
<h2>DKIM signing keys</h2><p>Private keys are encrypted with the installation secret. Sharing a key is explicit: choose the same key for each domain assignment.</p>
{{range .DKIMKeys}}<p><strong>{{.Algorithm}}</strong> · {{.ID}} · created {{.Created}}</p>{{end}}
<fieldset><legend>Generate or import a private key</legend><label for="dkim_private_key">PEM private key (leave blank to generate RSA 2048)</label><textarea class="input" id="dkim_private_key" name="dkim_private_key" autocomplete="off" spellcheck="false"></textarea><button class="btn btn-secondary" name="action" value="dkim_create_key">Create key</button></fieldset>
<fieldset><legend>Assign a key to a domain</legend><div class="form-group"><label for="dkim_domain">Domain/FQDN</label><input class="input" id="dkim_domain" name="dkim_domain" autocomplete="off" required></div><div class="form-group"><label for="dkim_key_id">Signing key</label><select class="input" id="dkim_key_id" name="dkim_key_id" required>{{range .DKIMKeys}}<option value="{{.ID}}">{{.Algorithm}} · {{.ID}}</option>{{end}}</select></div><div class="form-group"><label for="dkim_selector">Selector</label><input class="input" id="dkim_selector" name="dkim_selector" value="usenexus" required></div><label class="check"><input type="checkbox" name="dkim_enabled" value="1"><span class="check-box"></span><span class="check-label"> Enable signing for this domain</span></label><div class="form-group"><label for="dkim_overlap_days">Rotation overlap days when changing keys (0 to disable overlap)</label><input class="input" id="dkim_overlap_days" name="dkim_overlap_days" type="number" min="0" max="90" value="7"></div><button class="btn btn-primary" name="action" value="dkim_save_domain">Save domain assignment</button></fieldset>
{{range .DKIMDomains}}<article><h3>{{.Domain}}</h3><p>Selector: {{.Selector}} · Key: {{.KeyID}} · Signing {{if .Enabled}}enabled{{else}}disabled{{end}}</p><p>Publish exactly: <code>{{.Record}}</code></p>{{if .PreviousRecord}}<p>Keep previous selector record published through {{.Overlap}}: <code>{{.PreviousRecord}}</code></p>{{end}}</article>{{end}}
<div class="form-group"><label for="test_recipient">Test recipient</label><input class="input" id="test_recipient" name="test_recipient" type="email" autocomplete="email"></div>
<h2>Inbound list SMTP</h2><p>These listeners accept mail only for hosted lists. Listener changes require a server restart.</p>
<label class="check"><input type="checkbox" name="mx_enabled" value="true" {{if .MX.Enabled}}checked{{end}}><span class="check-box"></span><span class="check-label"> Enable MX listener</span></label>
<div class="form-group"><label for="mx_address">MX bind address</label><input class="input" id="mx_address" name="mx_address" value="{{.MX.Address}}" required></div><div class="form-group"><label for="mx_port">MX port</label><input class="input" id="mx_port" name="mx_port" type="number" min="0" max="65535" value="{{.MX.Port}}" required></div>
<div class="form-group"><label for="mx_mode">MX source mode</label><select class="input" id="mx_mode" name="mx_mode"><option value="public_mx" {{if eq .MX.Mode "public_mx"}}selected{{end}}>Public MX</option><option value="trusted_upstream_only" {{if eq .MX.Mode "trusted_upstream_only"}}selected{{end}}>Trusted upstreams only</option></select></div>
<div class="form-group"><label for="trusted_networks">Trusted IPv4/IPv6 addresses or CIDRs, one per line</label><textarea class="input" id="trusted_networks" name="trusted_networks" spellcheck="false">{{.TrustedNetworks}}</textarea><p>Matching uses the TCP peer and permits list ingestion only.</p></div>
<label class="check"><input type="checkbox" name="mx_require_starttls" value="true" {{if .MX.RequireSTARTTLS}}checked{{end}}><span class="check-box"></span><span class="check-label"> Require STARTTLS on MX</span></label><label class="check"><input type="checkbox" name="mx_auth_enabled" value="true" {{if .MX.AuthEnabled}}checked{{end}}><span class="check-box"></span><span class="check-label"> Enable MX SMTP AUTH</span></label><label class="check"><input type="checkbox" name="mx_require_auth" value="true" {{if .MX.RequireAuth}}checked{{end}}><span class="check-box"></span><span class="check-label"> Require AUTH except for trusted ingress peers</span></label>
<div class="form-group"><label for="mx_max_message_size">Maximum message bytes</label><input class="input" id="mx_max_message_size" name="mx_max_message_size" type="number" min="1" value="{{.MX.MaxMessageSize}}" required></div><div class="form-group"><label for="mx_max_recipients">Maximum recipients</label><input class="input" id="mx_max_recipients" name="mx_max_recipients" type="number" min="1" value="{{.MX.MaxRecipients}}" required></div><div class="form-group"><label for="mx_max_connections">Maximum connections</label><input class="input" id="mx_max_connections" name="mx_max_connections" type="number" min="1" value="{{.MX.MaxConnections}}" required></div>
<h3>Authenticated submission (STARTTLS)</h3><label class="check"><input type="checkbox" name="submission_enabled" value="true" {{if .Submission.Enabled}}checked{{end}}><span class="check-box"></span><span class="check-label"> Enable port 587 submission</span></label><div class="form-group"><label for="submission_address">Submission bind address</label><input class="input" id="submission_address" name="submission_address" value="{{.Submission.Address}}" required></div><div class="form-group"><label for="submission_port">Submission port</label><input class="input" id="submission_port" name="submission_port" type="number" min="0" max="65535" value="{{.Submission.Port}}" required></div>
<h3>Authenticated submission (implicit TLS)</h3><label class="check"><input type="checkbox" name="smtps_enabled" value="true" {{if .SMTPS.Enabled}}checked{{end}}><span class="check-box"></span><span class="check-label"> Enable port 465 SMTPS</span></label><div class="form-group"><label for="smtps_address">SMTPS bind address</label><input class="input" id="smtps_address" name="smtps_address" value="{{.SMTPS.Address}}" required></div><div class="form-group"><label for="smtps_port">SMTPS port</label><input class="input" id="smtps_port" name="smtps_port" type="number" min="0" max="65535" value="{{.SMTPS.Port}}" required></div>
<button class="btn btn-primary" name="action" value="save">Save and test connection</button><button class="btn btn-secondary" name="action" value="test">Save and send test email</button></form>
<p><a href="/server/{{.AdminPath}}/email/templates">Manage email templates</a></p></div></main></div><footer class="admin-footer"><div class="admin-footer-content"><span><a href="/server/{{.AdminPath}}/info">usenexus server information</a></span><span class="admin-footer-separator">·</span><span>Server administration</span></div></footer></body></html>`))

func validateEmailRecipient(address string) error {
	parsed, err := mail.ParseAddress(address)
	if err != nil || parsed.Address != address {
		return errors.New("test recipient email address is invalid")
	}
	return nil
}
