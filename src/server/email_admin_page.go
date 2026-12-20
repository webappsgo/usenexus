package server

import (
	"html/template"
	"net/http"
	"sort"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/server/service"
)

type emailAdminPageData struct {
	CSRF           string
	Theme          string
	Lang           string
	Dir            string
	NextTheme      string
	ThemeIcon      string
	GuestCSRF      string
	Username       string
	Email          string
	AdminPath      string
	Selected       string
	Subject        string
	Body           string
	Status         string
	Error          string
	SMTPConfigured bool
	Templates      []emailAdminTemplate
	Variables      []string
	PreviewSubject string
	PreviewText    string
	PreviewHTML    template.HTML
	TestSent       bool
	TestRecipient  string
	TestTemplate   string
	TestSubject    string
}

type emailAdminTemplate struct {
	Name   string
	Custom bool
}

func (a *App) adminEmailTemplatePage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 131072); err != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
			return
		}
	}
	templates := emailTemplates{directory: a.EmailTemplateDir, logger: a.Logger}
	data := emailAdminPageData{Username: admin.Username, Email: admin.Email, AdminPath: a.configSnapshot().Server.AdminPath, SMTPConfigured: a.emailConfigured(), Theme: a.adminPreferenceTheme(r), Lang: requestLanguage(r), Dir: i18n.Direction(requestLanguage(r)), NextTheme: nextPreferenceTheme(a.adminPreferenceTheme(r)), ThemeIcon: themeIcon(a.adminPreferenceTheme(r)), GuestCSRF: ensurePreferenceCSRF(w, r, a), Status: r.URL.Query().Get("status")}
	if flash, ok := a.consumeAdminEmailTestFlash(session.TokenHash); ok {
		data.TestSent, data.TestRecipient, data.TestTemplate, data.TestSubject = true, flash.recipient, flash.template, flash.subject
	}
	if csrf, err := r.Cookie(csrfCookieName); err == nil && service.CSRFMatches(csrf.Value, session.CSRFHash) {
		data.CSRF = csrf.Value
	}
	if data.SMTPConfigured {
		names, err := templates.names()
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		for _, name := range names {
			_, custom, err := templates.content(name)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			data.Templates = append(data.Templates, emailAdminTemplate{Name: name, Custom: custom})
		}
	}
	data.Selected = chi.URLParam(r, "name")
	for variable := range allowedEmailTemplateVariables {
		data.Variables = append(data.Variables, variable)
	}
	sort.Strings(data.Variables)
	if data.Selected == "" {
		data.Selected = r.URL.Query().Get("template")
	}
	if data.Selected != "" {
		content, _, err := templates.content(data.Selected)
		if err != nil {
			data.Error = "Email template not found."
		} else if data.Subject, data.Body, err = splitEmailTemplate(content); err != nil {
			data.Error = err.Error()
		}
	}
	if r.Method == http.MethodPost && data.Selected != "" {
		data.Subject, data.Body = r.FormValue("subject"), r.FormValue("body")
		switch {
		case strings.HasSuffix(r.URL.Path, "/reset"):
			if r.FormValue("confirm") != data.Selected {
				data.Error = "Type the template name to confirm the reset."
			} else if err := templates.reset(data.Selected); err != nil {
				data.Error = "The email template could not be reset."
			} else {
				content, _, err := templates.content(data.Selected)
				if err != nil {
					data.Error = "The embedded email template could not be loaded."
				} else {
					data.Subject, data.Body, _ = splitEmailTemplate(content)
					data.Status = "Template reset to its embedded default."
				}
			}
		case strings.HasSuffix(r.URL.Path, "/preview"):
			a.renderAdminEmailTemplatePreview(r, &data, composeEmailTemplate(data.Subject, data.Body))
		default:
			if err := templates.save(data.Selected, composeEmailTemplate(data.Subject, data.Body)); err != nil {
				data.Error = err.Error()
			} else {
				data.Status = "Template saved. Changes apply to the next email sent."
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := emailAdminPageTemplate.Execute(w, data); err != nil {
		a.Logger.Error("render email template admin page", "error", err)
	}
}

func (a *App) renderAdminEmailTemplatePreview(r *http.Request, data *emailAdminPageData, content []byte) {
	link, absolute := a.BuildAbsoluteURL(r, "/server/auth/verify/sample-token")
	if data.Selected == "password_reset" {
		link, absolute = a.BuildAbsoluteURL(r, "/server/auth/password/reset/sample-token")
	}
	fqdn := a.requestFQDN(r)
	if !absolute || fqdn == "" {
		a.warnMissingPublicOrigin(r, "email template preview")
		data.Error = "A valid public server address is required to render email links."
		return
	}
	expiry := emailExpiryLabel(a.configSnapshot().Users.Registration.EmailVerifyTTL)
	if data.Selected == "password_reset" {
		expiry = emailExpiryLabel(a.configSnapshot().Users.PasswordResetTTL)
	}
	appURL, _ := a.BuildAbsoluteURL(r, "/")
	message, err := renderEmailTemplate(data.Selected, content, link, "preview@example.test", "sampleuser", a.configSnapshot().Server.Branding.Title, appURL, fqdn, expiry, "192.0.2.1")
	if err != nil {
		data.Error = err.Error()
		return
	}
	data.PreviewSubject, data.PreviewText, data.PreviewHTML = message.Subject, message.Text, template.HTML(message.HTML)
}

var emailAdminPageTemplate = template.Must(template.New("admin-email-templates").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Email templates · usenexus</title>
<link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/admin.css"></head>
<body><a class="skip-link" href="#main-content">Skip to main content</a><a class="skip-link" href="#admin-navigation">Skip to navigation</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="Toggle administration navigation"><header class="topbar"><label for="nav-toggle" class="nav-toggle" aria-label="Toggle administration navigation">☰</label><a href="/server/{{.AdminPath}}" class="site-brand">usenexus</a><span class="status status-ok" aria-label="Signed in as {{.Username}}">{{.Username}}</span><form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Sign out</button></form></header><div class="grid"><nav id="admin-navigation" class="sidebar" aria-label="Administration"><label for="nav-toggle" class="nav-toggle" aria-label="Close administration navigation">Close</label><a class="dropdown-item" href="/server/{{.AdminPath}}">Dashboard</a><strong>Server</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/groups">Groups</a><a class="dropdown-item" href="/server/{{.AdminPath}}/users">Users</a><a class="dropdown-item" href="/server/{{.AdminPath}}/domains">Domains</a><a class="dropdown-item" href="/server/{{.AdminPath}}/scheduler">Scheduler</a><a class="dropdown-item" href="/server/{{.AdminPath}}/email">Email</a><a class="dropdown-item" href="/server/{{.AdminPath}}/backup">Backup</a><a class="dropdown-item" href="/server/{{.AdminPath}}/info">Information</a><strong>Security</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/security/ratelimit">Rate limits</a><a class="dropdown-item" href="/server/{{.AdminPath}}/network/geoip">GeoIP</a><a class="dropdown-item" href="/server/{{.AdminPath}}/logs/audit">Audit log</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peers">NNTP peers</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peer-controls">Peer control review</a></nav><main id="main-content" class="site-main"><div class="container container-lg"><header class="page-header"><h1 class="page-title">Email templates</h1></header><p>Signed in as {{.Username}}</p>
{{if not .SMTPConfigured}}<p role="status">SMTP is not configured. Email features and template editing are disabled. <a href="/server/{{.AdminPath}}/email">Configure SMTP</a>.</p>{{else}}
{{if .TestSent}}<p class="status" role="status">Test email sent to {{.TestRecipient}} using template {{.TestTemplate}} with subject: {{.TestSubject}}</p>{{else if .Status}}<p class="status" role="status">{{.Status}}</p>{{end}}{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
<h2>Templates</h2><ul>{{range .Templates}}<li><a href="/server/{{$.AdminPath}}/email/templates/{{.Name}}">{{.Name}}</a> — {{if .Custom}}custom{{else}}default{{end}}</li>{{end}}</ul>
{{if .Selected}}<h2>Edit {{.Selected}}</h2><form id="email-template-editor" class="stack" method="post" action="/server/{{$.AdminPath}}/email/templates/{{.Selected}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><div class="form-group"><label for="template-subject">Subject</label><input class="input" id="template-subject" name="subject" list="email-template-variables" value="{{.Subject}}" maxlength="998" required></div><div class="form-group"><label for="template-body">Body</label><textarea class="input" id="template-body" name="body" spellcheck="false" aria-describedby="variables" required>{{.Body}}</textarea></div><pre id="email-template-highlighting" aria-label="Variable syntax highlighting"></pre><div id="variables" aria-label="Available template variables"><h3>Available variables</h3>{{range .Variables}}<button type="button" class="btn btn-secondary btn-sm email-template-variable" data-variable="{{.}}">{{.}}</button> {{end}}</div><div id="variable-suggestions" role="listbox" aria-label="Matching variables" hidden></div><datalist id="email-template-variables">{{range .Variables}}<option value="{{.}}">{{end}}</datalist><p id="template-validation" role="status" aria-live="polite">Unknown variables block saving. Preview validates and renders the submitted content without saving it.</p><section class="preview" id="live-email-preview" aria-label="Live email preview"><p>Live preview is loading.</p></section><button class="btn btn-primary" type="submit">Save template</button><button class="btn btn-secondary" type="submit" formaction="/server/{{$.AdminPath}}/email/templates/{{.Selected}}/preview">Preview template</button></form><details><summary>Reset to default</summary><p>Type {{.Selected}} to confirm removing the custom template.</p><form class="stack" method="post" action="/server/{{$.AdminPath}}/email/templates/{{.Selected}}/reset"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><div class="form-group"><label for="reset-confirm">Template name</label><input class="input" id="reset-confirm" name="confirm" required></div><button class="btn btn-danger" type="submit">Reset template</button></form></details><h3>Send test email</h3><p>This sends a real message rendered with sample data. Leave subject and body blank to use the saved template.</p><form class="stack" method="post" action="/server/{{$.AdminPath}}/email/templates/{{.Selected}}/test"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><div class="form-group"><label for="test-to">Recipient email</label><input class="input" id="test-to" name="to" type="email" value="{{$.Email}}" maxlength="254" required></div><div class="form-group"><label for="test-subject">Unsaved subject (optional)</label><input class="input" id="test-subject" name="subject" maxlength="255"></div><div class="form-group"><label for="test-body">Unsaved body (optional)</label><textarea class="input" id="test-body" name="body" maxlength="32768"></textarea></div><button class="btn btn-primary" type="submit">Send test email</button></form>{{if .Selected}}<script defer src="/static/js/email-template-editor.js"></script>{{end}}{{end}}
{{if .PreviewSubject}}<section class="preview" aria-label="Email preview"><h2>{{.PreviewSubject}}</h2><div>{{.PreviewHTML}}</div><details><summary>Plain-text alternative</summary><pre>{{.PreviewText}}</pre></details></section>{{end}}
<h2>Available variables</h2><p><code>{app_name}</code>, <code>{app_url}</code>, <code>{fqdn}</code>, <code>{recipient_email}</code>, <code>{recipient_username}</code>, <code>{verify_link}</code>, <code>{reset_link}</code>, <code>{expires}</code>, <code>{timestamp}</code>, <code>{year}</code>, and template-specific notification values.</p>{{end}}
<p><a href="/server/{{.AdminPath}}">Return to administration</a></p></div></main></div><footer class="admin-footer"><div class="admin-footer-content"><span><a href="/server/{{.AdminPath}}/info">usenexus server information</a></span><span class="admin-footer-separator">·</span><span>Server administration</span></div></footer></body></html>`))
