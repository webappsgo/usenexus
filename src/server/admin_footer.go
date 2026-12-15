package server

import (
	"encoding/json"
	"html/template"
	"net/http"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
)

type adminFooterPageData struct {
	AdminPath       string
	CSRF            string
	HTML            string
	Problem         string
	Notice          string
	Sanitized       string
	RenderedPreview template.HTML
}

var adminFooterTemplate = template.Must(template.New("admin-footer").Parse(`<section class="section-card"><h2>Custom footer</h2><p>This HTML block appears above the application footer. Leave it empty to restore the default.</p>{{if .Notice}}<p role="status" class="alert alert-info">{{.Notice}}</p>{{end}}{{if .Problem}}<p role="alert" class="alert alert-error">{{.Problem}}</p>{{end}}<form class="stack" method="post" action="/server/{{.AdminPath}}/footer"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="footer-html">Footer HTML</label><textarea class="input" id="footer-html" name="html" rows="12" maxlength="262144">{{.HTML}}</textarea><button class="btn btn-primary" type="submit">Save footer</button></form><h3>Sanitized HTML</h3><pre><code>{{.Sanitized}}</code></pre><h3>Rendered preview</h3><div class="operator-footer-preview">{{.RenderedPreview}}</div></section>`))

func (a *App) adminFooterPage(w http.ResponseWriter, r *http.Request) {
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
	content := a.configSnapshot().Server.Branding.Content.Footer
	html := config.LocalizedBrandingPageBody(content, "default")
	problem := ""
	status := http.StatusOK
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 300<<10); err != nil || !a.validSessionCSRF(r, session) {
			problem, status = "The form expired or could not be read.", http.StatusForbidden
		} else if strings.TrimSpace(a.ConfigPath) == "" {
			problem, status = "Footer content cannot be saved because the server configuration path is unavailable.", http.StatusServiceUnavailable
		} else {
			html = r.FormValue("html")
			if strings.TrimSpace(html) == "" {
				if err := config.ResetBrandingPageContent(a.ConfigPath, "footer"); err != nil {
					problem, status = "Footer content could not be reset.", http.StatusServiceUnavailable
				} else {
					content = config.BrandingPageContentConfig{}
				}
			} else {
				if content.Body == nil {
					content.Body = make(map[string]string)
				}
				content.Format = "html"
				content.Body["default"] = html
				if err := config.ValidateBrandingPageContent("footer", content); err != nil {
					problem, status = err.Error(), http.StatusUnprocessableEntity
				} else if err := config.SaveBrandingPageContent(a.ConfigPath, "footer", content); err != nil {
					problem, status = "Footer content could not be saved.", http.StatusServiceUnavailable
					a.Logger.Error("save footer content", "error", err)
				}
			}
			if problem == "" {
				a.updateConfig(func(cfg *appConfig) { cfg.Server.Branding.Content.Footer = content })
				a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"setting": "server.branding.content.footer"}, Result: "success"})
				http.Redirect(w, r, r.URL.Path+"?status=Footer+content+saved.", http.StatusSeeOther)
				return
			}
		}
	}
	csrf := ""
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = cookie.Value
	}
	var body strings.Builder
	preview := renderFooterPreview(a, r, html)
	data := adminFooterPageData{AdminPath: a.configSnapshot().Server.AdminPath, CSRF: csrf, HTML: html, Problem: problem, Notice: r.URL.Query().Get("status"), Sanitized: string(preview), RenderedPreview: preview}
	if err := adminFooterTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Footer", Lead: "Edit the sanitized custom footer block.", Body: template.HTML(body.String())}, status)
}

func (a *App) adminFooterAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		content := a.configSnapshot().Server.Branding.Content.Footer
		html := config.LocalizedBrandingPageBody(content, "default")
		writeJSON(w, http.StatusOK, map[string]string{"html": html, "preview": string(renderFooterPreview(a, r, html))})
	case http.MethodPatch:
		var request struct {
			HTML json.RawMessage `json:"html"`
		}
		if err := decodeAdminSecurityJSON(w, r, &request); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A JSON footer object is required.")
			return
		}
		var html string
		if len(request.HTML) == 0 || request.HTML[0] != '"' || json.Unmarshal(request.HTML, &html) != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Footer html must be a string.")
			return
		}
		if strings.TrimSpace(a.ConfigPath) == "" {
			writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The server configuration path is unavailable.")
			return
		}
		var content config.BrandingPageContentConfig
		if strings.TrimSpace(html) != "" {
			content = a.configSnapshot().Server.Branding.Content.Footer
			if content.Body == nil {
				content.Body = make(map[string]string)
			}
			content.Format = "html"
			content.Body["default"] = html
			if err := config.ValidateBrandingPageContent("footer", content); err != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
				return
			}
			if err := config.SaveBrandingPageContent(a.ConfigPath, "footer", content); err != nil {
				a.Logger.Error("save footer content", "error", err)
				writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Footer content could not be saved.")
				return
			}
		} else if err := config.ResetBrandingPageContent(a.ConfigPath, "footer"); err != nil {
			writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Footer content could not be reset.")
			return
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Branding.Content.Footer = content })
		a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"setting": "server.branding.content.footer"}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]string{"html": html, "preview": string(renderFooterPreview(a, r, html))})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH for footer content.")
	}
}

func renderFooterPreview(a *App, r *http.Request, html string) template.HTML {
	for variable, value := range a.operatorContentVariables() {
		html = strings.ReplaceAll(html, "{"+variable+"}", template.HTMLEscapeString(value))
	}
	return renderOperatorContent("footer", "html", html)
}
