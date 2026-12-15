package server

import (
	"html/template"
	"net/http"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
)

type adminHelpPageData struct {
	CSRF, Action, Error, Message, Content, MCP string
	Lang                                       string
}

var adminHelpPageTemplate = template.Must(template.New("admin-help-pages").Funcs(serverPageTemplateFuncs()).Parse(`<section class="section-card"><h2>{{tr .Lang "Help page content"}}</h2>{{if .Message}}<p role="status" class="alert alert-info">{{tr .Lang .Message}}</p>{{end}}{{if .Error}}<p role="alert" class="alert alert-error">{{tr .Lang .Error}}</p>{{end}}<form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="help-content">{{tr .Lang "Public help page Markdown (English)"}}</label><textarea class="input" id="help-content" name="content" rows="18" required>{{.Content}}</textarea><label for="help-mcp">{{tr .Lang "MCP project help Markdown"}}</label><textarea class="input" id="help-mcp" name="mcp" rows="18" required>{{.MCP}}</textarea><button class="btn btn-primary" type="submit">{{tr .Lang "Save help pages"}}</button></form><form method="post" action="{{.Action}}/delete"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="help-confirm">{{tr .Lang "Type the page name to reset it"}}: help</label><input class="input" id="help-confirm" name="confirm" required autocomplete="off"><button class="btn btn-secondary" type="submit">{{tr .Lang "Reset page"}}</button></form></section>`))

func (a *App) adminHelpPagesPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	settings := a.configSnapshot().Server.Pages.Help
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 450<<10); err != nil || !a.validSessionCSRF(r, session) {
			a.renderAdminHelpPages(w, r, settings, "The form expired or could not be read.", "", http.StatusForbidden)
			return
		}
		content := make(map[string]string, len(settings.Content)+1)
		for language, value := range settings.Content {
			content[language] = value
		}
		content["en"] = strings.TrimSpace(r.FormValue("content"))
		settings = config.HelpPageConfig{Content: content, MCP: strings.TrimSpace(r.FormValue("mcp"))}
		if err := config.SaveHelpPageSettings(a.ConfigPath, settings); err != nil {
			a.renderAdminHelpPages(w, r, settings, err.Error(), "", http.StatusUnprocessableEntity)
			return
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Pages.Help = settings })
		a.recordAudit(r, audit.Entry{Event: "admin.help_pages_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		http.Redirect(w, r, r.URL.Path+"?status=Help+pages+saved.", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.renderAdminHelpPages(w, r, settings, "", r.URL.Query().Get("status"), http.StatusOK)
}

func (a *App) renderAdminHelpPages(w http.ResponseWriter, r *http.Request, settings config.HelpPageConfig, problem, message string, status int) {
	csrf := ""
	if session, _, ok := a.currentAdmin(r); ok {
		if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
			csrf = cookie.Value
		}
	}
	content := settings.Content["en"]
	if strings.TrimSpace(content) == "" {
		content = settings.Content["default"]
	}
	var body strings.Builder
	if err := adminHelpPageTemplate.Execute(&body, adminHelpPageData{CSRF: csrf, Action: "/server/" + a.configSnapshot().Server.AdminPath + "/pages/help", Error: problem, Message: message, Content: content, MCP: settings.MCP, Lang: requestLanguage(r)}); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: translateServerPageText(requestLanguage(r), "Help pages"), Body: template.HTML(body.String())}, status)
}

func (a *App) adminHelpPagesAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": a.configSnapshot().Server.Pages.Help})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH for help page settings.")
		return
	}
	if token.Scope == "read" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
		return
	}
	var settings config.HelpPageConfig
	if err := decodeAdminJSON(w, r, 450<<10, &settings); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid help page configuration is required.")
		return
	}
	if err := config.SaveHelpPageSettings(a.ConfigPath, settings); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}
	a.updateConfig(func(cfg *appConfig) { cfg.Server.Pages.Help = settings })
	a.recordAudit(r, audit.Entry{Event: "admin.help_pages_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Source: "api", Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": settings})
}
