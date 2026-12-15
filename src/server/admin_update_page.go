package server

import (
	"bytes"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
)

type updateAdminPageData struct {
	Settings        config.UpdateConfig
	CSRF            string
	Action          string
	Message         string
	Errors          []string
	CurrentVersion  string
	LatestVersion   string
	Channel         string
	UpdateAvailable bool
}

var updateAdminPageTemplate = template.Must(template.New("admin-updates-page").Parse(`<section class="section-card"><h2>Update policy</h2>{{if .Message}}<p role="status" class="alert alert-info">{{.Message}}</p>{{end}}{{if .Errors}}<ul role="alert" class="error-list">{{range .Errors}}<li>{{.}}</li>{{end}}</ul>{{end}}<form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label>Release channel <select class="input" name="branch"><option value="stable"{{if eq .Settings.Branch "stable"}} selected{{end}}>Stable</option><option value="beta"{{if eq .Settings.Branch "beta"}} selected{{end}}>Beta</option><option value="devel"{{if eq .Settings.Branch "devel"}} selected{{end}}>Development</option></select></label><label><input type="checkbox" name="auto_install"{{if .Settings.AutoInstall}} checked{{end}}> Automatically install eligible releases during the scheduled update check</label><label>Defer scheduled updates (days) <input class="input" type="number" min="0" max="365" name="defer_days" value="{{.Settings.DeferDays}}"></label><p>Manual update commands ignore this defer period. Automatic installation is disabled by default.</p><label>Minimum CLI version <input class="input" name="cli_min_version" maxlength="100" value="{{.Settings.CLIMinVersion}}"></label><label>Minimum agent version <input class="input" name="agent_min_version" maxlength="100" value="{{.Settings.AgentMinVersion}}"></label><p>These minimum versions are returned verbatim by the autodiscovery API and are never inferred from the server version.</p><button class="btn btn-primary" type="submit">Save update settings</button></form><h2>Release status</h2><p>Running version: {{.CurrentVersion}}</p>{{if .LatestVersion}}<p>Latest checked version: {{.LatestVersion}} (channel {{.Channel}})</p>{{end}}<form method="post" action="{{.Action}}/check"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button type="submit">Check for updates</button></form>{{if .UpdateAvailable}}<form method="post" action="{{.Action}}/apply"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label>Type UPDATE to apply <input name="confirm" required></label><button type="submit">Apply update</button></form><form method="post" action="{{.Action}}/dismiss"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="version" value="{{.LatestVersion}}"><button type="submit">Dismiss this version</button></form>{{end}}</section>`))

func (a *App) adminUpdatesPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
			a.renderAdminUpdatesPage(w, r, a.configSnapshot().Server.Update, "The form expired or could not be read.", nil, http.StatusForbidden)
			return
		}
		settings := a.configSnapshot().Server.Update
		settings.Branch = strings.TrimSpace(r.FormValue("branch"))
		settings.AutoInstall = r.FormValue("auto_install") == "on"
		deferDays, err := strconv.Atoi(strings.TrimSpace(r.FormValue("defer_days")))
		if err != nil {
			a.renderAdminUpdatesPage(w, r, settings, "Enter a whole number for the defer period.", []string{"Defer days must be between 0 and 365."}, http.StatusUnprocessableEntity)
			return
		}
		settings.DeferDays = deferDays
		settings.CLIMinVersion = strings.TrimSpace(r.FormValue("cli_min_version"))
		settings.AgentMinVersion = strings.TrimSpace(r.FormValue("agent_min_version"))
		if err := config.ValidateUpdateSettings(settings); err != nil {
			a.renderAdminUpdatesPage(w, r, settings, "Review the update settings and try again.", []string{err.Error()}, http.StatusUnprocessableEntity)
			return
		}
		if strings.TrimSpace(a.ConfigPath) == "" {
			a.renderAdminUpdatesPage(w, r, settings, "Update settings cannot be saved by this server process.", nil, http.StatusServiceUnavailable)
			return
		}
		if err := config.SaveUpdateSettings(a.ConfigPath, settings); err != nil {
			a.Logger.Error("save administrator update settings", "request_id", RequestIDFromContext(r.Context()), "error", err)
			a.renderAdminUpdatesPage(w, r, settings, "Update settings could not be saved.", nil, http.StatusBadRequest)
			return
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Update = settings })
		a.recordAudit(r, audit.Entry{Event: "admin.update_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/updates?status="+url.QueryEscape("Update settings saved."), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.renderAdminUpdatesPage(w, r, a.configSnapshot().Server.Update, r.URL.Query().Get("status"), nil, http.StatusOK)
}

func (a *App) renderAdminUpdatesPage(w http.ResponseWriter, r *http.Request, settings config.UpdateConfig, message string, validation []string, status int) {
	csrf := ""
	if session, _, ok := a.currentAdmin(r); ok {
		if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
			csrf = cookie.Value
		}
	}
	var body strings.Builder
	current := a.version
	if current == "" {
		current = "devel"
	}
	state, hasState, stateErr := a.Store.ReadUpdateCheckState(r.Context())
	if stateErr != nil {
		a.internalError(w, r, stateErr)
		return
	}
	data := updateAdminPageData{Settings: settings, CSRF: csrf, Action: "/server/" + a.configSnapshot().Server.AdminPath + "/updates", Message: message, Errors: validation, CurrentVersion: current, Channel: settings.Branch}
	if hasState {
		data.LatestVersion = state.LatestVersion
		data.UpdateAvailable = state.Available
		if _, admin, ok := a.currentAdmin(r); ok {
			preferences, err := a.Store.AdminPreferencesByID(r.Context(), admin.ID)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			if preferences.UpdateDismissedVersion == state.LatestVersion {
				data.UpdateAvailable = false
			}
		}
	}
	if err := updateAdminPageTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Updates", Body: template.HTML(body.String())}, status)
}

func (a *App) adminUpdateActionPage(w http.ResponseWriter, r *http.Request) {
	session, _, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
		a.renderAdminUpdatesPage(w, r, a.configSnapshot().Server.Update, "The form expired or could not be read.", nil, http.StatusForbidden)
		return
	}
	action := strings.TrimPrefix(r.URL.Path, "/server/"+a.configSnapshot().Server.AdminPath+"/updates")
	payload := map[string]string{}
	switch action {
	case "/apply":
		if r.FormValue("confirm") != "UPDATE" {
			a.renderAdminUpdatesPage(w, r, a.configSnapshot().Server.Update, "Type UPDATE exactly to apply this release.", nil, http.StatusUnprocessableEntity)
			return
		}
	case "/dismiss":
		payload["version"] = strings.TrimSpace(r.FormValue("version"))
	}
	encoded, _ := json.Marshal(payload)
	request := r.Clone(r.Context())
	request.URL = new(url.URL)
	*request.URL = *r.URL
	request.URL.Path = "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath + "/updates" + action
	request.Body = io.NopCloser(bytes.NewReader(encoded))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	a.adminUpdatesAPI(response, request)
	if response.Code < 200 || response.Code >= 300 {
		var result struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(response.Body.Bytes(), &result)
		if result.Message == "" {
			result.Message = "The update action could not be completed."
		}
		a.renderAdminUpdatesPage(w, r, a.configSnapshot().Server.Update, result.Message, nil, response.Code)
		return
	}
	message := "Update check completed."
	switch action {
	case "/apply":
		message = "The verified update has been staged and the server will restart."
	case "/dismiss":
		message = "This update was dismissed for your account."
	}
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/updates?status="+url.QueryEscape(message), http.StatusSeeOther)
}
