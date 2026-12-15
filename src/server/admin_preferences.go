package server

import (
	"bytes"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type adminAppearanceFormData struct {
	CSRF        string
	Action      string
	Message     string
	Preferences store.AdminPreferences
}

type adminNotificationFormData struct {
	CSRF           string
	Action         string
	Message        string
	EmailAvailable bool
	EmailSettings  string
	Preferences    store.AdminPreferences
	Events         []adminNotificationEvent
}

type adminNotificationEvent struct {
	Key      string
	Label    string
	Category string
	Email    bool
	Required bool
	Start    bool
}

type adminPreferencesPatch struct {
	Theme         *string                 `json:"theme"`
	FontSize      *string                 `json:"font_size"`
	ReduceMotion  *bool                   `json:"reduce_motion"`
	DateFormat    *string                 `json:"date_format"`
	TimeFormat    *string                 `json:"time_format"`
	Notifications *adminNotificationPatch `json:"notifications"`
}

type adminNotificationPatch struct {
	WebUI map[string]bool `json:"webui"`
	Email map[string]bool `json:"email"`
}

var adminAppearanceFormTemplate = template.Must(template.New("admin-appearance-form").Parse(`<section class="section-card" aria-labelledby="appearance-settings-heading"><h2 id="appearance-settings-heading">Appearance settings</h2><form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="admin-theme">Theme</label><select class="input" id="admin-theme" name="theme"><option value="dark"{{if eq .Preferences.Theme "dark"}} selected{{end}}>Dark</option><option value="light"{{if eq .Preferences.Theme "light"}} selected{{end}}>Light</option><option value="auto"{{if eq .Preferences.Theme "auto"}} selected{{end}}>Automatic</option></select><label for="admin-font-size">Font size</label><select class="input" id="admin-font-size" name="font_size"><option value="small"{{if eq .Preferences.FontSize "small"}} selected{{end}}>Small</option><option value="medium"{{if eq .Preferences.FontSize "medium"}} selected{{end}}>Medium</option><option value="large"{{if eq .Preferences.FontSize "large"}} selected{{end}}>Large</option></select><fieldset><legend>Accessibility</legend><label><input type="checkbox" name="reduce_motion"{{if .Preferences.ReduceMotion}} checked{{end}}> Reduce motion</label><p>Minimize animations and transitions.</p></fieldset><label for="admin-date-format">Date format</label><select class="input" id="admin-date-format" name="date_format"><option value="YYYY-MM-DD"{{if eq .Preferences.DateFormat "YYYY-MM-DD"}} selected{{end}}>YYYY-MM-DD</option><option value="MM/DD/YYYY"{{if eq .Preferences.DateFormat "MM/DD/YYYY"}} selected{{end}}>MM/DD/YYYY</option><option value="DD/MM/YYYY"{{if eq .Preferences.DateFormat "DD/MM/YYYY"}} selected{{end}}>DD/MM/YYYY</option></select><label for="admin-time-format">Time format</label><select class="input" id="admin-time-format" name="time_format"><option value="12h"{{if eq .Preferences.TimeFormat "12h"}} selected{{end}}>12 hour</option><option value="24h"{{if eq .Preferences.TimeFormat "24h"}} selected{{end}}>24 hour</option></select><button class="btn btn-primary" type="submit">Save changes</button></form></section>`))

var adminNotificationFormTemplate = template.Must(template.New("admin-notification-form").Parse(`<section class="section-card" aria-labelledby="notification-settings-heading"><h2 id="notification-settings-heading">Notification preferences</h2><form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">Event</th><th scope="col">WebUI</th>{{if .EmailAvailable}}<th scope="col">Email</th>{{end}}</tr></thead><tbody>{{range .Events}}{{if .Start}}<tr><th colspan="{{if $.EmailAvailable}}3{{else}}2{{end}}" scope="rowgroup">{{.Category}}</th></tr>{{end}}<tr><th scope="row">{{.Label}}</th><td>{{if .Required}}<span aria-label="Required and cannot be disabled">On (required)</span>{{else}}<label><input type="checkbox" name="webui_{{.Key}}"{{if index $.Preferences.Notifications.WebUI .Key}} checked{{end}}> On</label>{{end}}</td>{{if $.EmailAvailable}}<td>{{if .Email}}{{if .Required}}<span aria-label="Required and cannot be disabled">On (required)</span>{{else}}<label><input type="checkbox" name="email_{{.Key}}"{{if index $.Preferences.Notifications.Email .Key}} checked{{end}}> On</label>{{end}}{{else}}—{{end}}</td>{{end}}</tr>{{end}}</tbody></table></div>{{if not .EmailAvailable}}<p>Email features require SMTP configuration. <a href="{{.EmailSettings}}">Configure email</a></p>{{end}}<button class="btn btn-primary" type="submit">Save preferences</button></form></section>`))

var adminNotificationEvents = []adminNotificationEvent{
	{Key: "login_alert", Label: "Login from a new IP or device", Category: "Security", Required: true, Start: true},
	{Key: "security_alert", Label: "Security alert", Category: "Security", Required: true},
	{Key: "two_factor_changed", Label: "Two-factor authentication enabled or disabled", Category: "Security", Required: true},
	{Key: "password_changed", Label: "Password changed", Category: "Security", Required: true},
	{Key: "token_regenerated", Label: "API token regenerated", Category: "Security", Required: true},
	{Key: "recovery_key_used", Label: "Recovery key used", Category: "Security", Required: true},
	{Key: "recovery_keys_low", Label: "Recovery keys running low", Category: "Security", Required: true},
	{Key: "ssl_expiring", Label: "SSL certificate expiring", Category: "Server", Email: true, Start: true},
	{Key: "ssl_renewed", Label: "SSL certificate renewed", Category: "Server", Email: true},
	{Key: "ssl_renewal_failed", Label: "SSL certificate renewal failed", Category: "Server", Email: true},
	{Key: "update_available", Label: "Update available", Category: "Server", Email: true},
	{Key: "update_installed", Label: "Update installed", Category: "Server", Email: true},
	{Key: "update_failed", Label: "Update failed", Category: "Server", Email: true},
	{Key: "update_staged", Label: "Update staged", Category: "Server", Email: true},
	{Key: "disk_low", Label: "Disk space low", Category: "Server", Email: true},
	{Key: "database_error", Label: "Database connection problem", Category: "Server", Email: true},
	{Key: "backup_complete", Label: "Backup completed", Category: "Backup", Email: true, Start: true},
	{Key: "backup_failed", Label: "Backup failed", Category: "Backup", Email: true},
	{Key: "scheduler_error", Label: "Scheduled task failed", Category: "Scheduler", Email: true, Start: true},
	{Key: "scheduler.task_manual_run", Label: "Task manually triggered", Category: "Scheduler"},
	{Key: "admin.login", Label: "Admin logged in", Category: "Other Admins", Start: true},
	{Key: "admin.logout", Label: "Admin logged out", Category: "Other Admins"},
}

func (a *App) adminPreferencesPage(w http.ResponseWriter, r *http.Request) {
	a.adminPreferencesFormPage(w, r, false)
}

func (a *App) adminNotificationsPage(w http.ResponseWriter, r *http.Request) {
	a.adminPreferencesFormPage(w, r, true)
}

func (a *App) adminPreferencesFormPage(w http.ResponseWriter, r *http.Request, notificationsPage bool) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if !strings.EqualFold(chi.URLParam(r, "admin_username"), admin.Username) {
		http.NotFound(w, r)
		return
	}
	preferences, err := a.Store.AdminPreferencesByIDWithEmailDefaults(r.Context(), admin.ID, a.configSnapshot().Server.Notifications.Email.Events)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	message := r.URL.Query().Get("status")
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
			a.renderAdminPreferencesForm(w, r, admin, preferences, notificationsPage, "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		if notificationsPage {
			preferences.Notifications.WebUI = store.DefaultAdminPreferences().Notifications.WebUI
			for _, event := range adminNotificationEvents {
				if event.Required {
					continue
				}
				preferences.Notifications.WebUI[event.Key] = r.FormValue("webui_"+event.Key) == "on"
				if event.Email && a.emailConfigured() {
					preferences.Notifications.Email[event.Key] = r.FormValue("email_"+event.Key) == "on"
				}
			}
		} else {
			preferences.Theme = strings.TrimSpace(r.FormValue("theme"))
			preferences.FontSize = strings.TrimSpace(r.FormValue("font_size"))
			preferences.ReduceMotion = r.FormValue("reduce_motion") == "on"
			preferences.DateFormat = strings.TrimSpace(r.FormValue("date_format"))
			preferences.TimeFormat = strings.TrimSpace(r.FormValue("time_format"))
		}
		if err := a.Store.SaveAdminPreferences(r.Context(), admin.ID, preferences); err != nil {
			a.renderAdminPreferencesForm(w, r, admin, preferences, notificationsPage, "One or more settings are invalid. Review the values and try again.", http.StatusBadRequest)
			return
		}
		page := "preferences"
		if notificationsPage {
			page = "notifications/preferences"
		}
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/"+url.PathEscape(admin.Username)+"/"+page+"?status=Preferences+saved", http.StatusSeeOther)
		return
	}
	a.renderAdminPreferencesForm(w, r, admin, preferences, notificationsPage, message, http.StatusOK)
}

func (a *App) renderAdminPreferencesForm(w http.ResponseWriter, r *http.Request, admin store.Admin, preferences store.AdminPreferences, notificationsPage bool, message string, status int) {
	csrf := ""
	if session, current, ok := a.currentAdmin(r); ok && current.ID == admin.ID {
		if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
			csrf = cookie.Value
		}
	}
	var body bytes.Buffer
	title := "Appearance settings"
	if notificationsPage {
		title = "Notification preferences"
		if err := adminNotificationFormTemplate.Execute(&body, adminNotificationFormData{
			CSRF: csrf, Action: "/server/" + a.configSnapshot().Server.AdminPath + "/" + url.PathEscape(admin.Username) + "/notifications/preferences", Message: message,
			EmailAvailable: a.emailConfigured(), EmailSettings: "/server/" + a.configSnapshot().Server.AdminPath + "/email", Preferences: preferences, Events: adminNotificationEvents,
		}); err != nil {
			a.internalError(w, r, err)
			return
		}
	} else {
		if err := adminAppearanceFormTemplate.Execute(&body, adminAppearanceFormData{
			CSRF: csrf, Action: "/server/" + a.configSnapshot().Server.AdminPath + "/" + url.PathEscape(admin.Username) + "/preferences", Message: message, Preferences: preferences,
		}); err != nil {
			a.internalError(w, r, err)
			return
		}
	}
	if message != "" {
		message = template.HTMLEscapeString(message)
		body.WriteString(`<p class="alert alert-info" role="status">` + message + `</p>`)
	}
	page := userPageData{Title: title, Theme: preferences.Theme, Body: template.HTML(body.String())}
	a.writeAdminUserForm(w, r, page, status)
}

func (a *App) adminPreferencesAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	if admin.ID == "operator" || !strings.EqualFold(chi.URLParam(r, "admin_username"), admin.Username) {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
	case http.MethodPatch:
		if token.Scope == "read" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
			return
		}
		preferences, err := a.Store.AdminPreferencesByIDWithEmailDefaults(r.Context(), admin.ID, a.configSnapshot().Server.Notifications.Email.Events)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		var update adminPreferencesPatch
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&update); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid preferences object is required.")
			return
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The request must contain exactly one preferences object.")
			return
		}
		mergeAdminPreferencesPatch(&preferences, update)
		if err := a.Store.SaveAdminPreferences(r.Context(), admin.ID, preferences); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "One or more preferences are invalid.")
			return
		}
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH for administrator preferences.")
		return
	}
	preferences, err := a.Store.AdminPreferencesByIDWithEmailDefaults(r.Context(), admin.ID, a.configSnapshot().Server.Notifications.Email.Events)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": preferences})
}

func mergeAdminPreferencesPatch(preferences *store.AdminPreferences, update adminPreferencesPatch) {
	if update.Theme != nil {
		preferences.Theme = *update.Theme
	}
	if update.FontSize != nil {
		preferences.FontSize = *update.FontSize
	}
	if update.ReduceMotion != nil {
		preferences.ReduceMotion = *update.ReduceMotion
	}
	if update.DateFormat != nil {
		preferences.DateFormat = *update.DateFormat
	}
	if update.TimeFormat != nil {
		preferences.TimeFormat = *update.TimeFormat
	}
	if notification := update.Notifications; notification != nil {
		for event, enabled := range notification.WebUI {
			preferences.Notifications.WebUI[event] = enabled
		}
		for event, enabled := range notification.Email {
			preferences.Notifications.Email[event] = enabled
		}
	}
}

func (a *App) adminPreferenceTheme(r *http.Request) string {
	if a.Store != nil {
		if _, admin, ok := a.currentAdmin(r); ok {
			preferences, err := a.Store.AdminPreferencesByIDWithEmailDefaults(r.Context(), admin.ID, a.configSnapshot().Server.Notifications.Email.Events)
			if err == nil {
				return preferences.Theme
			}
			a.Logger.Error("load Server Admin appearance preference", "request_id", RequestIDFromContext(r.Context()), "error", err)
		}
	}
	return preferenceTheme(r)
}
