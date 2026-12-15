package server

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
)

type serverNotificationsPageData struct {
	Settings config.NotificationsConfig
	Events   []notificationEventField
	CSRF     string
	Action   string
	Message  string
	Error    string
}

type notificationEventField struct {
	Name    string
	Enabled bool
}

var serverNotificationsTemplate = template.Must(template.New("server-notifications").Parse(`<section class="section-card" aria-labelledby="notifications-heading"><h2 id="notifications-heading">Server-wide notification policy</h2><p>Configure system alerts. Individual administrators still control their own delivery preferences.</p>{{if .Message}}<p class="alert alert-info" role="status">{{.Message}}</p>{{end}}{{if .Error}}<p class="alert alert-error" role="alert">{{.Error}}</p>{{end}}<form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}">
<fieldset><legend>System events</legend>{{range .SettingsToggleFields}}<div class="form-row"><input type="hidden" name="{{.Name}}" value="0"><label><input type="checkbox" name="{{.Name}}" value="1"{{if .Enabled}} checked{{end}}> {{.Label}}</label></div>{{end}}<label for="ssl-expiring-days">Urgent certificate reminder threshold</label><select class="input" id="ssl-expiring-days" name="notifications.ssl_expiring_days"><option value="7"{{if eq .Settings.SSLExpiringDays 7}} selected{{end}}>7 days</option><option value="3"{{if eq .Settings.SSLExpiringDays 3}} selected{{end}}>3 days</option><option value="1"{{if eq .Settings.SSLExpiringDays 1}} selected{{end}}>1 day</option></select></fieldset>
<fieldset><legend>Web notifications</legend><label for="notification-position">Toast position</label><select class="input" id="notification-position" name="server.notifications.webui.position"><option value="top-right"{{if eq .Settings.WebUI.Position "top-right"}} selected{{end}}>Top right</option><option value="top-left"{{if eq .Settings.WebUI.Position "top-left"}} selected{{end}}>Top left</option><option value="bottom-right"{{if eq .Settings.WebUI.Position "bottom-right"}} selected{{end}}>Bottom right</option><option value="bottom-left"{{if eq .Settings.WebUI.Position "bottom-left"}} selected{{end}}>Bottom left</option></select><label for="notification-duration">Success and info toast duration in seconds (0 means manual dismissal)</label><input class="input" id="notification-duration" type="number" min="0" max="300" name="server.notifications.webui.duration" value="{{.Settings.WebUI.Duration}}"><label for="notification-warning-duration">Warning toast duration in seconds (0 means manual dismissal)</label><input class="input" id="notification-warning-duration" type="number" min="0" max="300" name="server.notifications.webui.warning_duration" value="{{.Settings.WebUI.WarningDuration}}"></fieldset>
<fieldset><legend>Database connection alerts</legend><input type="hidden" name="server.notifications.database_error.enabled" value="0"><label><input type="checkbox" name="server.notifications.database_error.enabled" value="1"{{if .Settings.DatabaseError.Enabled}} checked{{end}}> Enable database connection alerts</label><label for="database-failures">Consecutive failed probes</label><input class="input" id="database-failures" type="number" min="1" max="100" name="server.notifications.database_error.failures" value="{{.Settings.DatabaseError.Failures}}"><label for="database-repeat">Repeat interval (Go duration)</label><input class="input" id="database-repeat" name="server.notifications.database_error.repeat" value="{{.Settings.DatabaseError.Repeat}}"></fieldset>
<fieldset><legend>Disk space alerts</legend><input type="hidden" name="server.notifications.disk_low.enabled" value="0"><label><input type="checkbox" name="server.notifications.disk_low.enabled" value="1"{{if .Settings.DiskLow.Enabled}} checked{{end}}> Enable disk space alerts</label><label for="disk-threshold">Used space threshold percentage</label><input class="input" id="disk-threshold" type="number" min="1" max="99" name="server.notifications.disk_low.threshold_percent" value="{{.Settings.DiskLow.ThresholdPercent}}"><label for="disk-repeat">Repeat interval (Go duration)</label><input class="input" id="disk-repeat" name="server.notifications.disk_low.repeat" value="{{.Settings.DiskLow.Repeat}}"></fieldset>
<fieldset><legend>Email event defaults</legend><p>These values are defaults; each administrator's notification preferences may further limit delivery.</p>{{range .Events}}<input type="hidden" name="notifications.email.events.{{.Name}}" value="0"><label><input type="checkbox" name="notifications.email.events.{{.Name}}" value="1"{{if .Enabled}} checked{{end}}> {{.Name}}</label>{{end}}</fieldset><label for="notification-retention">Notification history retention in days</label><input class="input" id="notification-retention" type="number" min="1" max="3650" name="server.notifications.retention_days" value="{{.Settings.RetentionDays}}"><button class="btn btn-primary" type="submit">Save notification policy</button></form></section>`))

func (a *App) adminServerNotificationsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	settings := a.configSnapshot().Server.Notifications
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 1<<20); err != nil || !a.validSessionCSRF(r, session) {
			a.renderServerNotificationsPage(w, r, settings, "", "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		updated, err := parseServerNotificationsForm(r, settings)
		if err == nil {
			err = config.ValidateNotificationsSettings(updated)
		}
		if err != nil {
			a.renderServerNotificationsPage(w, r, updated, "", err.Error(), http.StatusUnprocessableEntity)
			return
		}
		if err = config.SaveNotificationsSettings(a.ConfigPath, updated); err != nil {
			a.renderServerNotificationsPage(w, r, updated, "", "Notification settings could not be saved.", http.StatusServiceUnavailable)
			return
		}
		keys := changedNotificationKeys(settings, updated)
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Notifications = updated })
		a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"changed_keys": keys}, Result: "success"})
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/notifications?status="+url.QueryEscape("Notification policy saved."), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.renderServerNotificationsPage(w, r, settings, r.URL.Query().Get("status"), "", http.StatusOK)
}

func (a *App) renderServerNotificationsPage(w http.ResponseWriter, r *http.Request, settings config.NotificationsConfig, message, problem string, status int) {
	csrf := ""
	if session, _, ok := a.currentAdmin(r); ok {
		if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
			csrf = cookie.Value
		}
	}
	events := make([]notificationEventField, 0, len(settings.Email.Events))
	for name, enabled := range settings.Email.Events {
		events = append(events, notificationEventField{Name: name, Enabled: enabled})
	}
	sort.Slice(events, func(i, j int) bool { return events[i].Name < events[j].Name })
	data := struct {
		serverNotificationsPageData
		SettingsToggleFields []struct {
			Name, Label string
			Enabled     bool
		}
	}{serverNotificationsPageData{Settings: settings, Events: events, CSRF: csrf, Action: "/server/" + a.configSnapshot().Server.AdminPath + "/notifications", Message: message, Error: problem}, []struct {
		Name, Label string
		Enabled     bool
	}{
		{"notifications.backup_success", "Notify when backups complete", settings.BackupSuccess},
		{"notifications.backup_failure", "Notify when backups fail", settings.BackupFailure},
		{"notifications.ssl_expiring", "Send certificate expiry emails", settings.SSLExpiring},
		{"notifications.ssl_renewal_failed", "Notify when certificate renewal fails", settings.SSLRenewalFailed},
		{"notifications.security_alerts", "Send security event alerts", settings.SecurityAlerts},
		{"notifications.update_available", "Notify when an update is available", settings.UpdateAvailable},
	}}
	var body strings.Builder
	if err := serverNotificationsTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Notifications", Body: template.HTML(body.String())}, status)
}

func parseServerNotificationsForm(r *http.Request, current config.NotificationsConfig) (config.NotificationsConfig, error) {
	updated := current
	boolFields := map[string]*bool{
		"notifications.backup_success":                &updated.BackupSuccess,
		"notifications.backup_failure":                &updated.BackupFailure,
		"notifications.ssl_expiring":                  &updated.SSLExpiring,
		"notifications.ssl_renewal_failed":            &updated.SSLRenewalFailed,
		"notifications.security_alerts":               &updated.SecurityAlerts,
		"notifications.update_available":              &updated.UpdateAvailable,
		"server.notifications.database_error.enabled": &updated.DatabaseError.Enabled,
		"server.notifications.disk_low.enabled":       &updated.DiskLow.Enabled,
	}
	for name, target := range boolFields {
		value, ok := lastFormValue(r, name)
		if !ok {
			return updated, fmt.Errorf("%s is required", name)
		}
		parsed, err := config.ParseBool(value, false)
		if err != nil {
			return updated, fmt.Errorf("%s must be true or false", name)
		}
		*target = parsed
	}
	var err error
	if updated.SSLExpiringDays, err = strconv.Atoi(r.FormValue("notifications.ssl_expiring_days")); err != nil {
		return updated, fmt.Errorf("notifications.ssl_expiring_days must be 7, 3, or 1")
	}
	if updated.WebUI.Duration, err = strconv.Atoi(r.FormValue("server.notifications.webui.duration")); err != nil {
		return updated, fmt.Errorf("server.notifications.webui.duration must be an integer")
	}
	if updated.WebUI.WarningDuration, err = strconv.Atoi(r.FormValue("server.notifications.webui.warning_duration")); err != nil {
		return updated, fmt.Errorf("server.notifications.webui.warning_duration must be an integer")
	}
	if updated.DatabaseError.Failures, err = strconv.Atoi(r.FormValue("server.notifications.database_error.failures")); err != nil {
		return updated, fmt.Errorf("server.notifications.database_error.failures must be an integer")
	}
	if updated.DiskLow.ThresholdPercent, err = strconv.Atoi(r.FormValue("server.notifications.disk_low.threshold_percent")); err != nil {
		return updated, fmt.Errorf("server.notifications.disk_low.threshold_percent must be an integer")
	}
	if updated.RetentionDays, err = strconv.Atoi(r.FormValue("server.notifications.retention_days")); err != nil {
		return updated, fmt.Errorf("server.notifications.retention_days must be an integer")
	}
	updated.WebUI.Position = strings.TrimSpace(r.FormValue("server.notifications.webui.position"))
	updated.DatabaseError.Repeat = strings.TrimSpace(r.FormValue("server.notifications.database_error.repeat"))
	updated.DiskLow.Repeat = strings.TrimSpace(r.FormValue("server.notifications.disk_low.repeat"))
	for name := range updated.Email.Events {
		value, ok := lastFormValue(r, "notifications.email.events."+name)
		if !ok {
			return updated, fmt.Errorf("notifications.email.events.%s is required", name)
		}
		updated.Email.Events[name], err = config.ParseBool(value, false)
		if err != nil {
			return updated, fmt.Errorf("notifications.email.events.%s must be true or false", name)
		}
	}
	return updated, nil
}

func lastFormValue(r *http.Request, name string) (string, bool) {
	values, ok := r.Form[name]
	if !ok || len(values) == 0 {
		return "", false
	}
	return values[len(values)-1], true
}

func (a *App) adminServerNotificationsAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		settings := a.configSnapshot().Server.Notifications
		settings.Email.SMTP.Username = ""
		settings.Email.SMTP.Password = ""
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": settings})
	case http.MethodPatch:
		if token.Scope == "read" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
			return
		}
		var settings config.NotificationsConfig
		if err := decodeAdminJSON(w, r, 1<<20, &settings); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid notification settings object is required.")
			return
		}
		before := a.configSnapshot().Server.Notifications
		settings.Email.SMTP = before.Email.SMTP
		settings.Email.From = before.Email.From
		if err := config.ValidateNotificationsSettings(settings); err != nil {
			writeAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
			return
		}
		if err := config.SaveNotificationsSettings(a.ConfigPath, settings); err != nil {
			writeAPIError(w, http.StatusServiceUnavailable, "SAVE_FAILED", "Notification settings could not be saved.")
			return
		}
		keys := changedNotificationKeys(before, settings)
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Notifications = settings })
		a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"changed_keys": keys}, Result: "success"})
		settings.Email.SMTP.Username = ""
		settings.Email.SMTP.Password = ""
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": settings})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH for notification settings.")
	}
}

func changedNotificationKeys(before, after config.NotificationsConfig) []string {
	beforeJSON, _ := json.Marshal(before)
	afterJSON, _ := json.Marshal(after)
	var left, right map[string]any
	_ = json.Unmarshal(beforeJSON, &left)
	_ = json.Unmarshal(afterJSON, &right)
	keys := make([]string, 0)
	collectPrivacyChanges("server.notifications", left, right, &keys)
	sort.Strings(keys)
	return keys
}
