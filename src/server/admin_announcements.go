package server

import (
	"errors"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type adminAnnouncementsPageData struct {
	AdminPath string
	CSRF      string
	Enabled   bool
	Messages  []adminAnnouncementMessage
	Notice    string
	Problem   string
}

type adminAnnouncementMessage struct {
	ID          string
	Type        string
	Title       string
	Message     string
	Start       string
	End         string
	Dismissible bool
}

var adminAnnouncementsTemplate = template.Must(template.New("admin-announcements").Funcs(template.FuncMap{
	"checked": func(value bool) string {
		if value {
			return " checked"
		}
		return ""
	},
	"datetime": func(value string) string {
		parsed, err := time.Parse(time.RFC3339, value)
		if err != nil {
			return ""
		}
		return parsed.UTC().Format("2006-01-02T15:04")
	},
}).Parse(`<section class="section-card" aria-labelledby="announcement-settings-heading"><h2 id="announcement-settings-heading">Announcement settings</h2><p>Show scheduled service notices across public pages. Times are entered and displayed in UTC.</p>{{if .Notice}}<p class="alert alert-info" role="status">{{.Notice}}</p>{{end}}{{if .Problem}}<p class="alert alert-error" role="alert">{{.Problem}}</p>{{end}}<form method="post" action="/server/{{.AdminPath}}/announcements"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="enabled"><label><input type="checkbox" name="enabled" value="true"{{checked .Enabled}}> Enable announcements</label><button class="btn btn-primary" type="submit">Save announcement setting</button></form></section>
<section class="section-card" aria-labelledby="announcement-list-heading"><h2 id="announcement-list-heading">Announcement list</h2>{{if .Messages}}<div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">ID</th><th scope="col">Type</th><th scope="col">Title</th><th scope="col">Window (UTC)</th><th scope="col">Dismissible</th></tr></thead><tbody>{{range .Messages}}<tr><td><code>{{.ID}}</code></td><td>{{.Type}}</td><td>{{.Title}}</td><td>{{if .Start}}{{datetime .Start}}{{else}}Now{{end}} – {{if .End}}{{datetime .End}}{{else}}No end{{end}}</td><td>{{if .Dismissible}}Yes{{else}}No{{end}}</td></tr>{{end}}</tbody></table></div>{{else}}<p>No announcements have been added.</p>{{end}}</section>
{{range .Messages}}<section class="section-card" aria-labelledby="announcement-{{.ID}}"><h2 id="announcement-{{.ID}}">Edit {{.Title}}</h2><form class="stack" method="post" action="/server/{{$.AdminPath}}/announcements"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="action" value="update"><input type="hidden" name="original_id" value="{{.ID}}"><label for="edit-id-{{.ID}}">ID</label><input class="input" id="edit-id-{{.ID}}" name="id" value="{{.ID}}" required maxlength="64" pattern="[a-z0-9][a-z0-9_-]*"><label for="edit-type-{{.ID}}">Type</label><select class="input" id="edit-type-{{.ID}}" name="type"><option value="info"{{if eq .Type "info"}} selected{{end}}>Info</option><option value="warning"{{if eq .Type "warning"}} selected{{end}}>Warning</option><option value="error"{{if eq .Type "error"}} selected{{end}}>Error</option><option value="success"{{if eq .Type "success"}} selected{{end}}>Success</option></select><label for="edit-title-{{.ID}}">Title</label><input class="input" id="edit-title-{{.ID}}" name="title" value="{{.Title}}" required maxlength="120"><label for="edit-message-{{.ID}}">Message</label><textarea class="input" id="edit-message-{{.ID}}" name="message" rows="4" required maxlength="5000">{{.Message}}</textarea><label for="edit-start-{{.ID}}">Start date (UTC; blank means immediately)</label><input class="input" id="edit-start-{{.ID}}" name="start" type="datetime-local" value="{{datetime .Start}}"><label for="edit-end-{{.ID}}">End date (UTC; blank means no expiry)</label><input class="input" id="edit-end-{{.ID}}" name="end" type="datetime-local" value="{{datetime .End}}"><label><input type="checkbox" name="dismissible" value="true"{{checked .Dismissible}}> Dismissible</label><button class="btn btn-primary" type="submit">Save announcement</button></form><form method="post" action="/server/{{$.AdminPath}}/announcements"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="action" value="delete"><input type="hidden" name="id" value="{{.ID}}"><label><input type="checkbox" name="confirm_delete" value="yes" required> Remove this announcement</label><button class="btn btn-danger" type="submit">Delete announcement</button></form></section>{{end}}
<section class="section-card" aria-labelledby="add-announcement-heading"><h2 id="add-announcement-heading">Add announcement</h2><form class="stack" method="post" action="/server/{{.AdminPath}}/announcements"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="add"><label for="new-id">ID</label><input class="input" id="new-id" name="id" required maxlength="64" pattern="[a-z0-9][a-z0-9_-]*"><label for="new-type">Type</label><select class="input" id="new-type" name="type"><option value="info">Info</option><option value="warning">Warning</option><option value="error">Error</option><option value="success">Success</option></select><label for="new-title">Title</label><input class="input" id="new-title" name="title" required maxlength="120"><label for="new-message">Message</label><textarea class="input" id="new-message" name="message" rows="4" required maxlength="5000"></textarea><label for="new-start">Start date (UTC; blank means immediately)</label><input class="input" id="new-start" name="start" type="datetime-local"><label for="new-end">End date (UTC; blank means no expiry)</label><input class="input" id="new-end" name="end" type="datetime-local"><label><input type="checkbox" name="dismissible" value="true"> Dismissible</label><button class="btn btn-primary" type="submit">Add announcement</button></form></section>`))

func (a *App) adminAnnouncementsPage(w http.ResponseWriter, r *http.Request) {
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
	settings := a.configSnapshot().Web.Announcements
	problem, notice := "", r.URL.Query().Get("status")
	status := http.StatusOK
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 64<<10); err != nil || !a.validSessionCSRF(r, session) {
			problem, status = "The form expired or could not be read.", http.StatusForbidden
		} else {
			updated, err := updateAnnouncementSettings(settings, r)
			if err != nil {
				problem, status = err.Error(), http.StatusUnprocessableEntity
			} else if strings.TrimSpace(a.ConfigPath) == "" {
				problem, status = "Announcements cannot be saved because the server configuration path is unavailable.", http.StatusServiceUnavailable
			} else if err := config.SaveAnnouncementSettings(a.ConfigPath, updated); err != nil {
				problem, status = "Announcement settings could not be saved.", http.StatusServiceUnavailable
				a.Logger.Error("save announcement settings", "error", err)
			} else {
				a.updateConfig(func(cfg *appConfig) { cfg.Web.Announcements = updated })
				a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"setting": "web.announcements"}, Details: map[string]any{"action": r.FormValue("action")}, Result: "success"})
				http.Redirect(w, r, r.URL.Path+"?status=Announcement+settings+saved.", http.StatusSeeOther)
				return
			}
		}
	}
	a.renderAdminAnnouncements(w, r, session, settings, problem, notice, status)
}

func (a *App) adminAnnouncementsAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"web": map[string]any{"announcements": a.configSnapshot().Web.Announcements}})
	case http.MethodPatch:
		var request struct {
			Web struct {
				Announcements config.WebAnnouncementsConfig `json:"announcements"`
			} `json:"web"`
		}
		if err := decodeAdminSecurityJSON(w, r, &request); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid web.announcements object is required.")
			return
		}
		updated := request.Web.Announcements
		if err := config.ValidateAnnouncements(updated); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		if strings.TrimSpace(a.ConfigPath) == "" {
			writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The server configuration path is unavailable.")
			return
		}
		if err := config.SaveAnnouncementSettings(a.ConfigPath, updated); err != nil {
			a.Logger.Error("save announcement settings", "error", err)
			writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Announcement settings could not be saved.")
			return
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Web.Announcements = updated })
		a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"setting": "web.announcements"}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"web": map[string]any{"announcements": updated}})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH for announcement settings.")
	}
}

func updateAnnouncementSettings(settings config.WebAnnouncementsConfig, r *http.Request) (config.WebAnnouncementsConfig, error) {
	updated := settings
	updated.Messages = append([]config.AnnouncementMessage(nil), settings.Messages...)
	switch r.FormValue("action") {
	case "enabled":
		updated.Enabled = r.FormValue("enabled") == "true"
	case "add":
		message, err := announcementFromForm(r)
		if err != nil {
			return settings, err
		}
		updated.Messages = append(updated.Messages, message)
	case "update":
		originalID := r.FormValue("original_id")
		index := -1
		for candidate := range updated.Messages {
			if updated.Messages[candidate].ID == originalID {
				index = candidate
				break
			}
		}
		if index < 0 {
			return settings, errors.New("the announcement to update no longer exists")
		}
		message, err := announcementFromForm(r)
		if err != nil {
			return settings, err
		}
		updated.Messages[index] = message
	case "delete":
		if r.FormValue("confirm_delete") != "yes" {
			return settings, errors.New("confirm removal before deleting the announcement")
		}
		id := r.FormValue("id")
		filtered := updated.Messages[:0]
		for _, message := range updated.Messages {
			if message.ID != id {
				filtered = append(filtered, message)
			}
		}
		if len(filtered) == len(updated.Messages) {
			return settings, errors.New("the announcement to delete no longer exists")
		}
		updated.Messages = filtered
	default:
		return settings, errors.New("choose a supported announcement action")
	}
	if err := config.ValidateAnnouncements(updated); err != nil {
		return settings, err
	}
	return updated, nil
}

func announcementFromForm(r *http.Request) (config.AnnouncementMessage, error) {
	start, err := announcementFormTime(r.FormValue("start"))
	if err != nil {
		return config.AnnouncementMessage{}, err
	}
	end, err := announcementFormTime(r.FormValue("end"))
	if err != nil {
		return config.AnnouncementMessage{}, err
	}
	return config.AnnouncementMessage{ID: strings.TrimSpace(r.FormValue("id")), Type: strings.TrimSpace(r.FormValue("type")), Title: strings.TrimSpace(r.FormValue("title")), Message: strings.TrimSpace(r.FormValue("message")), Start: start, End: end, Dismissible: r.FormValue("dismissible") == "true"}, nil
}

func announcementFormTime(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	parsed, err := time.Parse("2006-01-02T15:04", value)
	if err != nil {
		return "", errors.New("enter a valid date and time in UTC")
	}
	return parsed.UTC().Format(time.RFC3339), nil
}

func (a *App) renderAdminAnnouncements(w http.ResponseWriter, r *http.Request, session store.Session, settings config.WebAnnouncementsConfig, problem, notice string, status int) {
	csrf := ""
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = cookie.Value
	}
	data := adminAnnouncementsPageData{AdminPath: a.configSnapshot().Server.AdminPath, CSRF: csrf, Enabled: settings.Enabled, Notice: notice, Problem: problem}
	for _, message := range settings.Messages {
		data.Messages = append(data.Messages, adminAnnouncementMessage{ID: message.ID, Type: message.Type, Title: message.Title, Message: message.Message, Start: message.Start, End: message.End, Dismissible: message.Dismissible})
	}
	var body strings.Builder
	if err := adminAnnouncementsTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Announcements", Lead: "Manage site-wide service notices.", Body: template.HTML(body.String()), BodyHasCard: true}, status)
}
