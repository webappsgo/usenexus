package server

import (
	"context"
	"database/sql"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type adminAccountsPageData struct {
	AdminPath string
	Username  string
	Email     string
	Count     int64
	CSRF      string
	Message   string
}

var adminAccountsPageTemplate = template.Must(template.New("admin-accounts").Parse(`<section class="section-card"><h2>Your account</h2><dl><dt>Username</dt><dd>{{.Username}}</dd><dt>Email</dt><dd>{{.Email}}</dd></dl></section><section class="section-card"><h2>Server administrators</h2><p>Total administrators: <strong>{{.Count}}</strong></p><p>For privacy, this page does not list other administrator accounts. Manage another account only when you already know its username.</p><p><a class="btn btn-primary" href="/server/{{.AdminPath}}/admins/invite">Invite a server administrator</a></p>{{if .Message}}<p role="status">{{.Message}}</p>{{end}}<form method="post" action="/server/{{.AdminPath}}/admins/manage"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="admin-manage-username">Administrator username</label><input id="admin-manage-username" name="username" maxlength="100" required autocomplete="off"><label for="admin-manage-action">Action</label><select id="admin-manage-action" name="action" required><option value="">Choose an action</option><option value="disable">Disable</option><option value="enable">Enable</option><option value="delete">Delete</option></select><label for="admin-manage-reason">Reason (required for disable and enable; 10 to 500 characters)</label><textarea id="admin-manage-reason" name="reason" minlength="10" maxlength="500"></textarea><label for="admin-manage-confirm">Type the username again to confirm deletion</label><input id="admin-manage-confirm" name="confirm" autocomplete="off"><button class="btn btn-danger" type="submit">Apply administrator action</button></form></section>`))

func (a *App) adminAccountsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	count, err := a.adminAccountCount(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	csrf := ""
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = cookie.Value
	}
	var body strings.Builder
	message := ""
	switch r.URL.Query().Get("status") {
	case "updated":
		message = "Administrator action completed."
	case "not-allowed":
		message = "No such administrator or not allowed."
	}
	if err := adminAccountsPageTemplate.Execute(&body, adminAccountsPageData{AdminPath: a.configSnapshot().Server.AdminPath, Username: admin.Username, Email: admin.Email, Count: count, CSRF: csrf, Message: message}); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Server administrators", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) adminAccountsManagePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	adminPage := "/server/" + url.PathEscape(a.configSnapshot().Server.AdminPath) + "/admins"
	if parseLimitedForm(w, r, 8192) != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	action := strings.TrimSpace(r.FormValue("action"))
	reason := strings.TrimSpace(r.FormValue("reason"))
	if username == "" || (action != "disable" && action != "enable" && action != "delete") {
		http.Redirect(w, r, adminPage+"?status=not-allowed", http.StatusSeeOther)
		return
	}
	target, err := a.Store.AdminByUsername(r.Context(), username)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && target.ID == admin.ID) {
		http.Redirect(w, r, adminPage+"?status=not-allowed", http.StatusSeeOther)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	switch action {
	case "disable", "enable":
		if utf8.RuneCountInString(reason) < 10 || utf8.RuneCountInString(reason) > 500 {
			http.Redirect(w, r, adminPage+"?status=not-allowed", http.StatusSeeOther)
			return
		}
		disabled := action == "disable"
		changed, revoked, changeErr := a.Store.SetAdminDisabled(r.Context(), target.ID, disabled)
		if changeErr != nil {
			http.Redirect(w, r, adminPage+"?status=not-allowed", http.StatusSeeOther)
			return
		}
		event := "admin.enabled"
		if disabled {
			event = "admin.disabled"
		}
		a.recordAudit(r, audit.Entry{Event: event, Category: "users", Severity: "warning", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "admin", "id": target.ID}, Details: map[string]any{"target_username": target.Username, "reason": reason, "changed": changed, "active_sessions_revoked": revoked}, Result: "success"})
	case "delete":
		if r.FormValue("confirm") != username {
			http.Redirect(w, r, adminPage+"?status=not-allowed", http.StatusSeeOther)
			return
		}
		if err := a.Store.DeleteAdmin(r.Context(), target.ID); err != nil {
			if errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrPrimaryAdmin) {
				http.Redirect(w, r, adminPage+"?status=not-allowed", http.StatusSeeOther)
				return
			}
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "admin.deleted", Category: "users", Severity: "warning", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "admin", "id": target.ID}, Details: map[string]any{"target_username": target.Username}, Result: "success"})
	}
	http.Redirect(w, r, adminPage+"?status=updated", http.StatusSeeOther)
}

func (a *App) adminAdminCountAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.adminAPIRequest(w, r, false); !ok {
		return
	}
	count, err := a.adminAccountCount(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": count})
}

func (a *App) adminAccountCount(ctx context.Context) (int64, error) {
	var count int64
	if err := a.Store.Read(ctx, store.UsersOwner, func(readContext context.Context, database store.ReadOnlyDatabase) error {
		return database.QueryRowContext(readContext, a.Store.Bind(`SELECT COUNT(*) FROM admins`)).Scan(&count)
	}); err != nil {
		return 0, err
	}
	return count, nil
}
