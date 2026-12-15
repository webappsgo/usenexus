package server

import (
	"database/sql"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/store"
)

func adminSessionID(session store.Session) string {
	if len(session.TokenHash) < 16 {
		return ""
	}
	return session.TokenHash[:16]
}

func (a *App) adminSessionsAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, r.Method == http.MethodDelete)
	if !ok {
		return
	}
	if admin.ID == "operator" || admin.Username != chi.URLParam(r, "admin_username") {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Administrator account not found.")
		return
	}
	if r.Method == http.MethodGet {
		sessions, err := a.Store.AdminSessionsForAdmin(r.Context(), admin.ID, time.Now())
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		current, _, hasCookieSession := a.currentAdmin(r)
		data := make([]map[string]any, 0, len(sessions))
		for _, session := range sessions {
			data = append(data, map[string]any{"id": adminSessionID(session), "created_at": session.CreatedAt, "last_seen_at": session.LastActive, "ip": session.IPAddress, "user_agent": session.UserAgent, "current": hasCookieSession && session.TokenHash == current.TokenHash})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data, "count": len(data)})
		return
	}
	if r.Method != http.MethodDelete {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	current, _, hasCookieSession := a.currentAdmin(r)
	currentHash := ""
	if hasCookieSession {
		currentHash = current.TokenHash
	}
	id := chi.URLParam(r, "id")
	err := a.Store.RevokeAdminSession(r.Context(), admin.ID, id, currentHash, time.Now())
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Session was not found.")
		return
	}
	if err != nil {
		if strings.Contains(err.Error(), "current administrator session") {
			writeAPIError(w, http.StatusConflict, "CURRENT_SESSION", "The current session cannot end itself.")
			return
		}
		if strings.Contains(err.Error(), "ambiguous") {
			writeAPIError(w, http.StatusConflict, "CONFLICT", "Session identifier is ambiguous.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "admin.session_revoked", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"session_id": id}, Result: "success"})
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) adminSessionRevokePage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if admin.Username != chi.URLParam(r, "admin_username") {
		http.NotFound(w, r)
		return
	}
	if err := parseLimitedForm(w, r, 2048); err != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "The form expired.", http.StatusForbidden)
		return
	}
	if err := a.Store.RevokeAdminSession(r.Context(), admin.ID, chi.URLParam(r, "id"), session.TokenHash, time.Now()); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		if strings.Contains(err.Error(), "current administrator session") {
			a.writeAdminUserForm(w, r, userPageData{Title: "Current session cannot be ended", Message: "Sign in from another session before ending this one."}, http.StatusConflict)
			return
		}
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "admin.session_revoked", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"session_id": chi.URLParam(r, "id")}, Result: "success"})
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/"+admin.Username+"/profile/security", http.StatusSeeOther)
}

func appendAdminSessionSection(body *strings.Builder, sessions []store.Session, currentHash, csrf, adminPath, username string) {
	body.WriteString(`<section class="section-card" aria-labelledby="sessions-heading"><h2 id="sessions-heading">Active sessions</h2><div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">Created</th><th scope="col">Last seen</th><th scope="col">IP</th><th scope="col">User agent</th><th scope="col">Action</th></tr></thead><tbody>`)
	for _, session := range sessions {
		fmt.Fprintf(body, `<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>`, template.HTMLEscapeString(session.CreatedAt.UTC().Format(time.RFC3339)), template.HTMLEscapeString(session.LastActive.UTC().Format(time.RFC3339)), template.HTMLEscapeString(session.IPAddress), template.HTMLEscapeString(session.UserAgent))
		if session.TokenHash == currentHash {
			body.WriteString("Current session")
		} else {
			fmt.Fprintf(body, `<form method="post" action="/server/%s/%s/profile/security/sessions/%s/revoke"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-danger" type="submit">End session</button></form>`, template.HTMLEscapeString(adminPath), template.HTMLEscapeString(username), template.HTMLEscapeString(adminSessionID(session)), template.HTMLEscapeString(csrf))
		}
		body.WriteString(`</td></tr>`)
	}
	if len(sessions) == 0 {
		body.WriteString(`<tr><td colspan="5">No active sessions.</td></tr>`)
	}
	body.WriteString(`</tbody></table></div></section>`)
}
