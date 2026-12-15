package server

import (
	"database/sql"
	"errors"
	"net/http"
	"net/url"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) adminLifecycleDeletePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, actor, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if parseLimitedForm(w, r, 4096) != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "request verification failed", http.StatusForbidden)
		return
	}
	targetUsername := chi.URLParam(r, "username")
	if targetUsername == "" || r.FormValue("confirm") != targetUsername {
		a.redirectAdminLifecycleDelete(w, r, "confirmation-required")
		return
	}
	target, err := a.Store.AdminByUsername(r.Context(), targetUsername)
	if errors.Is(err, sql.ErrNoRows) {
		a.redirectAdminLifecycleDelete(w, r, "not-found")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if target.ID == actor.ID {
		a.redirectAdminLifecycleDelete(w, r, "self-management")
		return
	}
	if err := a.Store.DeleteAdmin(r.Context(), target.ID); errors.Is(err, store.ErrPrimaryAdmin) {
		a.redirectAdminLifecycleDelete(w, r, "primary-admin")
		return
	} else if errors.Is(err, sql.ErrNoRows) {
		a.redirectAdminLifecycleDelete(w, r, "not-found")
		return
	} else if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "admin.deleted", Category: "users", Severity: "warning", Actor: audit.Actor{Type: "admin", ID: actor.Username}, Target: map[string]any{"type": "admin", "id": target.ID}, Details: map[string]any{"target_username": target.Username}, Result: "success"})
	a.redirectAdminLifecycleDelete(w, r, "deleted")
}

func (a *App) redirectAdminLifecycleDelete(w http.ResponseWriter, r *http.Request, status string) {
	page := "/server/" + url.PathEscape(a.configSnapshot().Server.AdminPath) + "/admins?status=" + url.QueryEscape(status)
	http.Redirect(w, r, page, http.StatusSeeOther)
}
