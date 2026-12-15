package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) adminServerRestartAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	var request struct {
		Confirm string `json:"confirm"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&request); err != nil || request.Confirm != "RESTART" {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Type RESTART to confirm the server restart.")
		return
	}
	if !a.requestServerRestart(r, admin) {
		writeAPIError(w, http.StatusConflict, "NO_SUPERVISOR", "A supervising service manager is required to restart the server.")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]bool{"restarting": true}})
}

func (a *App) adminServerRestartPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if parseLimitedForm(w, r, 1024) != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "request verification failed", http.StatusForbidden)
		return
	}
	if strings.TrimSpace(r.FormValue("confirm")) != "RESTART" {
		a.writeAdminAuthPage(w, r, "Restart not confirmed", "<p role=\"alert\">Type RESTART to confirm the server restart.</p>", http.StatusUnprocessableEntity)
		return
	}
	if !a.requestServerRestart(r, admin) {
		a.writeAdminAuthPage(w, r, "Restart unavailable", "<p role=\"alert\">A supervising service manager is required to restart the server.</p>", http.StatusConflict)
		return
	}
	path := "/server/" + a.configSnapshot().Server.AdminPath
	http.Redirect(w, r, path+"?status="+url.QueryEscape("A graceful restart has been requested."), http.StatusSeeOther)
}

func (a *App) requestServerRestart(r *http.Request, admin store.Admin) bool {
	if !a.RequestRestart() {
		return false
	}
	a.recordAudit(r, audit.Entry{Event: "server.restart_requested", Category: "server", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
	return true
}
