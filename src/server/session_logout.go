package server

import (
	"net/http"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
)

func (a *App) sessionLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := parseLimitedForm(w, r, 2048); err != nil {
		http.Error(w, "The sign-out form could not be read.", http.StatusBadRequest)
		return
	}
	adminSession, admin, hasAdmin := a.currentAdmin(r)
	userSession, user, hasUser := a.currentUser(r)
	if !hasAdmin && !hasUser {
		http.Error(w, "A valid session is required to sign out.", http.StatusUnauthorized)
		return
	}
	adminCSRFValid := hasAdmin && a.validSessionCSRF(r, adminSession)
	userCSRFValid := false
	if hasUser {
		if !a.csrfRequired(r) {
			userCSRFValid = true
		} else {
			_, err := r.Cookie(userCSRFCookie)
			userCSRFValid = err == nil && a.validUserCSRF(r) && service.CSRFMatches(r.FormValue("csrf_token"), userSession.CSRFHash)
		}
	}
	if !adminCSRFValid && !userCSRFValid {
		actor := audit.Actor{Type: "anonymous"}
		if hasAdmin {
			actor = audit.Actor{Type: "admin", ID: admin.ID}
		} else if hasUser {
			actor = audit.Actor{Type: "user", ID: user.ID}
		}
		a.recordAudit(r, audit.Entry{Event: "security.csrf_failure", Category: "security", Severity: "warn", Actor: actor, Result: "failure", Details: map[string]any{"endpoint": r.URL.Path}})
		http.Error(w, "The sign-out form expired. Reload the page and try again.", http.StatusForbidden)
		return
	}
	if hasAdmin {
		if err := a.Store.DeleteSession(r.Context(), adminSession.TokenHash); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "admin.logout", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "session"}, Details: map[string]any{"session_duration_seconds": int64(time.Since(adminSession.ExpiresAt.Add(-adminSessionDuration)).Seconds())}, Result: "success"})
	}
	if hasUser {
		if err := a.Store.DeleteUserSession(r.Context(), user.ID, userSession.TokenHash); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "user.logout", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Details: map[string]any{"session_duration_seconds": int64(time.Since(userSession.CreatedAt).Seconds())}, Result: "success"})
	}
	a.clearSessionCookies(w, r)
	a.clearUserCookies(w, r)
	a.setClearSiteData(w, "logout", "cache", "storage")
	http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
}
