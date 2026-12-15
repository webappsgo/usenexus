package server

import (
	"context"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func accountLockoutThresholds(settings config.AccountLockoutConfig) (store.AccountLockoutThresholds, error) {
	parse := func(value string) (time.Duration, error) { return config.ParseIPBlockDuration(value) }
	softWindow, err := parse(settings.SoftLockWindow)
	if err != nil {
		return store.AccountLockoutThresholds{}, err
	}
	softDuration, err := parse(settings.SoftLockDuration)
	if err != nil {
		return store.AccountLockoutThresholds{}, err
	}
	hardWindow, err := parse(settings.HardLockWindow)
	if err != nil {
		return store.AccountLockoutThresholds{}, err
	}
	hardDuration, err := parse(settings.HardLockDuration)
	if err != nil {
		return store.AccountLockoutThresholds{}, err
	}
	permanentWindow, err := parse(settings.PermanentLockWindow)
	if err != nil {
		return store.AccountLockoutThresholds{}, err
	}
	return store.AccountLockoutThresholds{SoftAttempts: settings.SoftLockAttempts, SoftWindow: softWindow, SoftDuration: softDuration, HardAttempts: settings.HardLockAttempts, HardWindow: hardWindow, HardDuration: hardDuration, PermanentAttempts: settings.PermanentLockAttempts, PermanentWindow: permanentWindow}, nil
}

func (a *App) accountLoginLock(ctx context.Context, r *http.Request, kind, accountID string) (store.AccountLoginLock, bool, error) {
	if address, err := netip.ParseAddr(a.clientIP(r)); err == nil && a.isIPAllowlisted(address) {
		return store.AccountLoginLock{}, false, nil
	}
	lock, active, err := a.Store.AccountLoginLock(ctx, kind, accountID, time.Now().UTC())
	return lock, active, err
}

func (a *App) recordAccountLoginFailure(r *http.Request, kind, accountID string) (store.AccountLoginLock, bool, error) {
	if address, err := netip.ParseAddr(a.clientIP(r)); err == nil && a.isIPAllowlisted(address) {
		return store.AccountLoginLock{}, false, nil
	}
	thresholds, err := accountLockoutThresholds(a.configSnapshot().Server.Security.AccountLockout)
	if err != nil {
		return store.AccountLoginLock{}, false, err
	}
	lock, active, err := a.Store.RecordAccountLoginFailure(r.Context(), kind, accountID, time.Now().UTC(), thresholds)
	if err != nil || !active {
		return lock, active, err
	}
	a.recordAudit(r, audit.Entry{Event: "security.account_locked", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "system"}, Target: map[string]any{"type": kind, "id": accountID}, Details: map[string]any{"permanent": lock.Permanent, "locked_until": lock.LockedUntil}, Result: "success"})
	return lock, true, nil
}

func accountLockRetryAfter(lock store.AccountLoginLock) int {
	if lock.Permanent || lock.LockedUntil == nil {
		return 86400
	}
	return max(1, int(time.Until(*lock.LockedUntil).Seconds()))
}

func (a *App) adminAccountLocksAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		locks, err := a.Store.ListAccountLoginLocks(r.Context(), time.Now().UTC())
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"items": locks}})
	case http.MethodDelete:
		kind, id := chi.URLParam(r, "kind"), chi.URLParam(r, "id")
		if kind == "" {
			parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
			if len(parts) >= 2 {
				kind = parts[len(parts)-2]
			}
		}
		if kind != "user" && kind != "admin" || id == "" || len(id) > 128 {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid account kind and ID are required.")
			return
		}
		changed, err := a.Store.UnlockAccount(r.Context(), kind, id)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if !changed {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "No active account lock was found.")
			return
		}
		a.recordAudit(r, audit.Entry{Event: "security.account_unlocked", Category: "security", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": kind, "id": id}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"kind": kind, "id": id, "status": "unlocked"}})
	default:
		w.Header().Set("Allow", "GET, DELETE")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or DELETE for locked accounts.")
	}
}

func (a *App) adminAccountLocksPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
			a.renderAdminAccountLocks(w, r, session, nil, a.configSnapshot().Server.Security.AccountLockout, "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		switch r.FormValue("action") {
		case "settings":
			settings := a.configSnapshot().Server.Security.AccountLockout
			var parseErr error
			settings.SoftLockAttempts, parseErr = strconv.Atoi(r.FormValue("soft_lock_attempts"))
			if parseErr == nil {
				settings.SoftLockWindow = strings.TrimSpace(r.FormValue("soft_lock_window"))
				settings.SoftLockDuration = strings.TrimSpace(r.FormValue("soft_lock_duration"))
				settings.HardLockAttempts, parseErr = strconv.Atoi(r.FormValue("hard_lock_attempts"))
			}
			if parseErr == nil {
				settings.HardLockWindow = strings.TrimSpace(r.FormValue("hard_lock_window"))
				settings.HardLockDuration = strings.TrimSpace(r.FormValue("hard_lock_duration"))
				settings.PermanentLockAttempts, parseErr = strconv.Atoi(r.FormValue("permanent_lock_attempts"))
			}
			if parseErr == nil {
				settings.PermanentLockWindow = strings.TrimSpace(r.FormValue("permanent_lock_window"))
			}
			if parseErr != nil {
				a.renderAdminAccountLocks(w, r, session, nil, settings, "Enter whole-number thresholds and valid lockout durations.", http.StatusUnprocessableEntity)
				return
			}
			if err := config.ValidateAccountLockoutSettings(settings); err != nil {
				a.renderAdminAccountLocks(w, r, session, nil, settings, err.Error(), http.StatusUnprocessableEntity)
				return
			}
			security := a.configSnapshot().Server.Security
			security.AccountLockout = settings
			if err := config.SaveSecuritySettings(a.ConfigPath, security); err != nil {
				a.Logger.Error("save account lockout settings", "error", err)
				a.renderAdminAccountLocks(w, r, session, nil, settings, "Account lockout settings could not be saved.", http.StatusServiceUnavailable)
				return
			}
			a.updateConfig(func(cfg *appConfig) { cfg.Server.Security.AccountLockout = settings })
			a.recordAudit(r, audit.Entry{Event: "security.account_lockout_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
			http.Redirect(w, r, r.URL.Path+"?status=Lockout+settings+saved.", http.StatusSeeOther)
		case "unlock":
			kind, id := r.FormValue("kind"), r.FormValue("id")
			changed, err := a.Store.UnlockAccount(r.Context(), kind, id)
			if err != nil || !changed {
				http.Error(w, "The account lock could not be removed.", http.StatusNotFound)
				return
			}
			a.recordAudit(r, audit.Entry{Event: "security.account_unlocked", Category: "security", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": kind, "id": id}, Result: "success"})
			http.Redirect(w, r, r.URL.Path+"?status=Account+unlocked.", http.StatusSeeOther)
		default:
			http.Error(w, "A valid account lock action is required.", http.StatusBadRequest)
			return
		}
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	locks, err := a.Store.ListAccountLoginLocks(r.Context(), time.Now().UTC())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.renderAdminAccountLocks(w, r, session, locks, a.configSnapshot().Server.Security.AccountLockout, r.URL.Query().Get("status"), http.StatusOK)
}

func (a *App) adminAccountLockUnlockPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if err := parseLimitedForm(w, r, 4096); err != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "request verification failed", http.StatusForbidden)
		return
	}
	kind, id := chi.URLParam(r, "kind"), chi.URLParam(r, "id")
	if kind == "" {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) >= 3 {
			kind, id = parts[len(parts)-3], parts[len(parts)-2]
		}
	}
	if kind != "user" && kind != "admin" {
		http.Error(w, "invalid account kind", http.StatusBadRequest)
		return
	}
	if id == "" || len(id) > 128 {
		http.Error(w, "invalid account ID", http.StatusBadRequest)
		return
	}
	changed, err := a.Store.UnlockAccount(r.Context(), kind, id)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !changed {
		http.NotFound(w, r)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "security.account_unlocked", Category: "security", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": kind, "id": id}, Result: "success"})
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/security/locked-accounts?status=Account+unlocked", http.StatusSeeOther)
}

func (a *App) renderAdminAccountLocks(w http.ResponseWriter, r *http.Request, session store.Session, locks []store.AccountLoginLock, settings config.AccountLockoutConfig, message string, status int) {
	if locks == nil {
		var err error
		locks, err = a.Store.ListAccountLoginLocks(r.Context(), time.Now().UTC())
		if err != nil {
			a.internalError(w, r, err)
			return
		}
	}
	csrf := ""
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = cookie.Value
	}
	var body strings.Builder
	fmt.Fprintf(&body, `<section class="section-card"><h2>Locked accounts</h2><p>Account locks are separate from IP blocks. Trusted allowlisted addresses do not accumulate account failures.</p><p role="status">%s</p><p><a href="/server/%s/security/settings">Review account lockout settings</a></p><ul>`, template.HTMLEscapeString(message), template.HTMLEscapeString(a.configSnapshot().Server.AdminPath))
	for _, lock := range locks {
		until := "Permanent lock"
		if lock.LockedUntil != nil {
			until = lock.LockedUntil.UTC().Format(time.RFC3339)
		}
		unlockAction := "/server/" + a.configSnapshot().Server.AdminPath + "/security/locked-accounts/" + lock.Kind + "/" + lock.ID + "/unlock"
		fmt.Fprintf(&body, `<li>%s · <code>%s</code> · %s<form method="post" action="%s"><input type="hidden" name="csrf_token" value="%s"><button type="submit">Unlock</button></form></li>`, template.HTMLEscapeString(lock.Kind), template.HTMLEscapeString(lock.ID), template.HTMLEscapeString(until), template.HTMLEscapeString(unlockAction), template.HTMLEscapeString(csrf))
	}
	if len(locks) == 0 {
		body.WriteString("<li>No accounts are currently locked.</li>")
	}
	body.WriteString("</ul></section>")
	a.writeAdminUserForm(w, r, userPageData{Title: "Locked accounts", Body: template.HTML(body.String())}, status)
}
