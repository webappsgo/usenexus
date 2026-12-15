package server

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) adminLifecycleAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	username := chi.URLParam(r, "username")
	target, err := a.Store.AdminByUsername(r.Context(), username)
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Administrator account not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if target.ID == admin.ID {
		writeAPIError(w, http.StatusConflict, "SELF_MANAGEMENT", "An administrator cannot disable or delete their current account.")
		return
	}
	switch r.Method {
	case http.MethodDelete:
		if err := a.Store.DeleteAdmin(r.Context(), target.ID); errors.Is(err, store.ErrPrimaryAdmin) {
			writeAPIError(w, http.StatusConflict, "PRIMARY_ADMIN", "The primary administrator cannot be deleted.")
			return
		} else if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Administrator account not found.")
			return
		} else if err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "admin.deleted", Category: "users", Severity: "warning", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "admin", "id": target.ID}, Details: map[string]any{"target_username": target.Username}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"username": target.Username, "status": "deleted"}})
	case http.MethodPost:
		disabled := strings.HasSuffix(r.URL.Path, "/disable")
		var input struct {
			Reason string `json:"reason"`
		}
		if err := decodeUserAuthJSON(w, r, &input, 4096); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Provide a valid JSON request with a reason.")
			return
		}
		input.Reason = strings.TrimSpace(input.Reason)
		if utf8.RuneCountInString(input.Reason) < 10 || utf8.RuneCountInString(input.Reason) > 500 {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The reason must contain 10 to 500 characters.")
			return
		}
		changed, revoked, err := a.Store.SetAdminDisabled(r.Context(), target.ID, disabled)
		if errors.Is(err, store.ErrAdminSessionRevocationPending) {
			a.recordAudit(r, audit.Entry{Event: "admin.disabled", Category: "users", Severity: "error", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "admin", "id": target.ID}, Details: map[string]any{"target_username": target.Username, "reason": input.Reason, "changed": changed, "cleanup_pending": true}, Result: "partial"})
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "CLEANUP_PENDING", "message": "The administrator is disabled, but session cleanup is pending. Retry this request.", "data": map[string]any{"username": target.Username, "status": "disabled", "changed": changed, "active_sessions_revoked": 0, "cleanup_pending": true}})
			return
		} else if errors.Is(err, store.ErrLastActiveAdmin) {
			writeAPIError(w, http.StatusConflict, "LAST_ACTIVE_ADMIN", "The final active administrator cannot be disabled.")
			return
		} else if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Administrator account not found.")
			return
		} else if err != nil {
			a.internalError(w, r, err)
			return
		}
		status, event := "active", "admin.enabled"
		if disabled {
			status, event = "disabled", "admin.disabled"
		}
		a.recordAudit(r, audit.Entry{Event: event, Category: "users", Severity: "warning", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "admin", "id": target.ID}, Details: map[string]any{"target_username": target.Username, "reason": input.Reason, "changed": changed}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"username": target.Username, "status": status, "changed": changed, "active_sessions_revoked": revoked}})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}
