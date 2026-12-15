package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
)

func (a *App) adminModerationUserRoleAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	var input struct {
		Role string `json:"role"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A role name is required.")
		return
	}
	input.Role = strings.TrimSpace(input.Role)
	userID := chi.URLParam(r, "id")
	user, err := a.Store.UserByID(r.Context(), userID)
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "User was not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if err := a.Store.SetUserServerRole(r.Context(), userID, input.Role); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusUnprocessableEntity, "INVALID_ROLE", "The selected role does not exist.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.role_changed", Category: "users", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"user_id": userID}, Details: map[string]any{"old_role": user.Role, "new_role": input.Role}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"id": userID, "role": input.Role}})
}
