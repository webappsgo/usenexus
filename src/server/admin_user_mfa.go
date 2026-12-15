package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/store"
)

type moderatedMFADisableInput struct {
	Confirm  bool   `json:"confirm"`
	Username string `json:"username"`
	Reason   string `json:"reason"`
}

var errModeratedMFAInput = errors.New("invalid MFA disable confirmation or reason")

func (a *App) disableModeratedUserMFA(r *http.Request, actor store.Admin, userID string, input moderatedMFADisableInput) (store.User, int, error) {
	reason := strings.TrimSpace(input.Reason)
	if !input.Confirm || utf8.RuneCountInString(reason) < 10 || utf8.RuneCountInString(reason) > 500 {
		return store.User{}, 0, errModeratedMFAInput
	}
	user, err := a.Store.UserByID(r.Context(), userID)
	if err != nil {
		return store.User{}, 0, err
	}
	passkeys, err := a.Store.DisableModeratedUserMFA(r.Context(), userID, input.Username)
	if err != nil {
		return store.User{}, 0, err
	}
	a.recordAudit(r, audit.Entry{Event: "user.mfa_disabled", Category: "users", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: actor.Username}, Target: map[string]any{"user_id": userID}, Details: map[string]any{"reason": reason, "disabled_by": "admin"}, Result: "success"})
	message := fmt.Sprintf("A server administrator disabled your authenticator app and removed your recovery keys. You can still sign in with %d registered passkeys.", passkeys)
	a.notifyUser(r.Context(), user, "two_factor_changed", "security", "Two-factor authentication disabled", message, "/users/security", true)
	return user, passkeys, nil
}

func (a *App) adminModerationUserMFAAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	var input moderatedMFADisableInput
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid authenticator-disable request is required.")
		return
	}
	_, passkeys, err := a.disableModeratedUserMFA(r, admin, r.PathValue("id"), input)
	if err != nil {
		switch {
		case errors.Is(err, sql.ErrNoRows):
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "The user was not found.")
		case errors.Is(err, store.ErrUserMFAConfirmation):
			writeAPIError(w, http.StatusUnprocessableEntity, "CONFIRMATION_MISMATCH", "The username confirmation does not match.")
		case errors.Is(err, store.ErrUserMFANotEnabled):
			writeAPIError(w, http.StatusConflict, "MFA_NOT_ENABLED", "The user has no authenticator or recovery keys to disable.")
		case errors.Is(err, errModeratedMFAInput):
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Confirm the username and provide a reason between 10 and 500 characters.")
		default:
			a.internalError(w, r, err)
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"totp_enabled": false, "passkey_count": passkeys, "mfa_enabled": passkeys > 0})
}

func (a *App) adminModerationUserMFAActionPage(w http.ResponseWriter, r *http.Request) {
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
	if parseLimitedForm(w, r, 8192) != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
		return
	}
	confirmation := r.FormValue("confirm")
	input := moderatedMFADisableInput{Confirm: confirmation != "", Username: confirmation, Reason: r.FormValue("reason")}
	user, _, err := a.disableModeratedUserMFA(r, admin, r.PathValue("id"), input)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		http.NotFound(w, r)
	case errors.Is(err, store.ErrUserMFAConfirmation):
		http.Error(w, "The username confirmation does not match.", http.StatusUnprocessableEntity)
	case errors.Is(err, store.ErrUserMFANotEnabled):
		http.Error(w, "The user has no authenticator or recovery keys to disable.", http.StatusConflict)
	case errors.Is(err, errModeratedMFAInput):
		http.Error(w, "Confirm the username and provide a reason between 10 and 500 characters.", http.StatusUnprocessableEntity)
	case err != nil:
		a.internalError(w, r, err)
	default:
		path := "/server/" + url.PathEscape(a.configSnapshot().Server.AdminPath) + "/moderation/users/" + url.PathEscape(user.ID)
		http.Redirect(w, r, path+"?message="+url.QueryEscape("Authenticator app and recovery keys disabled."), http.StatusSeeOther)
	}
}
