package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

var errPasswordRecentlyUsed = errors.New("password was used recently")

var forcedAdminPasswordTemplate = template.Must(template.New("forced-admin-password").Parse(`<section class="section-card"><h2>Password change required</h2><p>Set a new password to continue using this account.</p>{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}<form method="post" action="/server/auth/password/change-required"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="new-password">New password</label><input class="input" id="new-password" name="new_password" type="password" autocomplete="new-password" minlength="12" maxlength="1024" required><button class="btn btn-primary" type="submit">Change password</button></form><form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Sign out</button></form></section>`))

func (a *App) forcedPasswordChangeRouteAllowed(r *http.Request) bool {
	apiBase := "/api/" + a.configSnapshot().Server.APIVersion + "/server/auth/"
	if r.URL.Path == "/server/auth/password/change-required" && (r.Method == http.MethodGet || r.Method == http.MethodPost) {
		return true
	}
	if r.URL.Path == "/server/auth/logout" && r.Method == http.MethodPost {
		return true
	}
	if r.Method == http.MethodPost && (r.URL.Path == apiBase+"password/change-required" || r.URL.Path == apiBase+"refresh" || r.URL.Path == apiBase+"logout") {
		return true
	}
	return false
}

func (a *App) forcedAdminPasswordChange(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok || !session.MustChangePassword || admin.ID == "operator" {
		a.forcedUserPasswordChange(w, r)
		return
	}
	if r.Method == http.MethodGet {
		csrf := a.adminCSRFCookie(w, r, session)
		a.renderForcedAdminPasswordPage(w, r, csrf, "", http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if parseLimitedForm(w, r, 4096, "new_password") != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "request verification failed", http.StatusForbidden)
		return
	}
	newPassword := r.FormValue("new_password")
	if err := a.completeForcedAdminPasswordChange(w, r, session, admin, newPassword); err != nil {
		status := http.StatusUnprocessableEntity
		message := passwordChangeErrorMessage(err)
		if !isPasswordChangeValidationError(err) {
			a.Logger.Error("complete forced administrator password change", "error", err)
			status = http.StatusInternalServerError
		}
		a.renderForcedAdminPasswordPage(w, r, r.PostFormValue("csrf_token"), message, status)
		return
	}
	adminDashboard := "/server/" + a.configSnapshot().Server.AdminPath
	http.Redirect(w, r, adminDashboard, http.StatusSeeOther)
}

func (a *App) renderForcedAdminPasswordPage(w http.ResponseWriter, r *http.Request, csrf, message string, status int) {
	var body strings.Builder
	data := struct{ CSRF, Error string }{CSRF: csrf, Error: message}
	if err := forcedAdminPasswordTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.userForm(w, r, userPageData{Title: "Password change required", Body: template.HTML(body.String())}, status)
}

func (a *App) forcedAdminPasswordChangeAPI(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok || !session.MustChangePassword || admin.ID == "operator" {
		a.forcedUserPasswordChangeAPI(w, r)
		return
	}
	if !a.validSessionCSRF(r, session) {
		writeAPIError(w, http.StatusForbidden, "CSRF_FAILED", "The CSRF token is invalid.")
		return
	}
	var payload struct {
		NewPassword string `json:"new_password" secret:"true"`
	}
	if err := decodeUserAuthJSON(w, r, &payload, 4096); err != nil {
		if errors.Is(err, service.ErrPasswordSurroundingWhitespace) {
			writeAPIError(w, http.StatusUnprocessableEntity, "PASSWORD_POLICY_FAILED", passwordChangeErrorMessage(err))
			return
		}
		writeAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", "A new password is required.")
		return
	}
	if err := a.completeForcedAdminPasswordChange(w, r, session, admin, payload.NewPassword); err != nil {
		if !isPasswordChangeValidationError(err) {
			a.Logger.Error("complete forced administrator password change", "error", err)
			a.internalError(w, r, err)
			return
		}
		writeAPIError(w, http.StatusUnprocessableEntity, "PASSWORD_POLICY_FAILED", passwordChangeErrorMessage(err))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]bool{"changed": true})
}

func (a *App) forcedUserPasswordChange(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
	if !ok || session.TokenHash == "" || !session.MustChangePassword {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodGet {
		csrf := ""
		var err error
		csrf, err = a.userFormCSRFToken(w, r)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		a.renderForcedAdminPasswordPage(w, r, csrf, "", http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if parseLimitedForm(w, r, 4096, "new_password") != nil || !a.validUserSessionCSRF(r, session) {
		http.Error(w, "request verification failed", http.StatusForbidden)
		return
	}
	if err := a.completeForcedUserPasswordChange(w, r, user, r.FormValue("new_password")); err != nil {
		status := http.StatusUnprocessableEntity
		if !isPasswordChangeValidationError(err) {
			a.Logger.Error("complete forced regular user password change", "error", err)
			status = http.StatusInternalServerError
		}
		a.renderForcedAdminPasswordPage(w, r, r.PostFormValue("csrf_token"), passwordChangeErrorMessage(err), status)
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func (a *App) forcedUserPasswordChangeAPI(w http.ResponseWriter, r *http.Request) {
	if session, _, ok := a.currentAdmin(r); ok && session.MustChangePassword {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A regular user session is required.")
		return
	}
	session, user, ok := a.currentUser(r)
	if !ok || session.TokenHash == "" || !session.MustChangePassword {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A restricted regular user session is required.")
		return
	}
	if !a.validUserSessionCSRF(r, session) {
		writeAPIError(w, http.StatusForbidden, "CSRF_FAILED", "The CSRF token is invalid.")
		return
	}
	var payload struct {
		NewPassword string `json:"new_password" secret:"true"`
	}
	if err := decodeUserAuthJSON(w, r, &payload, 4096); err != nil {
		if errors.Is(err, service.ErrPasswordSurroundingWhitespace) {
			writeAPIError(w, http.StatusUnprocessableEntity, "PASSWORD_POLICY_FAILED", passwordChangeErrorMessage(err))
			return
		}
		writeAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", "A new password is required.")
		return
	}
	if err := a.completeForcedUserPasswordChange(w, r, user, payload.NewPassword); err != nil {
		if !isPasswordChangeValidationError(err) {
			a.Logger.Error("complete forced regular user password change", "error", err)
			a.internalError(w, r, err)
			return
		}
		writeAPIError(w, http.StatusUnprocessableEntity, "PASSWORD_POLICY_FAILED", passwordChangeErrorMessage(err))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]bool{"changed": true})
}

func (a *App) completeForcedUserPasswordChange(w http.ResponseWriter, r *http.Request, user store.User, password string) error {
	policy := a.configSnapshot().Server.Security.Password
	if err := a.validatePasswordCandidate(r.Context(), "user", user.ID, user.PasswordHash, password); err != nil {
		return err
	}
	hash, err := service.HashPassword(password)
	if err != nil {
		return err
	}
	oldCookie, err := r.Cookie(a.userSessionCookieName())
	if err != nil {
		return fmt.Errorf("regular user session is unavailable")
	}
	now := time.Now().UTC()
	token, err := service.NewSecret(32)
	if err != nil {
		return err
	}
	csrf, err := a.newCSRFToken(r.Context())
	if err != nil {
		return err
	}
	expires := now.Add(a.userSessionMaxAge())
	next := store.UserSession{TokenHash: service.HashToken(token), UserID: user.ID, CSRFHash: service.HashToken(csrf), IPAddress: a.clientIP(r), UserAgent: r.UserAgent(), ExpiresAt: expires}
	if err := a.Store.CompleteForcedUserPasswordChange(r.Context(), user.ID, user.PasswordHash, hash, service.HashToken(oldCookie.Value), policy.HistoryCount, next, now); err != nil {
		return err
	}
	a.setUserSessionCookies(w, r, token, csrf, expires)
	return nil
}

func (a *App) validUserSessionCSRF(r *http.Request, session store.UserSession) bool {
	cookie, err := r.Cookie(userCSRFCookie)
	if err != nil || !service.CSRFMatches(cookie.Value, session.CSRFHash) || !a.validSignedCSRF(r.Context(), cookie.Value) {
		a.logCSRFValidationFailure(r, "invalid_session_token")
		return false
	}
	value := r.Header.Get("X-CSRF-Token")
	if value == "" {
		value = r.PostFormValue("csrf_token")
	}
	if subtleCompare(cookie.Value, value) != 1 {
		a.logCSRFValidationFailure(r, "token_mismatch")
		return false
	}
	return true
}

func (a *App) completeForcedAdminPasswordChange(w http.ResponseWriter, r *http.Request, session store.Session, admin store.Admin, password string) error {
	policy := a.configSnapshot().Server.Security.Password
	if err := a.validatePasswordCandidate(r.Context(), "admin", admin.ID, admin.PasswordHash, password); err != nil {
		return err
	}
	hash, err := service.HashPassword(password)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := a.Store.CompleteAdminForcedPasswordChange(r.Context(), admin.ID, admin.PasswordHash, hash, policy.HistoryCount, now); err != nil {
		return err
	}
	rawCookie, err := r.Cookie(a.adminSessionCookieName())
	if err != nil {
		return fmt.Errorf("administrator session is unavailable")
	}
	token, err := service.NewSecret(32)
	if err != nil {
		return err
	}
	csrf, err := a.newCSRFToken(r.Context())
	if err != nil {
		return err
	}
	expires := now.Add(a.adminSessionMaxAge())
	next := store.Session{TokenHash: service.HashToken(token), AdminID: admin.ID, CSRFHash: service.HashToken(csrf), ExpiresAt: expires, CreatedAt: now, LastActive: now, IPAddress: a.clientIP(r), UserAgent: r.UserAgent()}
	if err := a.Store.RotateSession(r.Context(), service.HashToken(rawCookie.Value), next, now); err != nil {
		return fmt.Errorf("rotate administrator session: %w", err)
	}
	a.setSessionCookie(w, r, token, expires)
	a.setCSRFCookie(w, r, csrf, expires)
	return nil
}

func (a *App) validatePasswordCandidate(ctx context.Context, kind, id, currentHash, password string) error {
	if strings.TrimSpace(password) != password {
		return service.ErrPasswordSurroundingWhitespace
	}
	policy := a.configSnapshot().Server.Security.Password
	minLength := policy.MinLength
	if minLength < 12 {
		minLength = 12
	}
	if !passwordMeetsPolicy(password, minLength, policy.RequireUppercase, policy.RequireLowercase, policy.RequireNumber, policy.RequireSpecial) {
		return fmt.Errorf("password does not meet the current password policy")
	}
	if service.VerifyPassword(currentHash, password) {
		return errPasswordRecentlyUsed
	}
	var history []string
	var err error
	if kind == "admin" {
		history, err = a.Store.AdminPasswordHistory(ctx, id)
	} else {
		history, err = a.Store.UserPasswordHistory(ctx, id)
	}
	if err != nil {
		return fmt.Errorf("read password history: %w", err)
	}
	for _, previous := range history {
		if service.VerifyPassword(previous, password) {
			return errPasswordRecentlyUsed
		}
	}
	return nil
}

func passwordChangeErrorMessage(err error) string {
	if errors.Is(err, service.ErrPasswordSurroundingWhitespace) {
		return "Passwords must not begin or end with whitespace."
	}
	if errors.Is(err, errPasswordRecentlyUsed) {
		return "Password was used recently"
	}
	if strings.Contains(err.Error(), "password policy") {
		return "The password does not meet the current password policy."
	}
	return "The password change could not be completed."
}

func isPasswordChangeValidationError(err error) bool {
	return errors.Is(err, errPasswordRecentlyUsed) || errors.Is(err, service.ErrPasswordSurroundingWhitespace) || strings.Contains(err.Error(), "password policy")
}

func passwordMeetsPolicy(value string, minLength int, uppercase, lowercase, number, special bool) bool {
	if len(value) > 1024 || len([]rune(value)) < minLength {
		return false
	}
	var hasUpper, hasLower, hasNumber, hasSpecial bool
	for _, character := range value {
		switch {
		case unicode.IsUpper(character):
			hasUpper = true
		case unicode.IsLower(character):
			hasLower = true
		case unicode.IsNumber(character):
			hasNumber = true
		default:
			hasSpecial = true
		}
	}
	return (!uppercase || hasUpper) && (!lowercase || hasLower) && (!number || hasNumber) && (!special || hasSpecial)
}
