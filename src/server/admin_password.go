package server

import (
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type adminPasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

type adminPasswordPageData struct {
	ProfileAction, PasswordAction, TokenAction, ExistingTokenAction string
	CSRF, Error, Message, Token, Username                           string
	Email, NotificationEmail                                        string
	EmailVerified, NotificationVerified                             bool
	ProfileTokenExists                                              bool
}

func adminStringPointer(value string) *string { return &value }

var adminPasswordTemplate = template.Must(template.New("admin-profile").Parse(`<section class="section-card"><h2>Administrator profile</h2>{{if .Message}}<p role="status">{{.Message}}</p>{{end}}{{if .Error}}<p role="alert" class="error">{{.Error}}</p>{{end}}<form method="post" action="{{.ProfileAction}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="admin-username">Username</label><input class="input" id="admin-username" name="username" maxlength="63" value="{{.Username}}" required><label for="admin-email">Account email (security notifications)</label><input class="input" id="admin-email" name="email" type="email" maxlength="254" value="{{.Email}}" required><p>{{if .EmailVerified}}Verified{{else}}Not verified{{end}}</p><label for="admin-notification-email">Notification email (leave blank to use account email)</label><input class="input" id="admin-notification-email" name="notification_email" type="email" maxlength="254" value="{{.NotificationEmail}}"><p>{{if .NotificationVerified}}Verified{{else}}Not verified{{end}}</p><label for="profile-current-password">Current password (required when changing an email address)</label><input class="input" id="profile-current-password" name="current_password" type="password" autocomplete="current-password"><label for="profile-totp">Authenticator code (required when changing account email with two-factor enabled)</label><input class="input" id="profile-totp" name="totp_code" inputmode="numeric" autocomplete="one-time-code"><button class="btn btn-primary" type="submit">Save profile</button></form></section><section class="section-card"><h2>Administrator API token</h2>{{if .Token}}<p>Copy this token now. It will not be shown again.</p><label for="new-profile-token">Profile token</label><textarea class="input long-string" id="new-profile-token" rows="3" readonly>{{.Token}}</textarea>{{else if .ProfileTokenExists}}<p>A profile API token exists. It can be regenerated here.</p>{{else}}<p>No profile API token exists.</p>{{end}}<form method="post" action="{{.TokenAction}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="token-current-password">Current password</label><input class="input" id="token-current-password" name="current_password" type="password" autocomplete="current-password" required><label for="token-totp">Authenticator code (when two-factor is enabled)</label><input class="input" id="token-totp" name="totp_code" inputmode="numeric" autocomplete="one-time-code"><button class="btn btn-secondary" type="submit">{{if .ProfileTokenExists}}Regenerate{{else}}Create{{end}} profile token</button></form><form method="post" action="{{.ExistingTokenAction}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><h3>Use an existing administrator token</h3><label for="existing-admin-token">Existing adm_ token</label><input class="input long-string" id="existing-admin-token" name="existing_token" type="password" autocomplete="off" required><label for="existing-token-current-password">Current password</label><input class="input" id="existing-token-current-password" name="current_password" type="password" autocomplete="current-password" required><label for="existing-token-totp">Authenticator code (when two-factor is enabled)</label><input class="input" id="existing-token-totp" name="totp_code" inputmode="numeric" autocomplete="one-time-code"><button class="btn btn-secondary" type="submit">Use existing token as profile token</button></form></section><section class="section-card"><h2>Change password</h2><form method="post" action="{{.PasswordAction}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="password-current-password">Current password</label><input class="input" id="password-current-password" name="current_password" type="password" autocomplete="current-password" required><label for="new-password">New password</label><input class="input" id="new-password" name="new_password" type="password" minlength="12" maxlength="1024" autocomplete="new-password" required><label for="confirm-password">Confirm new password</label><input class="input" id="confirm-password" name="new_password_confirm" type="password" minlength="12" maxlength="1024" autocomplete="new-password" required><button class="btn btn-primary" type="submit">Change password</button></form></section>`))

func (a *App) adminPasswordAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	if token.Scope == "read" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
		return
	}
	if admin.ID == "operator" || admin.Username != chi.URLParam(r, "admin_username") {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Administrator account not found.")
		return
	}
	var request adminPasswordRequest
	if err := decodeUserAuthJSON(w, r, &request, 4096); err != nil || len(request.CurrentPassword) > 1024 || len(request.NewPassword) < 12 || len(request.NewPassword) > 1024 {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Password change details are invalid.")
		return
	}
	if !service.VerifyPassword(admin.PasswordHash, request.CurrentPassword) {
		writeAPIError(w, http.StatusForbidden, "REAUTHENTICATION_REQUIRED", "Current credentials could not be verified.")
		return
	}
	if err := a.changeAdminPassword(r, admin, request.NewPassword); err != nil {
		if isPasswordChangeValidationError(err) {
			writeAPIError(w, http.StatusUnprocessableEntity, "PASSWORD_POLICY_FAILED", passwordChangeErrorMessage(err))
			return
		}
		a.internalError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) adminPasswordPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if admin.ID == "operator" || admin.Username != chi.URLParam(r, "admin_username") {
		http.NotFound(w, r)
		return
	}
	base := "/server/" + a.configSnapshot().Server.AdminPath + "/" + admin.Username + "/profile"
	data := adminPasswordPageData{ProfileAction: base, PasswordAction: base + "/password", TokenAction: base + "/token", ExistingTokenAction: base + "/token/existing", Username: admin.Username, Email: admin.Email, EmailVerified: admin.EmailVerified, NotificationEmail: admin.NotificationEmail, NotificationVerified: admin.NotificationEmailVerified}
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		data.CSRF = cookie.Value
	}
	data.Token, data.ProfileTokenExists = a.consumeAdminProfileTokenFlash(session.TokenHash)
	tokens, err := a.Store.ListAdminAPITokensForAdmin(r.Context(), admin.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	for _, token := range tokens {
		if token.Name == "profile" {
			data.ProfileTokenExists = true
			break
		}
	}
	if r.Method == http.MethodPost {
		if parseLimitedForm(w, r, 4096) != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "request verification failed", http.StatusForbidden)
			return
		}
		profileRequest := adminProfileUpdateRequest{Username: adminStringPointer(r.FormValue("username")), Email: adminStringPointer(r.FormValue("email")), NotificationEmail: adminStringPointer(r.FormValue("notification_email")), CurrentPassword: r.FormValue("current_password"), TOTPCode: r.FormValue("totp_code")}
		if err := a.updateAdminProfileAPI(r, admin, profileRequest); err != nil {
			data.Error = "Profile settings could not be saved. Verify the values and current credentials, then try again."
			status := http.StatusUnprocessableEntity
			var emailDelivery *adminProfileEmailDeliveryError
			if errors.As(err, &emailDelivery) {
				data.Error = "Email verification could not be sent. The previous address remains active."
				status = http.StatusServiceUnavailable
			}
			a.renderAdminPasswordPage(w, r, data, status)
			return
		}
		http.Redirect(w, r, base+"?status=Profile%20updated", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Query().Get("status") {
	case "Profile updated":
		data.Message = "Profile updated."
	case "Password changed":
		data.Message = "Password changed. Other administrator sessions were signed out."
	case "Profile token adopted":
		data.Message = "Profile token adopted."
	}
	a.renderAdminPasswordPage(w, r, data, http.StatusOK)
}

func (a *App) adminPasswordPageAction(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if admin.ID == "operator" || admin.Username != chi.URLParam(r, "admin_username") {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost || parseLimitedForm(w, r, 4096) != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "request verification failed", http.StatusForbidden)
		return
	}
	request := adminPasswordRequest{CurrentPassword: r.FormValue("current_password"), NewPassword: r.FormValue("new_password")}
	if len(request.CurrentPassword) > 1024 || len(request.NewPassword) < 12 || len(request.NewPassword) > 1024 || request.NewPassword != r.FormValue("new_password_confirm") {
		http.Error(w, "password change details are invalid", http.StatusUnprocessableEntity)
		return
	}
	if !service.VerifyPassword(admin.PasswordHash, request.CurrentPassword) {
		http.Error(w, "current credentials could not be verified", http.StatusForbidden)
		return
	}
	if err := a.changeAdminPassword(r, admin, request.NewPassword); err != nil {
		if isPasswordChangeValidationError(err) {
			http.Error(w, passwordChangeErrorMessage(err), http.StatusUnprocessableEntity)
			return
		}
		a.internalError(w, r, err)
		return
	}
	profilePath := "/server/" + a.configSnapshot().Server.AdminPath + "/" + admin.Username + "/profile?status=" + url.QueryEscape("Password changed")
	http.Redirect(w, r, profilePath, http.StatusSeeOther)
}

func (a *App) renderAdminPasswordPage(w http.ResponseWriter, r *http.Request, data adminPasswordPageData, status int) {
	var body strings.Builder
	if err := adminPasswordTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Administrator profile", Body: template.HTML(body.String())}, status)
}

func (a *App) changeAdminPassword(r *http.Request, admin store.Admin, password string) error {
	if err := a.validatePasswordCandidate(r.Context(), "admin", admin.ID, admin.PasswordHash, password); err != nil {
		return err
	}
	hash, err := service.HashPassword(password)
	if err != nil {
		return err
	}
	currentSessionTokenHash := ""
	if session, _, ok := a.currentAdmin(r); ok {
		currentSessionTokenHash = session.TokenHash
	}
	if err := a.Store.ChangeAdminPasswordWithHistory(r.Context(), admin.ID, admin.PasswordHash, hash, a.configSnapshot().Server.Security.Password.HistoryCount, time.Now().UTC(), currentSessionTokenHash); err != nil {
		return err
	}
	a.recordAudit(r, audit.Entry{Event: "admin.password_changed", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "admin", "id": admin.ID}, Result: "success"})
	a.notifyAdmin(r.Context(), admin.ID, "password_changed", "security", "Password changed", "Your administrator password was changed.", "/server/auth/login", true)
	return nil
}
