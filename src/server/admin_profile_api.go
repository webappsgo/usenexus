package server

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	nameutil "github.com/webappsgo/usenexus/src/name"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) adminProfileAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	if admin.ID == "operator" || admin.Username != chi.URLParam(r, "admin_username") {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Administrator account not found.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"username": admin.Username, "email": admin.Email, "email_verified": admin.EmailVerified, "notification_email": admin.NotificationEmail, "notification_email_verified": admin.NotificationEmailVerified}})
	case http.MethodPatch:
		if token.Scope == "read" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
			return
		}
		var request adminProfileUpdateRequest
		if err := decodeAdminJSON(w, r, 16<<10, &request); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Profile details are invalid.")
			return
		}
		if err := a.updateAdminProfileAPI(r, admin, request); err != nil {
			var invalid *adminProfileValidationError
			if errors.As(err, &invalid) {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", invalid.Error())
				return
			}
			var forbidden *adminProfileReauthenticationError
			if errors.As(err, &forbidden) {
				writeAPIError(w, http.StatusForbidden, "REAUTHENTICATION_REQUIRED", "Current credentials could not be verified.")
				return
			}
			var conflict *adminProfileConflictError
			if errors.As(err, &conflict) {
				writeAPIError(w, http.StatusConflict, "PROFILE_CONFLICT", conflict.Error())
				return
			}
			var emailDelivery *adminProfileEmailDeliveryError
			if errors.As(err, &emailDelivery) {
				writeAPIError(w, http.StatusServiceUnavailable, "EMAIL_UNAVAILABLE", "Email verification could not be sent.")
				return
			}
			a.internalError(w, r, err)
			return
		}
		updated, err := a.Store.AdminByID(r.Context(), admin.ID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"username": updated.Username, "email": updated.Email, "email_verified": updated.EmailVerified, "notification_email": updated.NotificationEmail, "notification_email_verified": updated.NotificationEmailVerified}})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

type adminProfileUpdateRequest struct {
	Username          *string `json:"username"`
	Email             *string `json:"email"`
	NotificationEmail *string `json:"notification_email"`
	CurrentPassword   string  `json:"current_password" secret:"true"`
	TOTPCode          string  `json:"totp_code"`
}

type adminProfileValidationError struct{ message string }

func (e *adminProfileValidationError) Error() string { return e.message }

type adminProfileReauthenticationError struct{}

func (*adminProfileReauthenticationError) Error() string {
	return "administrator profile reauthentication failed"
}

type adminProfileConflictError struct{ message string }

func (e *adminProfileConflictError) Error() string { return e.message }

type adminProfileEmailDeliveryError struct{ err error }

func (e *adminProfileEmailDeliveryError) Error() string { return e.err.Error() }
func (e *adminProfileEmailDeliveryError) Unwrap() error { return e.err }

func (a *App) updateAdminProfileAPI(r *http.Request, admin store.Admin, request adminProfileUpdateRequest) error {
	update := store.AdminProfileUpdate{}
	if request.Username != nil {
		value := nameutil.Normalize(strings.TrimSpace(*request.Username))
		if !nameutil.ValidSlug(value) {
			return &adminProfileValidationError{message: "username is invalid"}
		}
		update.Username = &value
	}
	accountEmailChanged := request.Email != nil && !strings.EqualFold(strings.TrimSpace(*request.Email), admin.Email)
	notificationEmailChanged := request.NotificationEmail != nil && !strings.EqualFold(strings.TrimSpace(*request.NotificationEmail), admin.NotificationEmail)
	if request.Email != nil {
		value := strings.ToLower(strings.TrimSpace(*request.Email))
		if !validUserEmail(value) {
			return &adminProfileValidationError{message: "email is invalid"}
		}
		if accountEmailChanged {
			update.Email = &value
		}
	}
	if request.NotificationEmail != nil {
		value := strings.ToLower(strings.TrimSpace(*request.NotificationEmail))
		if value != "" && !validUserEmail(value) {
			return &adminProfileValidationError{message: "notification_email is invalid"}
		}
		if notificationEmailChanged {
			update.NotificationEmail = &value
		}
	}
	if update.Username == nil && update.Email == nil && update.NotificationEmail == nil {
		return nil
	}
	if accountEmailChanged || notificationEmailChanged {
		if !service.VerifyPassword(admin.PasswordHash, request.CurrentPassword) {
			return &adminProfileReauthenticationError{}
		}
	}
	if accountEmailChanged && len(admin.TOTPSecret) > 0 {
		secret, _, err := a.decryptInstallationSecret(r.Context(), admin.TOTPSecret)
		if err != nil || !service.VerifyTOTP(string(secret), request.TOTPCode, time.Now()) {
			return &adminProfileReauthenticationError{}
		}
	}
	verifyEmail := a.configSnapshot().Users.RequireEmailVerification && a.emailConfigured()
	if verifyEmail && (accountEmailChanged || notificationEmailChanged) {
		if request.Username != nil {
			if err := a.Store.UpdateAdminProfile(r.Context(), admin.ID, store.AdminProfileUpdate{Username: update.Username}); err != nil {
				return normalizeAdminProfileStoreError(err)
			}
		}
		if accountEmailChanged {
			if err := a.sendAdminEmailChangeVerification(r, admin, *update.Email, "account"); err != nil {
				return &adminProfileEmailDeliveryError{err: err}
			}
		}
		if notificationEmailChanged {
			if *update.NotificationEmail == "" {
				if err := a.Store.UpdateAdminProfile(r.Context(), admin.ID, store.AdminProfileUpdate{NotificationEmail: update.NotificationEmail}); err != nil {
					return normalizeAdminProfileStoreError(err)
				}
			} else if err := a.sendAdminEmailChangeVerification(r, admin, *update.NotificationEmail, "notification"); err != nil {
				return &adminProfileEmailDeliveryError{err: err}
			}
		}
		a.recordAudit(r, audit.Entry{Event: "admin.email_change_requested", Category: "administrators", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Details: map[string]any{"account_email": accountEmailChanged, "notification_email": notificationEmailChanged}, Result: "success"})
		return nil
	}
	if err := a.Store.UpdateAdminProfile(r.Context(), admin.ID, update); err != nil {
		return normalizeAdminProfileStoreError(err)
	}
	a.recordAudit(r, audit.Entry{Event: "admin.profile_updated", Category: "administrators", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Details: map[string]any{"username_changed": request.Username != nil && *request.Username != admin.Username, "account_email_change_requested": accountEmailChanged, "notification_email_change_requested": notificationEmailChanged}, Result: "success"})
	return nil
}

func normalizeAdminProfileStoreError(err error) error {
	if strings.Contains(strings.ToLower(err.Error()), "already in use") {
		return &adminProfileConflictError{message: err.Error()}
	}
	if strings.Contains(strings.ToLower(err.Error()), "invalid") {
		return &adminProfileValidationError{message: err.Error()}
	}
	return err
}

func (a *App) adminProfileTokenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	admin, requestToken, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	if admin.ID == "operator" || admin.Username != chi.URLParam(r, "admin_username") {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Administrator account not found.")
		return
	}
	tokens, err := a.Store.ListAdminAPITokensForAdmin(r.Context(), admin.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if r.Method == http.MethodGet {
		for _, token := range tokens {
			if token.Name == "profile" {
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": maskedAdminToken(token)})
				return
			}
		}
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "The profile API token has not been created.")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	if requestToken.Scope == "read" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
		return
	}
	var profileToken *store.AdminAPIToken
	for index := range tokens {
		if tokens[index].Name == "profile" {
			if profileToken != nil {
				writeAPIError(w, http.StatusConflict, "TOKEN_CONFLICT", "Multiple profile API tokens require administrative repair.")
				return
			}
			profileToken = &tokens[index]
		}
	}
	secret, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	raw := "adm_" + secret
	status := http.StatusCreated
	if profileToken == nil {
		err = a.Store.CreateAdminAPIToken(r.Context(), store.AdminAPIToken{AdminID: admin.ID, Name: "profile", TokenHash: service.HashToken(raw), TokenPrefix: raw[:8], TokenLast4: raw[len(raw)-4:], Scope: "global"})
	} else {
		status = http.StatusOK
		err = a.Store.RotateAdminAPIToken(r.Context(), profileToken.ID, service.HashToken(raw), raw[:8], raw[len(raw)-4:])
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	event := "admin.profile_token_created"
	if profileToken != nil {
		event = "admin.profile_token_rotated"
	}
	a.recordAudit(r, audit.Entry{Event: event, Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "admin_api_token", "name": "profile"}, Result: "success"})
	writeJSON(w, status, map[string]any{"ok": true, "data": map[string]string{"token": raw}})
}

type adminProfileTokenFlash struct {
	token     string
	expiresAt time.Time
}

func (a *App) adminProfileTokenPageAction(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if admin.ID == "operator" || admin.Username != chi.URLParam(r, "admin_username") {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost || parseLimitedForm(w, r, 4096, "current_password") != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "request verification failed", http.StatusForbidden)
		return
	}
	if !service.VerifyPassword(admin.PasswordHash, r.FormValue("current_password")) {
		http.Error(w, "current credentials could not be verified", http.StatusForbidden)
		return
	}
	if len(admin.TOTPSecret) > 0 {
		secret, _, err := a.decryptInstallationSecret(r.Context(), admin.TOTPSecret)
		if err != nil || !service.VerifyTOTP(string(secret), r.FormValue("totp_code"), time.Now()) {
			http.Error(w, "current credentials could not be verified", http.StatusForbidden)
			return
		}
	}
	if strings.HasSuffix(r.URL.Path, "/profile/token/existing") {
		a.adoptExistingAdminProfileToken(w, r, admin)
		return
	}
	tokens, err := a.Store.ListAdminAPITokensForAdmin(r.Context(), admin.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var profileToken *store.AdminAPIToken
	for index := range tokens {
		if tokens[index].Name == "profile" {
			if profileToken != nil {
				http.Error(w, "profile token state requires repair", http.StatusConflict)
				return
			}
			profileToken = &tokens[index]
		}
	}
	secret, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	raw := "adm_" + secret
	if profileToken == nil {
		err = a.Store.CreateAdminAPIToken(r.Context(), store.AdminAPIToken{AdminID: admin.ID, Name: "profile", TokenHash: service.HashToken(raw), TokenPrefix: raw[:8], TokenLast4: raw[len(raw)-4:], Scope: "global"})
	} else {
		err = a.Store.RotateAdminAPIToken(r.Context(), profileToken.ID, service.HashToken(raw), raw[:8], raw[len(raw)-4:])
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.putAdminProfileTokenFlash(session.TokenHash, raw)
	event := "admin.profile_token_created"
	if profileToken != nil {
		event = "admin.profile_token_rotated"
	}
	a.recordAudit(r, audit.Entry{Event: event, Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "admin_api_token", "name": "profile"}, Result: "success"})
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/"+admin.Username+"/profile", http.StatusSeeOther)
}

func (a *App) adoptExistingAdminProfileToken(w http.ResponseWriter, r *http.Request, admin store.Admin) {
	rawToken := strings.TrimSpace(r.FormValue("existing_token"))
	valid := strings.HasPrefix(rawToken, "adm_") && len(rawToken) <= 4096
	var selected *store.AdminAPIToken
	tokens, err := a.Store.ListAdminAPITokensForAdmin(r.Context(), admin.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if valid {
		hash := service.HashToken(rawToken)
		for index := range tokens {
			if subtle.ConstantTimeCompare([]byte(tokens[index].TokenHash), []byte(hash)) == 1 {
				selected = &tokens[index]
			}
		}
	}
	if selected == nil || selected.Scope == "agent" || (selected.ExpiresAt != nil && !selected.ExpiresAt.After(time.Now())) {
		a.recordLoginFailureAndMaybeBlock(r, a.clientIP(r))
		a.recordAudit(r, audit.Entry{Event: "admin.profile_token_adoption_failed", Category: "authentication", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Result: "failure"})
		http.Error(w, "The token could not be verified or adopted.", http.StatusForbidden)
		return
	}
	if selected.Name != "profile" {
		if err := a.Store.AdoptAdminAPIToken(r.Context(), admin.ID, selected.ID); err != nil {
			a.internalError(w, r, err)
			return
		}
	}
	a.recordAudit(r, audit.Entry{Event: "admin.profile_token_adopted", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "admin_api_token", "name": "profile"}, Result: "success"})
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/"+admin.Username+"/profile?status=Profile+token+adopted", http.StatusSeeOther)
}

func (a *App) putAdminProfileTokenFlash(sessionHash, rawToken string) {
	if sessionHash == "" || rawToken == "" {
		return
	}
	now := time.Now()
	a.profileTokenFlashMu.Lock()
	defer a.profileTokenFlashMu.Unlock()
	for key, flash := range a.profileTokenFlashes {
		if !flash.expiresAt.After(now) {
			delete(a.profileTokenFlashes, key)
		}
	}
	const maximumFlashes = 512
	if len(a.profileTokenFlashes) >= maximumFlashes {
		var oldestKey string
		var oldest time.Time
		for key, flash := range a.profileTokenFlashes {
			if oldestKey == "" || flash.expiresAt.Before(oldest) {
				oldestKey, oldest = key, flash.expiresAt
			}
		}
		delete(a.profileTokenFlashes, oldestKey)
	}
	a.profileTokenFlashes[sessionHash] = adminProfileTokenFlash{token: rawToken, expiresAt: now.Add(2 * time.Minute)}
}

func (a *App) consumeAdminProfileTokenFlash(sessionHash string) (string, bool) {
	if sessionHash == "" {
		return "", false
	}
	now := time.Now()
	a.profileTokenFlashMu.Lock()
	defer a.profileTokenFlashMu.Unlock()
	for key, flash := range a.profileTokenFlashes {
		if !flash.expiresAt.After(now) {
			delete(a.profileTokenFlashes, key)
		}
	}
	flash, ok := a.profileTokenFlashes[sessionHash]
	delete(a.profileTokenFlashes, sessionHash)
	if !ok || !flash.expiresAt.After(now) {
		return "", false
	}
	return flash.token, true
}

func maskedAdminToken(token store.AdminAPIToken) map[string]any {
	masked := "adm_" + strings.Repeat("*", 12)
	return map[string]any{"id": token.ID, "name": token.Name, "token": masked, "scope": token.Scope, "expires_at": token.ExpiresAt, "created_at": token.CreatedAt}
}
