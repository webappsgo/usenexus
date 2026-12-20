package server

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	nameutil "github.com/webappsgo/usenexus/src/name"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) userLogoutAPI(w http.ResponseWriter, r *http.Request) {
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") || len(fields[1]) > 128 {
		writeBearerUnauthorized(w, r, "A valid Bearer token is required.")
		return
	}
	rawToken := fields[1]
	tokenHash := service.HashToken(rawToken)
	switch {
	case strings.HasPrefix(rawToken, userTokenPrefix):
		token, err := a.Store.UserAPITokenByHash(r.Context(), tokenHash, time.Now())
		if err != nil {
			writeBearerUnauthorized(w, r, "A valid Bearer token is required.")
			return
		}
		if err := a.Store.RevokeUserAPIToken(r.Context(), token.UserID, token.ID); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "user.logout", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "user", ID: token.UserID}, Target: map[string]any{"type": "api_token", "id": token.TokenPrefix}, Details: map[string]any{"method": "api"}, Result: "success"})
	case strings.HasPrefix(rawToken, "adm_"):
		token, err := a.Store.AdminAPITokenByHash(r.Context(), tokenHash, time.Now())
		if err != nil {
			writeBearerUnauthorized(w, r, "A valid Bearer token is required.")
			return
		}
		if err := a.Store.RevokeAdminAPIToken(r.Context(), token.ID); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "admin.logout", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: token.AdminID}, Target: map[string]any{"type": "api_token", "id": token.TokenPrefix}, Details: map[string]any{"method": "api"}, Result: "success"})
	default:
		writeBearerUnauthorized(w, r, "A valid Bearer token is required.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"logged_out": true}})
}

type userPasswordResetAPIInput struct {
	Token    string `json:"token"`
	Password string `json:"password" secret:"true"`
}

type userEmailVerificationAPIInput struct {
	Token string `json:"token"`
}

type userUsernameForgotAPIInput struct {
	Email string `json:"email"`
}

type userRegisterAPIInput struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password" secret:"true"`
}

type userPasswordForgotAPIInput struct {
	Identifier string `json:"identifier"`
	Email      string `json:"email"`
}

func (a *App) userPasswordForgotAPI(w http.ResponseWriter, r *http.Request) {
	if !a.userAuthEnabled() {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "The requested authentication operation was not found.")
		return
	}
	var input userPasswordForgotAPIInput
	if err := decodeUserAuthJSON(w, r, &input, 4096); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid password reset request.")
		return
	}
	identifier := strings.TrimSpace(input.Identifier)
	if identifier == "" {
		identifier = strings.TrimSpace(input.Email)
	}
	if identifier == "" || len(identifier) > 254 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid password reset request.")
		return
	}
	var user store.User
	var err error
	if strings.Contains(identifier, "@") {
		if validUserEmail(strings.ToLower(identifier)) {
			user, err = a.Store.UserByEmail(r.Context(), strings.ToLower(identifier))
		} else {
			err = sql.ErrNoRows
		}
	} else if validRegularUsername(nameutil.Normalize(identifier)) {
		user, err = a.Store.UserByUsername(r.Context(), nameutil.Normalize(identifier))
	} else {
		err = sql.ErrNoRows
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	if err == nil && user.Verified && !user.Suspended {
		a.sendPasswordResetEmail(r, user)
	}
	a.recordAudit(r, audit.Entry{Event: "user.password_reset_requested", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "anonymous"}, Result: "success"})
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]string{"message": "If the account exists and email is configured, password reset instructions were sent."}})
}

func (a *App) sendPasswordResetEmail(r *http.Request, user store.User) {
	if !a.emailConfigured() {
		return
	}
	link, absolute := a.BuildAbsoluteURL(r, "/server/auth/password/reset/")
	fqdn := a.requestFQDN(r)
	if !absolute || fqdn == "" {
		a.warnMissingPublicOrigin(r, "password reset email")
		return
	}
	raw, err := service.NewSecret(32)
	if err != nil {
		a.Logger.Warn("create password reset token failed")
		return
	}
	resetTTL, err := time.ParseDuration(a.configSnapshot().Users.PasswordResetTTL)
	if err != nil || resetTTL <= 0 {
		a.Logger.Error("password reset expiration is invalid")
		return
	}
	if err := a.Store.CreateUserPasswordReset(r.Context(), store.UserPasswordReset{TokenHash: service.HashToken(raw), UserID: user.ID, ExpiresAt: time.Now().Add(resetTTL)}); err != nil {
		a.Logger.Warn("create password reset record failed")
		return
	}
	link += raw
	appURL, _ := a.BuildAbsoluteURL(r, "/")
	message, err := (emailTemplates{directory: a.EmailTemplateDir, logger: a.Logger}).message("password_reset", link, user.Email, user.Username, "usenexus", appURL, fqdn, emailExpiryLabel(resetTTL.String()), a.clientIP(r))
	if err != nil {
		a.Logger.Warn("render password reset email failed")
		return
	}
	message.To = user.Email
	if err := a.sendEmail(r.Context(), message); err != nil {
		a.Logger.Warn("password reset email delivery failed")
	}
}

func (a *App) userRegisterAPI(w http.ResponseWriter, r *http.Request) {
	if !a.userAuthEnabled() || a.registrationMode() != "open" {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "The requested authentication operation was not found.")
		return
	}
	var input userRegisterAPIInput
	if err := decodeUserAuthJSON(w, r, &input, 8192); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid registration request.")
		return
	}
	input.Username = nameutil.Normalize(strings.TrimSpace(input.Username))
	input.Email = strings.ToLower(strings.TrimSpace(input.Email))
	if !validRegularUsername(input.Username) || !validUserEmail(input.Email) || len(input.Password) < 12 || len(input.Password) > 1024 {
		writeAPIError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Enter a valid username, email, and password of 12 to 1024 characters.")
		return
	}
	if _, err := a.Store.UserByUsername(r.Context(), input.Username); err == nil {
		writeAPIError(w, http.StatusConflict, "CONFLICT", "Unable to complete registration.")
		return
	} else if !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	if _, err := a.Store.UserByEmail(r.Context(), input.Email); err == nil {
		writeAPIError(w, http.StatusConflict, "CONFLICT", "Unable to complete registration.")
		return
	} else if !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	passwordHash, err := service.HashPassword(input.Password)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "VALIDATION_ERROR", "The password does not meet the configured policy.")
		return
	}
	verifyEmail := a.configSnapshot().Users.RequireEmailVerification && a.emailConfigured()
	if verifyEmail {
		if _, ok := a.BuildAbsoluteURL(r, "/"); !ok {
			a.warnMissingPublicOrigin(r, "registration verification email")
			writeAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Registration verification is temporarily unavailable.")
			return
		}
	}
	user := store.User{Username: input.Username, Email: input.Email, DisplayName: input.Username, PasswordHash: passwordHash, Verified: !verifyEmail, Timezone: "UTC", Role: "user"}
	if err := a.Store.CreateUser(r.Context(), user); err != nil {
		writeAPIError(w, http.StatusConflict, "CONFLICT", "Unable to complete registration.")
		return
	}
	user, err = a.Store.UserByUsername(r.Context(), input.Username)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	status := "active"
	if verifyEmail {
		status = "pending_verification"
		if err := a.sendUserVerificationEmail(r, user); err != nil {
			a.Logger.Warn("registration verification email delivery failed")
		}
	}
	a.recordAudit(r, audit.Entry{Event: "user.registered", Category: "users", Severity: "info", Actor: audit.Actor{Type: "anonymous"}, Target: map[string]any{"type": "user", "id": user.ID}, Result: "success", Details: map[string]any{"registration_method": "api"}})
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]string{"id": user.ID, "username": user.Username, "email": maskModerationEmail(user.Email), "status": status}})
}

func (a *App) sendUserVerificationEmail(r *http.Request, user store.User) error {
	raw, err := service.NewSecret(32)
	if err != nil {
		return err
	}
	fqdn := a.requestFQDN(r)
	link, absolute := a.BuildAbsoluteURL(r, "/server/auth/verify/"+raw)
	if !absolute || fqdn == "" {
		return errors.New("public verification origin is unavailable")
	}
	if err := a.Store.CreateUserEmailVerification(r.Context(), store.UserEmailVerification{TokenHash: service.HashToken(raw), UserID: user.ID, Email: user.Email, EmailType: "account", ExpiresAt: time.Now().Add(a.emailVerificationTTL())}); err != nil {
		return err
	}
	appURL, _ := a.BuildAbsoluteURL(r, "/")
	message, err := (emailTemplates{directory: a.EmailTemplateDir, logger: a.Logger}).message("email_verify", link, user.Email, user.Username, "usenexus", appURL, fqdn, emailExpiryLabel(a.configSnapshot().Users.Registration.EmailVerifyTTL), a.clientIP(r))
	if err != nil {
		return err
	}
	message.To = user.Email
	return a.sendEmail(r.Context(), message)
}

type userActivationAPIInput struct {
	Password string `json:"password" secret:"true"`
}

func (a *App) userActivationAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	if !a.userAuthEnabled() {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "The requested authentication operation was not found.")
		return
	}
	token := chi.URLParam(r, "token")
	if token == "" || len(token) > 128 {
		writeAPIError(w, http.StatusNotFound, "INVALID_ACTIVATION", "The activation token is invalid or expired.")
		return
	}
	if r.Method == http.MethodGet {
		valid, err := a.Store.UserActivationValid(r.Context(), token, time.Now().UTC())
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if !valid {
			writeAPIError(w, http.StatusNotFound, "INVALID_ACTIVATION", "The activation token is invalid or expired.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"valid": true}})
		return
	}
	var input userActivationAPIInput
	if err := decodeUserAuthJSON(w, r, &input, 4096); err != nil || len(input.Password) < 12 || len(input.Password) > 1024 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid account activation request.")
		return
	}
	passwordHash, err := service.HashPassword(input.Password)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid account activation request.")
		return
	}
	if err := a.Store.ActivateUserWithToken(r.Context(), token, passwordHash, time.Now().UTC()); errors.Is(err, store.ErrInvalidUserActivation) {
		writeAPIError(w, http.StatusNotFound, "INVALID_ACTIVATION", "The activation token is invalid or expired.")
		return
	} else if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"activated": true}})
}

func (a *App) userInviteAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	if !a.userAuthEnabled() {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "The requested authentication operation was not found.")
		return
	}
	token := chi.URLParam(r, "token")
	if token == "" || len(token) > 256 {
		writeAPIError(w, http.StatusNotFound, "INVALID_INVITE", "The invitation is invalid or unavailable.")
		return
	}
	if r.Method == http.MethodGet {
		invite, err := a.Store.UserInviteByTokenHash(r.Context(), service.HashToken(token), time.Now().UTC())
		if err != nil {
			writeAPIError(w, http.StatusNotFound, "INVALID_INVITE", "The invitation is invalid or unavailable.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"valid": true, "username": invite.Username, "expires_at": invite.ExpiresAt}})
		return
	}
	var input struct {
		Email    string `json:"email"`
		Password string `json:"password" secret:"true"`
	}
	if err := decodeUserAuthJSON(w, r, &input, 8192); err != nil || !validUserEmail(strings.ToLower(strings.TrimSpace(input.Email))) || len(input.Password) < 12 || len(input.Password) > 1024 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid account activation details.")
		return
	}
	passwordHash, err := service.HashPassword(input.Password)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid account activation details.")
		return
	}
	verifyEmail := a.configSnapshot().Users.RequireEmailVerification && a.emailConfigured()
	user, err := a.Store.CompleteUserInvite(r.Context(), service.HashToken(token), strings.ToLower(strings.TrimSpace(input.Email)), passwordHash, !verifyEmail, time.Now().UTC())
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrUserInviteEmailUnavailable) {
		writeAPIError(w, http.StatusNotFound, "INVALID_INVITE", "The invitation is invalid or unavailable.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	status := "active"
	if verifyEmail {
		status = "pending_verification"
		if err := a.sendUserVerificationEmail(r, user); err != nil {
			a.Logger.Warn("invited user verification email delivery failed")
		}
	}
	a.recordAudit(r, audit.Entry{Event: "user.registered", Category: "users", Severity: "info", Actor: audit.Actor{Type: "anonymous"}, Target: map[string]any{"type": "user", "id": user.ID}, Result: "success", Details: map[string]any{"registration_method": "api_invite"}})
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]string{"id": user.ID, "username": user.Username, "email": maskModerationEmail(user.Email), "status": status}})
}

func (a *App) userUsernameForgotAPI(w http.ResponseWriter, r *http.Request) {
	if !a.userAuthEnabled() {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "The requested authentication operation was not found.")
		return
	}
	var input userUsernameForgotAPIInput
	if err := decodeUserAuthJSON(w, r, &input, 4096); err != nil || !validUserEmail(strings.ToLower(strings.TrimSpace(input.Email))) {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid username reminder request.")
		return
	}
	a.sendUsernameReminder(r, strings.ToLower(strings.TrimSpace(input.Email)))
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]string{"message": "If a verified account matches this email, a username reminder will be sent."}})
}

func (a *App) sendUsernameReminder(r *http.Request, email string) {
	if !a.emailConfigured() {
		return
	}
	user, err := a.Store.UserByEmail(r.Context(), email)
	if err != nil || !user.Verified || user.Suspended {
		return
	}
	message := service.EmailMessage{To: user.Email, Subject: "Your usenexus username", Text: "Your usenexus username is: " + user.Username + "\n"}
	if err := a.sendEmail(r.Context(), message); err != nil {
		a.Logger.Warn("username reminder email delivery failed")
	}
}

func (a *App) userEmailVerificationAPI(w http.ResponseWriter, r *http.Request) {
	if !a.userAuthEnabled() {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "The requested authentication operation was not found.")
		return
	}
	var input userEmailVerificationAPIInput
	if err := decodeUserAuthJSON(w, r, &input, 4096); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid email verification request.")
		return
	}
	input.Token = strings.TrimSpace(input.Token)
	if input.Token == "" || len(input.Token) > 256 {
		writeAPIError(w, http.StatusBadRequest, "INVALID_VERIFICATION_TOKEN", "The verification token is invalid or expired.")
		return
	}
	if _, err := a.Store.VerifyUserEmail(r.Context(), service.HashToken(input.Token), time.Now()); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusBadRequest, "INVALID_VERIFICATION_TOKEN", "The verification token is invalid or expired.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.email_verified", Category: "users", Severity: "info", Actor: audit.Actor{Type: "anonymous"}, Result: "success", Details: map[string]any{"method": "api"}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"verified": true}})
}

func (a *App) userPasswordResetAPI(w http.ResponseWriter, r *http.Request) {
	if !a.userAuthEnabled() {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "The requested authentication operation was not found.")
		return
	}
	var input userPasswordResetAPIInput
	if err := decodeUserAuthJSON(w, r, &input, 8192); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid password reset request.")
		return
	}
	input.Token = strings.TrimSpace(input.Token)
	if input.Token == "" || len(input.Token) > 256 || len(input.Password) > 1024 {
		writeAPIError(w, http.StatusUnprocessableEntity, "INVALID_RESET", "The reset token is invalid or expired, or the password does not meet the requirements.")
		return
	}
	tokenHash := service.HashToken(input.Token)
	var userID string
	err := a.Store.Read(r.Context(), store.UsersOwner, func(ctx context.Context, database store.ReadOnlyDatabase) error {
		return database.QueryRowContext(ctx, a.Store.Bind(`SELECT user_id FROM user_password_resets WHERE token_hash = ? AND expires_at > ? AND used_at IS NULL`), tokenHash, time.Now().UTC()).Scan(&userID)
	})
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "INVALID_RESET", "The reset token is invalid or expired.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	user, err := a.Store.UserByID(r.Context(), userID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if err := a.validatePasswordCandidate(r.Context(), "user", userID, user.PasswordHash, input.Password); err != nil {
		if !isPasswordChangeValidationError(err) {
			a.internalError(w, r, err)
			return
		}
		writeAPIError(w, http.StatusUnprocessableEntity, "INVALID_PASSWORD", passwordChangeErrorMessage(err))
		return
	}
	passwordHash, err := service.HashPassword(input.Password)
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "INVALID_PASSWORD", "The password could not be accepted.")
		return
	}
	now := time.Now().UTC()
	if err := a.Store.CompleteUserPasswordResetWithHistory(r.Context(), tokenHash, user.PasswordHash, passwordHash, a.configSnapshot().Server.Security.Password.HistoryCount, now); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "INVALID_RESET", "The reset token is invalid or expired.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.password_reset_completed", Category: "users", Severity: "info", Actor: audit.Actor{Type: "user", ID: userID}, Result: "success", Details: map[string]any{"method": "api"}})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"password_changed": true}})
}

func decodeUserAuthJSON(w http.ResponseWriter, r *http.Request, target any, limit int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	decoder := newRequestJSONDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("request contains multiple JSON values")
		}
		return err
	}
	return normalizeRequestModel(target)
}
