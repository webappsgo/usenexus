package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type setupProgress struct {
	Step          int    `json:"step"`
	AdminID       string `json:"admin_id,omitempty"`
	AdminUsername string `json:"admin_username,omitempty"`
	SetupTokenID  int64  `json:"setup_token_id,omitempty"`
	TokenAck      bool   `json:"token_ack,omitempty"`
	TOTPRequired  bool   `json:"totp_required,omitempty"`
	TOTPActive    bool   `json:"totp_active,omitempty"`
	Completed     bool   `json:"completed,omitempty"`
}

type setupStepResponse struct {
	Step          int    `json:"step"`
	AdminUsername string `json:"admin_username,omitempty"`
	APIToken      string `json:"token,omitempty"`
	TOTPRequired  bool   `json:"totp_required,omitempty"`
	TOTPActive    bool   `json:"totp_active,omitempty"`
}

type setupStepInput struct {
	Username              string `json:"username"`
	Email                 string `json:"email"`
	Password              string `json:"password" secret:"true"`
	PasswordConfirm       string `json:"confirm_password" secret:"true"`
	LegacyPasswordConfirm string `json:"password_confirm,omitempty" secret:"true"`
	AppName               string `json:"app_name"`
	FQDN                  string `json:"fqdn"`
	Mode                  string `json:"mode"`
	Timezone              string `json:"timezone"`
	BackupPassword        string `json:"backup_password" secret:"true"`
	BackupPasswordConfirm string `json:"backup_password_confirm" secret:"true"`
	EnableTOTP            bool   `json:"two_factor"`
	LegacyEnableTOTP      bool   `json:"enable_totp,omitempty"`
	SSLEnabled            bool   `json:"ssl_enabled"`
	SSLCert               string `json:"ssl_cert"`
	SSLKey                string `json:"ssl_key"`
	LetsEncrypt           bool   `json:"lets_encrypt"`
	LetsEncryptEmail      string `json:"lets_encrypt_email"`
	Challenge             string `json:"challenge"`
	UsersEnabled          bool   `json:"users_enabled"`
}

type setupInternalError struct {
	err error
}

func (e setupInternalError) Error() string {
	return e.err.Error()
}

func (e setupInternalError) Unwrap() error {
	return e.err
}

func (a *App) setupAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	if !a.validSetupBearer(r) {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A valid setup Bearer token is required.")
		return
	}
	a.setupMu.Lock()
	defer a.setupMu.Unlock()
	scope := a.currentSetupTokenScope()
	progress, err := a.loadSetupProgress(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if r.Method == http.MethodGet {
		if scope == "restore" {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"verification_required": true, "scope": "restore"}})
			return
		}
		if scope == "credentials" {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_required": true, "scope": "credentials"}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": setupProgressResponse(progress)})
		return
	}
	if strings.HasSuffix(r.URL.Path, "/setup/verify") {
		if scope == "restore" {
			if err := a.finishSetupRestoreVerification(r); err != nil {
				a.internalError(w, r, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"verified": true, "scope": "restore"}})
			return
		}
		if scope == "credentials" {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_required": true, "scope": "credentials"}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": setupProgressResponse(progress)})
		return
	}
	if strings.HasSuffix(r.URL.Path, "/setup/recovery") {
		if scope != "credentials" {
			writeAPIError(w, http.StatusConflict, "SETUP_STEP_ORDER", "Credential recovery is not pending.")
			return
		}
		var input struct {
			Password string `json:"password" secret:"true"`
		}
		if err := decodeAdminSecurityJSON(w, r, &input); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid credential recovery request.")
			return
		}
		token, _, err := a.recoverPrimaryAdminCredentials(r, input.Password)
		if err != nil {
			status := http.StatusUnprocessableEntity
			if !isPasswordChangeValidationError(err) {
				status = http.StatusInternalServerError
			}
			writeAPIError(w, status, "SETUP_RECOVERY_FAILED", passwordChangeErrorMessage(err))
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"token": token}})
		return
	}
	if strings.HasSuffix(r.URL.Path, "/setup/totp/setup") {
		a.setupTOTPStartAPI(w, r, progress)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/setup/totp/verify") {
		a.setupTOTPVerifyAPI(w, r, progress)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/setup/totp/recovery-keys/ack") {
		a.setupTOTPAckAPI(w, r, &progress)
		return
	}
	step := ""
	switch {
	case strings.HasSuffix(r.URL.Path, "/setup/account"):
		step = "account"
	case strings.HasSuffix(r.URL.Path, "/setup/token"):
		step = "token"
	case strings.HasSuffix(r.URL.Path, "/setup/config"):
		step = "config"
	case strings.HasSuffix(r.URL.Path, "/setup/security"):
		step = "security"
	case strings.HasSuffix(r.URL.Path, "/setup/services"):
		step = "services"
	case strings.HasSuffix(r.URL.Path, "/setup/complete"):
		step = "complete"
	}
	if step == "" {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Setup operation was not found.")
		return
	}
	var input setupStepInput
	if step != "complete" || r.ContentLength != 0 {
		if err := decodeAdminSecurityJSON(w, r, &input); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid setup request.")
			return
		}
	}
	response, status, err := a.applySetupStep(r.Context(), progress, step, input)
	if err != nil {
		writeAPIError(w, status, "SETUP_STEP_FAILED", setupStepErrorMessage(status, err))
		return
	}
	if step == "account" {
		updated, err := a.loadSetupProgress(r.Context())
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		admin, err := a.Store.AdminByID(r.Context(), updated.AdminID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "admin.created", Category: "users", Severity: "info", Actor: audit.Actor{Type: "anonymous"}, Target: map[string]any{"type": "admin", "id": admin.ID}, Details: map[string]any{"created_by": "initial_setup", "username": admin.Username}, Result: "success"})
	}
	if step == "complete" {
		if err := a.finishSetup(r.Context(), &progress); err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"completed": true}})
		return
	}
	if step == "token" {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{"ok": true, "data": response})
}

func (a *App) applySetupStep(ctx context.Context, progress setupProgress, step string, request setupStepInput) (setupStepResponse, int, error) {
	if progress.Completed || a.currentSetupTokenHash() == "" {
		return setupStepResponse{}, http.StatusGone, errors.New("setup has already been completed")
	}
	if a.ConfigPath == "" && step != "account" && step != "token" && step != "complete" {
		return setupStepResponse{}, http.StatusInternalServerError, errors.New("server configuration path is unavailable")
	}
	response := setupStepResponse{Step: progress.Step, AdminUsername: progress.AdminUsername, TOTPRequired: progress.TOTPRequired, TOTPActive: progress.TOTPActive}
	switch step {
	case "account":
		if progress.Step != 1 {
			return response, http.StatusConflict, errors.New("administrator account is not the current setup step")
		}
		username := strings.ToLower(strings.TrimSpace(request.Username))
		if username == "" {
			username = "steward"
		}
		password := request.Password
		if request.PasswordConfirm == "" {
			request.PasswordConfirm = request.LegacyPasswordConfirm
		}
		if password == "" || request.PasswordConfirm == "" {
			return response, http.StatusUnprocessableEntity, errors.New("enter and confirm an administrator password")
		}
		if password != request.PasswordConfirm {
			return response, http.StatusUnprocessableEntity, errors.New("password confirmation does not match")
		}
		if !validUsername(username) || !validEmail(strings.TrimSpace(request.Email)) {
			return response, http.StatusUnprocessableEntity, errors.New("enter a valid non-reserved username and email address")
		}
		passwordHash, err := service.HashPassword(password)
		if err != nil {
			if errors.Is(err, service.ErrPasswordSurroundingWhitespace) {
				return response, http.StatusUnprocessableEntity, err
			}
			return response, http.StatusInternalServerError, err
		}
		if err := a.Store.CreatePrimaryAdmin(ctx, store.Admin{Username: username, Email: strings.TrimSpace(request.Email), PasswordHash: passwordHash}); err != nil {
			return response, http.StatusConflict, errors.New("administrator account could not be created")
		}
		created, err := a.Store.AdminByUsername(ctx, username)
		if err != nil {
			return response, http.StatusInternalServerError, err
		}
		progress.Step, progress.AdminID, progress.AdminUsername = 2, created.ID, username
		if err := a.saveSetupProgress(ctx, progress); err != nil {
			return response, http.StatusInternalServerError, err
		}
		response.Step, response.AdminUsername = progress.Step, username
	case "token":
		invalidStep := progress.Step != 2 && (progress.Step != 3 || progress.TokenAck)
		if invalidStep || progress.AdminID == "" {
			return response, http.StatusConflict, errors.New("API token creation is not the current setup step")
		}
		name := "Initial setup token"
		oldTokens, err := a.Store.ListAdminAPITokensForAdmin(ctx, progress.AdminID)
		if err != nil {
			return response, http.StatusInternalServerError, errors.New("administrator API token could not be rotated")
		}
		for _, oldToken := range oldTokens {
			if oldToken.Name == name {
				if err := a.Store.RevokeAdminAPIToken(ctx, oldToken.ID); err != nil {
					return response, http.StatusInternalServerError, errors.New("administrator API token could not be rotated")
				}
			}
		}
		raw, err := service.NewSecret(32)
		if err != nil {
			return response, http.StatusInternalServerError, err
		}
		raw = "adm_" + raw
		tokenID, err := a.Store.CreateAdminAPITokenWithID(ctx, store.AdminAPIToken{AdminID: progress.AdminID, Name: name, TokenHash: service.HashToken(raw), TokenPrefix: raw[:8], TokenLast4: raw[len(raw)-4:], Scope: "global"})
		if err != nil {
			return response, http.StatusInternalServerError, errors.New("administrator API token could not be created")
		}
		progress.Step, progress.SetupTokenID, progress.TokenAck = 3, tokenID, false
		if err := a.saveSetupProgress(ctx, progress); err != nil {
			return response, http.StatusInternalServerError, err
		}
		response.Step, response.APIToken = progress.Step, raw
	case "config":
		if progress.Step < 3 || progress.Step > 6 {
			return response, http.StatusConflict, errors.New("server configuration is not the current setup step")
		}
		appName, mode := strings.TrimSpace(request.AppName), strings.TrimSpace(request.Mode)
		if len(appName) < 1 || len(appName) > 100 || (mode != "production" && mode != "development") {
			return response, http.StatusUnprocessableEntity, errors.New("app name or server mode is invalid")
		}
		cfg := a.configSnapshot()
		branding := cfg.Server.Branding
		branding.Title = appName
		if err := config.ValidateBrandingSettings(branding, cfg.Server.SEO, cfg.Web.UI); err != nil {
			return response, http.StatusUnprocessableEntity, err
		}
		if err := config.SaveBrandingSettings(a.ConfigPath, branding, cfg.Server.SEO, cfg.Web.UI); err != nil {
			return response, http.StatusInternalServerError, err
		}
		settings := config.ServerSettingsFromConfig(cfg.Server)
		settings.Mode, settings.FQDN = mode, strings.TrimSpace(request.FQDN)
		if err := config.ValidateServerAdminSettings(settings); err != nil {
			return response, http.StatusUnprocessableEntity, err
		}
		if err := config.SaveServerAdminSettings(a.ConfigPath, settings); err != nil {
			return response, http.StatusInternalServerError, err
		}
		if _, err := time.LoadLocation(strings.TrimSpace(request.Timezone)); err != nil {
			return response, http.StatusUnprocessableEntity, errors.New("timezone is not recognized")
		}
		if err := config.SaveSetupTimezone(a.ConfigPath, request.Timezone); err != nil {
			return response, http.StatusInternalServerError, err
		}
		if progress.Step < 4 {
			progress.Step = 4
		}
		progress.TokenAck = true
		if err := a.saveSetupProgress(ctx, progress); err != nil {
			return response, http.StatusInternalServerError, err
		}
		if _, err := a.reloadConfiguration(ctx, a.ConfigPath); err != nil {
			return response, http.StatusInternalServerError, err
		}
		response.Step = progress.Step
	case "security":
		if progress.Step < 4 || progress.Step > 6 {
			return response, http.StatusConflict, errors.New("security settings are not the current setup step")
		}
		if request.BackupPassword != request.BackupPasswordConfirm || len(request.BackupPassword) > 4096 {
			return response, http.StatusUnprocessableEntity, errors.New("backup encryption passwords do not match or exceed the allowed length")
		}
		if request.BackupPassword != "" {
			if err := config.SaveBackupPassword(a.ConfigPath, request.BackupPassword); err != nil {
				return response, http.StatusInternalServerError, err
			}
		}
		enableTOTP := request.EnableTOTP || request.LegacyEnableTOTP
		progress.TOTPRequired = enableTOTP
		if !enableTOTP {
			if progress.Step < 5 {
				progress.Step = 5
			}
			a.loginMu.Lock()
			delete(a.totpPending, "setup:"+progress.AdminID)
			a.loginMu.Unlock()
		}
		if err := a.saveSetupProgress(ctx, progress); err != nil {
			return response, http.StatusInternalServerError, err
		}
		response.Step, response.TOTPRequired = progress.Step, progress.TOTPRequired
	case "services":
		if progress.Step < 5 || progress.Step > 6 {
			return response, http.StatusConflict, errors.New("optional services are not the current setup step")
		}
		ssl := a.configSnapshot().Server.SSL
		ssl.Enabled = request.SSLEnabled
		ssl.Cert, ssl.Key = strings.TrimSpace(request.SSLCert), strings.TrimSpace(request.SSLKey)
		ssl.LetsEncrypt.Enabled = request.LetsEncrypt
		if request.LetsEncryptEmail != "" {
			ssl.LetsEncrypt.Email = strings.TrimSpace(request.LetsEncryptEmail)
		}
		if request.Challenge != "" {
			ssl.LetsEncrypt.Challenge = strings.TrimSpace(request.Challenge)
		}
		if err := config.ValidateSSLSettings(ssl); err != nil {
			return response, http.StatusUnprocessableEntity, err
		}
		if err := config.SaveSSLSettings(a.ConfigPath, ssl); err != nil {
			return response, http.StatusInternalServerError, err
		}
		if err := config.SaveSetupUsersEnabled(a.ConfigPath, request.UsersEnabled); err != nil {
			return response, http.StatusInternalServerError, err
		}
		progress.Step = 6
		if err := a.saveSetupProgress(ctx, progress); err != nil {
			return response, http.StatusInternalServerError, err
		}
		if _, err := a.reloadConfiguration(ctx, a.ConfigPath); err != nil {
			return response, http.StatusInternalServerError, err
		}
		response.Step = progress.Step
	case "complete":
		if progress.Step != 6 || progress.AdminID == "" {
			return response, http.StatusConflict, errors.New("setup cannot be completed before all steps finish")
		}
		return response, http.StatusOK, nil
	default:
		return response, http.StatusNotFound, errors.New("setup operation was not found")
	}
	response.AdminUsername = progress.AdminUsername
	response.TOTPRequired, response.TOTPActive = progress.TOTPRequired, progress.TOTPActive
	return response, http.StatusOK, nil
}

func setupProgressResponse(progress setupProgress) map[string]any {
	names := []string{"account", "token", "config", "security", "services", "complete"}
	steps := make([]map[string]string, 0, len(names))
	for index, name := range names {
		done := progress.Completed || index+1 < progress.Step
		if name == "token" {
			done = progress.TokenAck || progress.Completed
		}
		status := "pending"
		if done {
			status = "done"
		}
		steps = append(steps, map[string]string{"name": name, "status": status})
	}
	return map[string]any{"verified": true, "step": progress.Step, "completed": progress.Completed, "steps": steps}
}

func setupStepErrorMessage(status int, err error) string {
	if status >= http.StatusInternalServerError {
		return "The setup step could not be completed."
	}
	return err.Error()
}

func (a *App) loadSetupProgress(ctx context.Context) (setupProgress, error) {
	secret, err := a.Store.AppSecret(ctx, "setup_wizard_state")
	if errors.Is(err, sql.ErrNoRows) {
		return setupProgress{Step: 1}, nil
	}
	if err != nil {
		return setupProgress{}, err
	}
	var progress setupProgress
	if err := json.Unmarshal([]byte(secret.Value), &progress); err != nil || progress.Step < 1 || progress.Step > 6 {
		return setupProgress{}, errors.New("stored setup state is invalid")
	}
	return progress, nil
}

func (a *App) saveSetupProgress(ctx context.Context, progress setupProgress) error {
	data, err := json.Marshal(progress)
	if err != nil {
		return err
	}
	return a.Store.SetAppSecret(ctx, store.AppSecret{Name: "setup_wizard_state", Value: string(data), Version: 1})
}

func (a *App) finishSetup(ctx context.Context, progress *setupProgress) error {
	tokenDigest := a.currentSetupTokenHash()
	if a.SetupTokenPath != "" {
		if err := removeSetupDigest(a.SetupTokenPath); err != nil {
			return fmt.Errorf("invalidate pending setup token: %w", err)
		}
	}
	progress.Completed = true
	if err := a.saveSetupProgress(ctx, *progress); err != nil {
		progress.Completed = false
		if a.SetupTokenPath != "" {
			if restoreErr := os.WriteFile(a.SetupTokenPath, []byte(tokenDigest), 0600); restoreErr != nil {
				return errors.Join(err, fmt.Errorf("restore pending setup token digest: %w", restoreErr))
			}
		}
		return err
	}
	a.setSetupTokenHash("")
	if a.Logger != nil {
		a.Logger.Info("setup completed")
	}
	return nil
}

func removeSetupDigest(path string) error {
	return config.RemoveSetupTokenFile(path)
}

func (a *App) startSetupTOTP(progress setupProgress) (string, string, time.Time, error) {
	if progress.Step != 4 || !progress.TOTPRequired || progress.AdminID == "" {
		return "", "", time.Time{}, errors.New("TOTP enrollment is not available at this setup step")
	}
	secret, err := service.NewTOTPSecret()
	if err != nil {
		return "", "", time.Time{}, err
	}
	expires := time.Now().Add(15 * time.Minute)
	a.loginMu.Lock()
	a.totpPending["setup:"+progress.AdminID] = pendingTOTP{Secret: secret, ExpiresAt: expires}
	a.loginMu.Unlock()
	uri := fmt.Sprintf("otpauth://totp/usenexus:%s?secret=%s&issuer=usenexus&digits=6&period=30", progress.AdminUsername, secret)
	qr, err := qrcode.Encode(uri, qrcode.Medium, 256)
	if err != nil {
		a.loginMu.Lock()
		delete(a.totpPending, "setup:"+progress.AdminID)
		a.loginMu.Unlock()
		return "", "", time.Time{}, err
	}
	return secret, base64.StdEncoding.EncodeToString(qr), expires, nil
}

func (a *App) setupTOTPStartAPI(w http.ResponseWriter, r *http.Request, progress setupProgress) {
	secret, qrPayload, expires, err := a.startSetupTOTP(progress)
	if err != nil {
		if progress.Step != 4 || !progress.TOTPRequired || progress.AdminID == "" {
			writeAPIError(w, http.StatusConflict, "SETUP_ORDER", err.Error())
			return
		}
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"secret": secret, "qr_payload": qrPayload, "expires_at": expires.UTC()}})
}

func (a *App) setupTOTPVerifyAPI(w http.ResponseWriter, r *http.Request, progress setupProgress) {
	var request struct {
		Code string `json:"code"`
	}
	if err := decodeAdminSecurityJSON(w, r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid authenticator verification request.")
		return
	}
	keys, acknowledgementID, err := a.verifySetupTOTP(progress, request.Code)
	if err != nil {
		var internal setupInternalError
		if errors.As(err, &internal) {
			a.internalError(w, r, err)
			return
		}
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_keys": keys, "acknowledgement_id": acknowledgementID, "status": "pending_ack"}})
}

func (a *App) verifySetupTOTP(progress setupProgress, code string) ([]string, string, error) {
	key := "setup:" + progress.AdminID
	a.loginMu.Lock()
	pending, exists := a.totpPending[key]
	if !exists || !pending.ExpiresAt.After(time.Now()) || pending.Secret == "" || pending.Encrypted != nil || pending.AcknowledgementIDHash != "" || progress.Step != 4 || !progress.TOTPRequired || !service.VerifyTOTP(pending.Secret, code, time.Now()) {
		a.loginMu.Unlock()
		return nil, "", errors.New("authenticator code is invalid or enrollment expired")
	}
	a.loginMu.Unlock()
	encrypted, err := service.EncryptSecret(a.installationSecret(), []byte(pending.Secret))
	if err != nil {
		return nil, "", setupInternalError{err: err}
	}
	keys, _, err := newRecoveryKeys()
	if err != nil {
		return nil, "", setupInternalError{err: err}
	}
	acknowledgementID, err := service.NewSecret(32)
	if err != nil {
		return nil, "", setupInternalError{err: err}
	}
	pending.Encrypted = encrypted
	pending.RecoveryKeys = keys
	pending.AcknowledgementIDHash = service.HashToken(acknowledgementID)
	pending.ExpiresAt = time.Now().Add(15 * time.Minute)
	a.loginMu.Lock()
	if current, ok := a.totpPending[key]; !ok || current.Secret != pending.Secret || current.Encrypted != nil {
		a.loginMu.Unlock()
		return nil, "", errors.New("authenticator enrollment changed; start again")
	}
	a.totpPending[key] = pending
	a.loginMu.Unlock()
	return keys, acknowledgementID, nil
}

func (a *App) setupTOTPAckAPI(w http.ResponseWriter, r *http.Request, progress *setupProgress) {
	var request struct {
		AcknowledgementID string `json:"acknowledgement_id"`
		Acknowledged      bool   `json:"acknowledged"`
	}
	if err := decodeAdminSecurityJSON(w, r, &request); err != nil || !request.Acknowledged {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Recovery keys must be acknowledged.")
		return
	}
	if err := a.ackSetupTOTP(r.Context(), progress, request.AcknowledgementID); err != nil {
		var internal setupInternalError
		if errors.As(err, &internal) {
			a.internalError(w, r, err)
			return
		}
		writeAPIError(w, http.StatusConflict, "ACKNOWLEDGEMENT_FAILED", err.Error())
		return
	}
	a.recordAudit(r, audit.Entry{Event: "admin.mfa_enabled", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: progress.AdminID}, Details: map[string]any{"method": "totp"}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"totp_active": true, "step": progress.Step}})
}

func (a *App) ackSetupTOTP(ctx context.Context, progress *setupProgress, acknowledgementID string) error {
	key := "setup:" + progress.AdminID
	a.loginMu.Lock()
	pending, exists := a.totpPending[key]
	if !exists || !pending.ExpiresAt.After(time.Now()) || len(pending.RecoveryKeys) != 10 || len(pending.Encrypted) == 0 || pending.AcknowledgementIDHash == "" || acknowledgementID == "" || subtle.ConstantTimeCompare([]byte(pending.AcknowledgementIDHash), []byte(service.HashToken(acknowledgementID))) != 1 || progress.Step != 4 || !progress.TOTPRequired {
		a.loginMu.Unlock()
		return errors.New("recovery key acknowledgment is invalid or expired")
	}
	a.loginMu.Unlock()
	_, hashes, err := newRecoveryKeysFrom(pending.RecoveryKeys)
	if err != nil {
		return err
	}
	if err := a.Store.EnableAdminTOTP(ctx, progress.AdminID, pending.Encrypted, hashes); err != nil {
		return setupInternalError{err: err}
	}
	progress.TOTPActive = true
	progress.Step = 5
	if err := a.saveSetupProgress(ctx, *progress); err != nil {
		progress.TOTPActive = false
		progress.Step = 4
		return setupInternalError{err: err}
	}
	a.loginMu.Lock()
	delete(a.totpPending, key)
	a.loginMu.Unlock()
	return nil
}

func newRecoveryKeysFrom(keys []string) ([]string, []string, error) {
	if len(keys) != 10 {
		return nil, nil, errors.New("expected ten recovery keys")
	}
	hashes := make([]string, len(keys))
	for i, key := range keys {
		hashes[i] = service.HashToken(strings.ToUpper(key))
	}
	return keys, hashes, nil
}

func (a *App) validSetupCredential(token string) bool {
	if token == "" || len(token) != 32 {
		return false
	}
	tokenHash := a.currentSetupTokenHash()
	if tokenHash == "" {
		return false
	}
	if _, err := hex.DecodeString(token); err != nil {
		return false
	}
	digest := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(digest[:])), []byte(tokenHash)) == 1
}

func (a *App) currentSetupTokenHash() string {
	if a.SetupTokenPath != "" {
		hash, _, err := config.ReadSetupTokenFile(a.SetupTokenPath)
		if err != nil {
			a.setSetupTokenHash("")
			return ""
		}
		a.setSetupTokenHash(hash)
	}
	a.setupTokenMu.RLock()
	defer a.setupTokenMu.RUnlock()
	return a.SetupToken
}

func (a *App) currentSetupTokenScope() string {
	if a.SetupTokenPath == "" {
		return ""
	}
	_, scope, err := config.ReadSetupTokenFile(a.SetupTokenPath)
	if err != nil {
		return ""
	}
	return scope
}

func (a *App) adminRecoveryPending(ctx context.Context, adminID string) bool {
	if adminID == "" || a.currentSetupTokenScope() == "" || a.currentSetupTokenHash() == "" {
		return false
	}
	primary, err := a.Store.PrimaryAdmin(ctx)
	return err != nil || primary.ID == adminID
}

func (a *App) setSetupTokenHash(hash string) {
	a.setupTokenMu.Lock()
	defer a.setupTokenMu.Unlock()
	a.SetupToken = hash
}

func (a *App) validSetupBearer(r *http.Request) bool {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return false
	}
	return a.validSetupCredential(strings.TrimSpace(strings.TrimPrefix(header, "Bearer ")))
}

func (a *App) finishSetupRestoreVerification(r *http.Request) error {
	ctx := r.Context()
	if a.currentSetupTokenScope() != "restore" || a.currentSetupTokenHash() == "" {
		return errors.New("restore verification is not pending")
	}
	admin, err := a.Store.PrimaryAdmin(ctx)
	if err != nil {
		return fmt.Errorf("load primary administrator for restore verification: %w", err)
	}
	if a.SetupTokenPath != "" {
		if err := removeSetupDigest(a.SetupTokenPath); err != nil {
			return fmt.Errorf("complete restore verification: %w", err)
		}
	}
	a.setSetupTokenHash("")
	a.recordAudit(r, audit.Entry{Event: "admin.restore_verified", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "admin", "id": admin.ID}, Result: "success"})
	return nil
}

func (a *App) recoverPrimaryAdminCredentials(r *http.Request, password string) (string, store.Admin, error) {
	ctx := r.Context()
	setupTokenHash := a.currentSetupTokenHash()
	if a.currentSetupTokenScope() != "credentials" || setupTokenHash == "" {
		return "", store.Admin{}, errors.New("credential recovery is not pending")
	}
	admin, err := a.Store.PrimaryAdmin(ctx)
	if err != nil {
		return "", store.Admin{}, fmt.Errorf("load primary administrator for credential recovery: %w", err)
	}
	if admin.Disabled {
		return "", store.Admin{}, errors.New("primary administrator is disabled")
	}
	recoveryApplied, err := a.Store.HasPrimaryCredentialRecoveryStep(ctx, admin.ID, setupTokenHash)
	if err != nil {
		return "", store.Admin{}, fmt.Errorf("check credential recovery retry state: %w", err)
	}
	samePassword := recoveryApplied && service.VerifyPassword(admin.PasswordHash, password)
	if !samePassword {
		if err := a.validatePasswordCandidate(ctx, "admin", admin.ID, admin.PasswordHash, password); err != nil {
			return "", store.Admin{}, err
		}
	}
	passwordHash, err := service.HashPassword(password)
	if err != nil {
		return "", store.Admin{}, err
	}
	tokenSecret, err := service.NewSecret(32)
	if err != nil {
		return "", store.Admin{}, err
	}
	token := "adm_" + tokenSecret
	passwordPolicy := a.configSnapshot().Server.Security.Password
	if err := a.Store.RecoverPrimaryAdminCredentials(ctx, admin.ID, setupTokenHash, passwordHash, service.HashToken(token), token[:12], token[len(token)-4:], passwordPolicy.HistoryCount, samePassword, time.Now().UTC()); err != nil {
		return "", store.Admin{}, fmt.Errorf("save primary administrator credential recovery: %w", err)
	}
	if a.SetupTokenPath != "" {
		if err := removeSetupDigest(a.SetupTokenPath); err != nil {
			return "", store.Admin{}, fmt.Errorf("remove setup recovery marker: %w", err)
		}
	}
	a.setSetupTokenHash("")
	a.recordAudit(r, audit.Entry{Event: "admin.credentials_recovered", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "admin", "id": admin.ID}, Result: "success"})
	return token, admin, nil
}
