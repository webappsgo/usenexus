package server

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	goqrcode "github.com/skip2/go-qrcode"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) adminSecurityAPI(w http.ResponseWriter, r *http.Request) {
	mutating := r.Method != http.MethodGet
	admin, ok := a.adminAPIRequest(w, r, mutating)
	if !ok {
		return
	}
	if admin.ID == "operator" || admin.Username == "operator" || admin.Username != chi.URLParam(r, "admin_username") {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Administrator account not found.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		var recoveryKeys int
		err := a.Store.Read(r.Context(), store.UsersOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
			return db.QueryRowContext(ctx, a.Store.Bind(`SELECT COUNT(*) FROM admin_recovery_keys WHERE admin_id = ?`), admin.ID).Scan(&recoveryKeys)
		})
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		passkeys, err := a.Store.AdminPasskeys(r.Context(), admin.ID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		passkeySummaries := make([]map[string]any, 0, len(passkeys))
		for _, passkey := range passkeys {
			var lastUsed any
			if passkey.LastUsed.Valid {
				lastUsed = passkey.LastUsed.Int64
			}
			passkeySummaries = append(passkeySummaries, map[string]any{"id": passkey.ID, "name": passkey.Name, "created_at": passkey.CreatedAt, "last_used": lastUsed})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"totp_enabled": len(admin.TOTPSecret) > 0, "recovery_keys_remaining": recoveryKeys, "passkeys": passkeySummaries}})
	case http.MethodPost:
		if strings.HasSuffix(r.URL.Path, "/totp/setup") {
			a.adminSecurityTOTPSetupAPI(w, r, admin)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/totp/verify") {
			a.adminSecurityTOTPEnableAPI(w, r, admin)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/recovery-keys/ack") {
			a.adminSecurityRecoveryAckAPI(w, r, admin)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/totp/disable") {
			a.adminSecurityTOTPDisableAPI(w, r, admin)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/totp/recovery-keys") {
			a.adminSecurityRecoveryKeysAPI(w, r, admin)
			return
		}
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Security operation not found.")
	default:
		w.Header().Set("Allow", "GET, POST")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func (a *App) adminSecurityTOTPSetupAPI(w http.ResponseWriter, r *http.Request, admin store.Admin) {
	var request struct {
		Password string `json:"password" secret:"true"`
	}
	if err := decodeAdminSecurityJSON(w, r, &request); err != nil || !service.VerifyPassword(admin.PasswordHash, request.Password) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Current password is required to set up an authenticator.")
		return
	}
	secret, err := service.NewTOTPSecret()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.loginMu.Lock()
	a.totpPending[admin.ID] = pendingTOTP{Secret: secret, ExpiresAt: time.Now().Add(15 * time.Minute)}
	a.loginMu.Unlock()
	uri := fmt.Sprintf("otpauth://totp/usenexus:%s?secret=%s&issuer=usenexus&digits=6&period=30", admin.Username, secret)
	qr, err := goqrcode.Encode(uri, goqrcode.Medium, 256)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"secret": secret, "qr_payload": base64.StdEncoding.EncodeToString(qr), "expires_at": time.Now().Add(15 * time.Minute).UTC()}})
}

func (a *App) adminSecurityTOTPEnableAPI(w http.ResponseWriter, r *http.Request, admin store.Admin) {
	var request struct {
		Code string `json:"code"`
	}
	if err := decodeAdminSecurityJSON(w, r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid authenticator verification request.")
		return
	}
	a.loginMu.Lock()
	pending, exists := a.totpPending[admin.ID]
	a.loginMu.Unlock()
	if !exists || time.Now().After(pending.ExpiresAt) || pending.Secret == "" || !service.VerifyTOTP(pending.Secret, request.Code, time.Now()) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The authenticator code is invalid or setup expired.")
		return
	}
	encrypted, err := service.EncryptSecret(a.installationSecret(), []byte(pending.Secret))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	recovery, _, err := newRecoveryKeys()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	pending.Encrypted = encrypted
	pending.RecoveryKeys = recovery
	pending.ExpiresAt = time.Now().Add(15 * time.Minute)
	a.loginMu.Lock()
	a.totpPending[admin.ID] = pending
	a.loginMu.Unlock()
	a.recordAudit(r, audit.Entry{Event: "admin.mfa_setup_verified", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Details: map[string]any{"method": "totp"}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_keys": recovery, "acknowledgement_required": true}})
}

func (a *App) adminSecurityRecoveryAckAPI(w http.ResponseWriter, r *http.Request, admin store.Admin) {
	var request struct {
		Saved bool `json:"saved"`
	}
	if err := decodeAdminSecurityJSON(w, r, &request); err != nil || !request.Saved {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Confirm that the recovery keys were saved.")
		return
	}
	passkeyAcknowledged, err := a.acknowledgeAdminPasskey(r.Context(), admin.ID)
	if err != nil {
		writeAPIError(w, http.StatusGone, "EXPIRED", "Passkey recovery confirmation expired. Start passkey setup again.")
		return
	}
	if passkeyAcknowledged {
		a.recordAudit(r, audit.Entry{Event: "admin.passkey_enabled", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Details: map[string]any{"method": "passkey"}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]string{"ok": "true", "status": "enabled"})
		return
	}
	a.loginMu.Lock()
	pending, exists := a.totpPending[admin.ID]
	a.loginMu.Unlock()
	if !exists || time.Now().After(pending.ExpiresAt) || len(pending.RecoveryKeys) != 10 || len(pending.Encrypted) == 0 {
		writeAPIError(w, http.StatusGone, "EXPIRED", "Recovery key confirmation expired. Start the security setup again.")
		return
	}
	hashes := make([]string, len(pending.RecoveryKeys))
	for i, key := range pending.RecoveryKeys {
		hashes[i] = service.HashToken(strings.ToUpper(key))
	}
	if pending.Regenerate {
		if err := a.Store.ReplaceRecoveryKeys(r.Context(), admin.ID, hashes); err != nil {
			a.internalError(w, r, err)
			return
		}
	} else if err := a.Store.EnableAdminTOTP(r.Context(), admin.ID, pending.Encrypted, hashes); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.loginMu.Lock()
	delete(a.totpPending, admin.ID)
	a.loginMu.Unlock()
	a.recordAudit(r, audit.Entry{Event: "admin.mfa_enabled", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Details: map[string]any{"method": "totp"}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "enabled"}})
}

func (a *App) adminSecurityTOTPDisableAPI(w http.ResponseWriter, r *http.Request, admin store.Admin) {
	var request struct {
		Password string `json:"password" secret:"true"`
		Code     string `json:"code"`
	}
	if err := decodeAdminSecurityJSON(w, r, &request); err != nil || !service.VerifyPassword(admin.PasswordHash, request.Password) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Current password is required to disable the authenticator.")
		return
	}
	valid := false
	if len(admin.TOTPSecret) > 0 {
		secret, _, err := a.decryptInstallationSecret(r.Context(), admin.TOTPSecret)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		valid = service.VerifyTOTP(string(secret), request.Code, time.Now())
	}
	if !valid && request.Code != "" {
		var err error
		valid, err = a.Store.ConsumeRecoveryKey(r.Context(), admin.ID, service.HashToken(strings.ToUpper(strings.TrimSpace(request.Code))))
		if err != nil {
			a.internalError(w, r, err)
			return
		}
	}
	if !valid {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Enter a valid authenticator code or recovery key.")
		return
	}
	if err := clearAdminTOTP(r.Context(), a.Store, admin.ID); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "admin.mfa_disabled", Category: "authentication", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Details: map[string]any{"method": "totp"}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "disabled"}})
}

func (a *App) adminSecurityRecoveryKeysAPI(w http.ResponseWriter, r *http.Request, admin store.Admin) {
	var request struct {
		Password string `json:"password" secret:"true"`
		Code     string `json:"code"`
	}
	if err := decodeAdminSecurityJSON(w, r, &request); err != nil || !service.VerifyPassword(admin.PasswordHash, request.Password) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Current password is required to regenerate recovery keys.")
		return
	}
	if len(admin.TOTPSecret) == 0 {
		writeAPIError(w, http.StatusConflict, "CONFLICT", "TOTP is not enabled for this administrator.")
		return
	}
	secret, _, err := a.decryptInstallationSecret(r.Context(), admin.TOTPSecret)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !service.VerifyTOTP(string(secret), request.Code, time.Now()) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Enter a valid authenticator code to regenerate recovery keys.")
		return
	}
	recovery, _, err := newRecoveryKeys()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.loginMu.Lock()
	a.totpPending[admin.ID] = pendingTOTP{Encrypted: admin.TOTPSecret, RecoveryKeys: recovery, Regenerate: true, ExpiresAt: time.Now().Add(15 * time.Minute)}
	a.loginMu.Unlock()
	if err := a.Store.ReplaceRecoveryKeys(r.Context(), admin.ID, nil); err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_keys": recovery, "acknowledgement_required": true}})
}

func decodeAdminSecurityJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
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

func clearAdminTOTP(ctx context.Context, database *store.Store, adminID string) error {
	return database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		if _, err := tx.ExecContext(ctx, database.Bind("UPDATE admins SET totp_secret = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?"), adminID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, database.Bind("DELETE FROM admin_recovery_keys WHERE admin_id = ?"), adminID)
		return err
	})
}
