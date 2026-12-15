package server

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) userPasskeysPage(w http.ResponseWriter, r *http.Request) {
	session, account, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	csrf := ""
	if cookie, err := r.Cookie(userCSRFCookie); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = cookie.Value
	}
	if csrf == "" {
		var err error
		csrf, err = service.NewSecret(32)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		a.setUserCSRFCookie(w, r, csrf, session.ExpiresAt)
	}
	records, err := a.Store.UserPasskeys(r.Context(), account.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body strings.Builder
	data := struct {
		Lang, CSRF, APIVersion string
		Passkeys               []store.PasskeyRecord
	}{Lang: requestLanguage(r), CSRF: csrf, APIVersion: a.configSnapshot().Server.APIVersion, Passkeys: records}
	page := template.Must(template.New("user-passkey-security").Funcs(serverPageTemplateFuncs()).Parse(`<section class="section-card" aria-labelledby="user-passkeys-heading"><h2 id="user-passkeys-heading">Passkeys</h2><p>Register multiple passkeys for passwordless sign-in and account recovery.</p>{{if .Passkeys}}<ul>{{range .Passkeys}}<li><form method="post" action="/users/security/passkeys/{{.ID}}/rename"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><label for="user-passkey-{{.ID}}">Passkey name</label><input class="input" id="user-passkey-{{.ID}}" name="name" value="{{.Name}}" maxlength="100" required><button class="btn btn-secondary" type="submit">Rename</button></form><form method="post" action="/users/security/passkeys/{{.ID}}/revoke"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-danger" type="submit">{{tf $.Lang "Revoke {name}" "name" .Name}}</button></form></li>{{end}}</ul>{{else}}<p>No passkeys are registered.</p>{{end}}<h3>Register a passkey</h3><form id="passkey-registration" data-setup-url="/api/{{.APIVersion}}/users/security/passkeys/registration/start" data-register-url="/api/{{.APIVersion}}/users/security/passkeys/registration/complete" data-ack-url="/api/{{.APIVersion}}/users/security/recovery-keys/ack" data-csrf="{{.CSRF}}"><label for="passkey-password">Current password</label><input class="input" id="passkey-password" name="password" type="password" autocomplete="current-password" required><label for="passkey-name">Passkey name</label><input class="input" id="passkey-name" name="name" maxlength="100" required><button class="btn btn-primary" type="submit">Register passkey</button><p id="passkey-status" role="status" aria-live="polite"></p><div id="recovery-key-ack" hidden><p>Save these recovery keys now. They will not be shown again.</p><ol id="recovery-key-list"></ol><label><input id="recovery-key-saved" type="checkbox"> I have saved my recovery keys.</label><button id="recovery-key-continue" class="btn btn-primary" type="button" disabled>Continue</button></div></form><noscript><p>Passkey enrollment requires JavaScript. Password sign-in remains available.</p></noscript></section>`))
	if err := page.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.userForm(w, r, userPageData{Title: "Account security", CSRF: csrf, Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) userPasskeyPageAction(w http.ResponseWriter, r *http.Request) {
	session, account, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if parseLimitedForm(w, r, 8192) != nil || !a.validUserCSRF(r) || session.UserID != account.ID {
		http.Error(w, translateServerPageText(requestLanguage(r), "The security settings form expired. Reload and try again."), http.StatusForbidden)
		return
	}
	id := chi.URLParam(r, "passkey_id")
	var err error
	if strings.HasSuffix(r.URL.Path, "/rename") {
		name := strings.TrimSpace(r.FormValue("name"))
		if len(name) == 0 || len(name) > 100 {
			http.Error(w, translateServerPageText(requestLanguage(r), "Passkey name must contain 1 to 100 characters."), http.StatusUnprocessableEntity)
			return
		}
		err = a.Store.RenameUserPasskey(r.Context(), account.ID, id, name)
	} else {
		err = a.Store.DeleteUserPasskey(r.Context(), account.ID, id)
	}
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, translateServerPageText(requestLanguage(r), "Not found."), http.StatusNotFound)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.passkey_changed", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "user", ID: account.ID}, Result: "success"})
	http.Redirect(w, r, "/users/security", http.StatusSeeOther)
}

func (a *App) userPasskeyAPI(w http.ResponseWriter, r *http.Request) {
	_, account, ok := a.userSecurityAPIAuthorize(w, r)
	if !ok {
		return
	}
	switch {
	case r.Method == http.MethodGet:
		records, err := a.Store.UserPasskeys(r.Context(), account.ID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"passkeys": records}})
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/registration/start"):
		a.userPasskeySetupAPI(w, r, account)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/registration/complete"):
		a.userPasskeyRegisterAPI(w, r, account)
	case r.Method == http.MethodDelete:
		if err := a.Store.DeleteUserPasskey(r.Context(), account.ID, chi.URLParam(r, "passkey_id")); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				writeAPIError(w, http.StatusNotFound, "NOT_FOUND", translateServerPageText(requestLanguage(r), "Passkey not found."))
				return
			}
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", translateServerPageText(requestLanguage(r), "Method not allowed."))
	}
}

func (a *App) userPasskeySetupAPI(w http.ResponseWriter, r *http.Request, account store.User) {
	var input struct {
		Password string `json:"password"`
	}
	if err := decodeAdminSecurityJSON(w, r, &input); err != nil || !service.VerifyPassword(account.PasswordHash, input.Password) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", translateServerPageText(requestLanguage(r), "Current password is required to set up a passkey."))
		return
	}
	instance, rpID, origin, err := a.webAuthnForRequest(r)
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "WEBAUTHN_UNAVAILABLE", translateServerPageText(requestLanguage(r), "Passkey setup requires a trusted HTTPS origin."))
		return
	}
	user, err := a.regularWebAuthnUser(r.Context(), account, rpID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	options, ceremony, err := instance.BeginRegistration(user, webauthn.WithRegistrationOrigin(origin), webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	data, err := json.Marshal(ceremony)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	id, key, err := newPasskeyCeremonyID()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.storePendingPasskey(key, pendingPasskey{UserID: account.ID, Username: account.Username, SessionData: data, Origin: origin, Purpose: "user-register", ExpiresAt: time.Now().Add(5 * time.Minute)})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"challenge_id": id, "options": options}})
}

func (a *App) userPasskeyRegisterAPI(w http.ResponseWriter, r *http.Request, account store.User) {
	var input struct {
		ChallengeID string          `json:"challenge_id"`
		Credential  json.RawMessage `json:"credential"`
		Name        string          `json:"name"`
	}
	if err := decodeAdminSecurityJSON(w, r, &input); err != nil || len(input.Credential) == 0 || len(input.Credential) > 65536 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", translateServerPageText(requestLanguage(r), "Invalid passkey registration response."))
		return
	}
	name := strings.TrimSpace(input.Name)
	if len(name) == 0 || len(name) > 100 {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", translateServerPageText(requestLanguage(r), "Passkey name must contain 1 to 100 characters."))
		return
	}
	key := service.HashToken(input.ChallengeID)
	a.loginMu.Lock()
	pending, exists := a.pendingPasskeys[key]
	if exists {
		delete(a.pendingPasskeys, key)
	}
	a.loginMu.Unlock()
	if !exists || pending.Purpose != "user-register" || pending.UserID != account.ID || !pending.ExpiresAt.After(time.Now()) {
		writeAPIError(w, http.StatusGone, "EXPIRED", translateServerPageText(requestLanguage(r), "Passkey registration expired. Start the setup again."))
		return
	}
	pending.Name = name
	var ceremony webauthn.SessionData
	if err := json.Unmarshal(pending.SessionData, &ceremony); err != nil {
		a.internalError(w, r, err)
		return
	}
	instance, rpID, origin, err := a.webAuthnForRequest(r)
	if err != nil || origin != pending.Origin {
		writeAPIError(w, http.StatusForbidden, "ORIGIN_MISMATCH", translateServerPageText(requestLanguage(r), "Passkey registration must finish on the origin where it started."))
		return
	}
	user, err := a.regularWebAuthnUser(r.Context(), account, rpID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	request, err := requestWithCredentialJSON(r, input.Credential)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", translateServerPageText(requestLanguage(r), "Invalid passkey registration response."))
		return
	}
	credential, err := instance.FinishRegistration(user, ceremony, request)
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "WEBAUTHN_FAILED", translateServerPageText(requestLanguage(r), "The passkey could not be verified."))
		return
	}
	record, err := passkeyRecord(pending.Name, rpID, credential)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	existing, err := a.Store.UserPasskeys(r.Context(), account.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	firstFactor := len(existing) == 0
	if firstFactor {
		_, totpEnabled, statusErr := a.Store.UserTOTPSecret(r.Context(), account.ID)
		if statusErr != nil && !errors.Is(statusErr, sql.ErrNoRows) {
			a.internalError(w, r, statusErr)
			return
		}
		firstFactor = !totpEnabled
	}
	if firstFactor {
		keys, _, err := newRecoveryKeys()
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		pending.Credential, err = json.Marshal(credential)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		pending.RecoveryKeys = keys
		pending.Purpose = "user-ack"
		pending.SessionData = nil
		pending.ExpiresAt = time.Now().Add(15 * time.Minute)
		acknowledgementID, acknowledgementHash, err := newPasskeyCeremonyID()
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		pending.AcknowledgementIDHash = acknowledgementHash
		a.storePendingPasskey(key, pending)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_keys": keys, "acknowledgement_id": acknowledgementID, "acknowledgement_required": true}})
		return
	}
	if err := a.Store.CreateUserPasskey(r.Context(), account.ID, record); err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"status": "registered"})
}

func (a *App) acknowledgeUserPasskey(ctx context.Context, userID, acknowledgementID string) (bool, error) {
	a.loginMu.Lock()
	key := ""
	var pending pendingPasskey
	for candidateKey, candidate := range a.pendingPasskeys {
		if candidate.UserID == userID && candidate.Purpose == "user-ack" {
			acknowledgementHash := service.HashToken(acknowledgementID)
			if subtle.ConstantTimeCompare([]byte(candidate.AcknowledgementIDHash), []byte(acknowledgementHash)) != 1 {
				continue
			}
			key, pending = candidateKey, candidate
			break
		}
	}
	a.loginMu.Unlock()
	if key == "" {
		return false, nil
	}
	if !pending.ExpiresAt.After(time.Now()) {
		a.loginMu.Lock()
		delete(a.pendingPasskeys, key)
		a.loginMu.Unlock()
		return false, sql.ErrNoRows
	}
	record, err := pendingPasskeyRecord(pending)
	if err != nil {
		return false, err
	}
	hashes := make([]string, len(pending.RecoveryKeys))
	for i, code := range pending.RecoveryKeys {
		hashes[i] = service.HashToken(strings.ToUpper(code))
	}
	if len(hashes) != 10 {
		return false, errors.New("pending user recovery keys are incomplete")
	}
	if err := storeEnableUserPasskey(ctx, a.Store, userID, record, hashes); err != nil {
		return false, err
	}
	a.loginMu.Lock()
	delete(a.pendingPasskeys, key)
	a.loginMu.Unlock()
	return true, nil
}

func storeEnableUserPasskey(ctx context.Context, database *store.Store, userID string, record store.PasskeyRecord, hashes []string) error {
	return database.EnableUserPasskey(ctx, userID, record, hashes)
}

// userPasskeyRecoveryAckAPI activates pending passkeys after the user confirms the recovery-key copy.
func (a *App) userPasskeyRecoveryAckAPI(w http.ResponseWriter, r *http.Request) {
	_, account, ok := a.userSecurityAPIAuthorize(w, r)
	if !ok {
		return
	}
	var request struct {
		AcknowledgementID string `json:"acknowledgement_id"`
		Acknowledged      bool   `json:"acknowledged"`
	}
	if err := decodeAdminSecurityJSON(w, r, &request); err != nil || !request.Acknowledged || strings.TrimSpace(request.AcknowledgementID) == "" {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", translateServerPageText(requestLanguage(r), "Confirm that the recovery keys were saved."))
		return
	}
	handled, err := a.acknowledgeUserPasskey(r.Context(), account.ID, request.AcknowledgementID)
	if err != nil {
		writeAPIError(w, http.StatusGone, "EXPIRED", translateServerPageText(requestLanguage(r), "Passkey recovery confirmation expired. Start passkey setup again."))
		return
	}
	if handled {
		a.recordAudit(r, audit.Entry{Event: "user.passkey_enabled", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "user", ID: account.ID}, Details: map[string]any{"method": "passkey"}, Result: "success"})
		a.notifyUser(r.Context(), account, "two_factor_changed", "security", "Passkey enabled", "A passkey was enabled for your account.", "/users/security", true)
		writeJSON(w, http.StatusOK, map[string]string{"ok": "true", "status": "enabled"})
		return
	}
	pendingKey := "user:" + account.ID
	a.loginMu.Lock()
	pending, exists := a.totpPending[pendingKey]
	a.loginMu.Unlock()
	acknowledgementHash := service.HashToken(request.AcknowledgementID)
	if !exists || !pending.ExpiresAt.After(time.Now()) || len(pending.RecoveryKeys) != 10 || len(pending.Encrypted) == 0 || subtle.ConstantTimeCompare([]byte(pending.AcknowledgementIDHash), []byte(acknowledgementHash)) != 1 {
		writeAPIError(w, http.StatusGone, "EXPIRED", translateServerPageText(requestLanguage(r), "Recovery key confirmation expired. Start security setup again."))
		return
	}
	hashes := make([]string, len(pending.RecoveryKeys))
	for i, code := range pending.RecoveryKeys {
		hashes[i] = service.HashToken(strings.ToUpper(code))
	}
	if pending.Regenerate {
		err = a.Store.ReplaceUserRecoveryKeys(r.Context(), account.ID, hashes)
	} else {
		err = a.Store.EnableUserTOTP(r.Context(), account.ID, pending.Encrypted, hashes)
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.loginMu.Lock()
	delete(a.totpPending, pendingKey)
	a.loginMu.Unlock()
	event := "user.mfa_enabled"
	status := "enabled"
	if pending.Regenerate {
		event = "user.recovery_keys_regenerated"
		status = "regenerated"
	}
	a.recordAudit(r, audit.Entry{Event: event, Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "user", ID: account.ID}, Details: map[string]any{"method": "totp"}, Result: "success"})
	if !pending.Regenerate {
		a.notifyUser(r.Context(), account, "two_factor_changed", "security", "Two-factor authentication enabled", "Two-factor authentication was enabled for your account.", "/users/security", true)
	}
	writeJSON(w, http.StatusOK, map[string]string{"ok": "true", "status": status})
}
