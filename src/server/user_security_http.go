package server

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/skip2/go-qrcode"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) userSecurityPage(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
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
	secret, enabled, err := a.Store.UserTOTPSecret(r.Context(), user.ID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	count, err := a.Store.UserRecoveryKeyCount(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body strings.Builder
	data := struct {
		Lang          string
		CSRF          string
		Enabled       bool
		RecoveryCount int
	}{Lang: requestLanguage(r), CSRF: csrf, Enabled: enabled && len(secret) > 0, RecoveryCount: count}
	page := template.Must(template.New("user-security").Funcs(serverPageTemplateFuncs()).Parse(`<section class="section-card" aria-labelledby="user-totp-heading"><h2 id="user-totp-heading">Two-factor authentication</h2>{{if .Enabled}}<p role="status">{{tf .Lang "Authenticator app is enabled. {count} recovery keys remain." "count" .RecoveryCount}}</p><form method="post" action="/users/security/2fa/disable"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="totp-disable-password">Current password</label><input class="input" id="totp-disable-password" type="password" name="password" autocomplete="current-password" required><label for="totp-disable-code">Authenticator code or recovery key</label><input class="input" id="totp-disable-code" name="code" autocomplete="one-time-code" required><button class="btn btn-danger" type="submit">Disable authenticator</button></form><form method="post" action="/users/security/recovery/regenerate"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="totp-regen-password">Current password</label><input class="input" id="totp-regen-password" type="password" name="password" autocomplete="current-password" required><label for="totp-regen-code">Current authenticator code</label><input class="input" id="totp-regen-code" name="code" autocomplete="one-time-code" required><button class="btn btn-secondary" type="submit">Regenerate recovery keys</button></form>{{else}}<p>Authenticator app is not enabled.</p><p><a class="btn btn-primary" href="/users/security/2fa">Set up authenticator</a></p>{{end}}<p><a href="/users/security/passkeys">Manage passkeys</a></p></section>`))
	if err := page.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.userForm(w, r, userPageData{Title: "Account security", CSRF: csrf, Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) userRecoveryPage(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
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
	count, err := a.Store.UserRecoveryKeyCount(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	_, enabled, err := a.Store.UserTOTPSecret(r.Context(), user.ID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	body := `<section class="section-card" aria-labelledby="recovery-keys-heading"><h2 id="recovery-keys-heading">Recovery keys</h2><p>` + fmt.Sprintf("%d recovery keys remain.", count) + ` Each key works once and is shown only when created.</p>`
	if enabled {
		body += `<form method="post" action="/users/security/recovery/regenerate"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrf) + `"><label for="recovery-password">Current password</label><input class="input" id="recovery-password" name="password" type="password" autocomplete="current-password" required><label for="recovery-code">Current authenticator code</label><input class="input" id="recovery-code" name="code" inputmode="numeric" autocomplete="one-time-code" required><button class="btn btn-secondary" type="submit">Regenerate recovery keys</button></form>`
	} else {
		body += `<p>Enable an authenticator app before regenerating recovery keys.</p><a href="/users/security/2fa">Set up an authenticator</a>`
	}
	body += `</section>`
	a.userForm(w, r, userPageData{Title: "Recovery keys", CSRF: csrf, Body: template.HTML(body)}, http.StatusOK)
}

func (a *App) userTOTPSetup(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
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
	if r.Method == http.MethodGet {
		body := `<section class="section-card" aria-labelledby="totp-password-heading"><h2 id="totp-password-heading">Set up an authenticator app</h2><form method="post" action="/users/security/2fa"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrf) + `"><label for="totp-password">Current password</label><input class="input" id="totp-password" name="password" type="password" autocomplete="current-password" required><button class="btn btn-primary" type="submit">Continue</button></form></section>`
		a.userForm(w, r, userPageData{Title: "Set up two-factor authentication", CSRF: csrf, Body: template.HTML(body)}, http.StatusOK)
		return
	}
	if r.Method != http.MethodPost || parseLimitedForm(w, r, 4096) != nil || !a.validUserCSRF(r) || !service.VerifyPassword(user.PasswordHash, r.FormValue("password")) {
		http.Error(w, translateServerPageText(requestLanguage(r), "The password or security form is invalid. Reload and try again."), http.StatusForbidden)
		return
	}
	secret, err := service.NewTOTPSecret()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	key := "user:" + user.ID
	a.loginMu.Lock()
	a.totpPending[key] = pendingTOTP{Secret: secret, ExpiresAt: time.Now().Add(15 * time.Minute)}
	a.loginMu.Unlock()
	uri := fmt.Sprintf("otpauth://totp/usenexus:%s?secret=%s&issuer=usenexus&digits=6&period=30", user.Username, secret)
	qr, err := qrcode.Encode(uri, qrcode.Medium, 256)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	body := `<section class="section-card" aria-labelledby="totp-verify-heading"><h2 id="totp-verify-heading">Verify your authenticator</h2><p>Scan this QR code or enter the manual key in your authenticator app.</p><img alt="Authenticator setup QR code" width="256" height="256" src="data:image/png;base64,` + base64.StdEncoding.EncodeToString(qr) + `"><p>` + template.HTMLEscapeString(translateServerPageText(requestLanguage(r), "Manual key:")) + ` <code>` + template.HTMLEscapeString(secret) + `</code></p><form method="post" action="/users/security/2fa/enable"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrf) + `"><label for="totp-verify">Six-digit authenticator code</label><input class="input" id="totp-verify" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required><button class="btn btn-primary" type="submit">Verify authenticator</button></form></section>`
	a.userForm(w, r, userPageData{Title: "Verify authenticator", CSRF: csrf, Body: template.HTML(body)}, http.StatusOK)
}

func (a *App) userTOTPEnable(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if parseLimitedForm(w, r, 4096) != nil || !a.validUserCSRF(r) {
		http.Error(w, translateServerPageText(requestLanguage(r), "The security settings form expired. Reload and try again."), http.StatusForbidden)
		return
	}
	key := "user:" + user.ID
	a.loginMu.Lock()
	pending, exists := a.totpPending[key]
	a.loginMu.Unlock()
	if !exists || !pending.ExpiresAt.After(time.Now()) || !service.VerifyTOTP(pending.Secret, r.FormValue("code"), time.Now()) {
		http.Error(w, translateServerPageText(requestLanguage(r), "The authenticator code is invalid or setup expired. Start again."), http.StatusUnprocessableEntity)
		return
	}
	encrypted, err := service.EncryptSecret(a.installationKey, []byte(pending.Secret))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	keys, _, err := newRecoveryKeys()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	acknowledgementID, acknowledgementHash, err := newPasskeyCeremonyID()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	pending.Encrypted, pending.RecoveryKeys = encrypted, keys
	pending.AcknowledgementIDHash = acknowledgementHash
	pending.Secret = ""
	pending.ExpiresAt = time.Now().Add(15 * time.Minute)
	a.loginMu.Lock()
	a.totpPending[key] = pending
	a.loginMu.Unlock()
	csrf := r.FormValue("csrf_token")
	writeUserRecoveryCodes(a, w, r, csrf, keys, acknowledgementID)
	_ = session
}

func (a *App) userSecurityRecoveryAck(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if parseLimitedForm(w, r, 4096) != nil || !a.validUserCSRF(r) || r.FormValue("saved") != "true" {
		http.Error(w, translateServerPageText(requestLanguage(r), "Confirm that you saved the recovery keys, then try again."), http.StatusForbidden)
		return
	}
	key := "user:" + user.ID
	a.loginMu.Lock()
	pending, exists := a.totpPending[key]
	a.loginMu.Unlock()
	acknowledgementHash := service.HashToken(r.FormValue("acknowledgement_id"))
	if !exists || !pending.ExpiresAt.After(time.Now()) || len(pending.RecoveryKeys) != 10 || len(pending.Encrypted) == 0 || subtle.ConstantTimeCompare([]byte(pending.AcknowledgementIDHash), []byte(acknowledgementHash)) != 1 {
		http.Error(w, translateServerPageText(requestLanguage(r), "Recovery key confirmation expired. Start security setup again."), http.StatusGone)
		return
	}
	hashes := make([]string, len(pending.RecoveryKeys))
	for i, code := range pending.RecoveryKeys {
		hashes[i] = service.HashToken(strings.ToUpper(code))
	}
	var saveErr error
	if pending.Regenerate {
		saveErr = a.Store.ReplaceUserRecoveryKeys(r.Context(), user.ID, hashes)
	} else {
		saveErr = a.Store.EnableUserTOTP(r.Context(), user.ID, pending.Encrypted, hashes)
	}
	if saveErr != nil {
		a.internalError(w, r, saveErr)
		return
	}
	a.loginMu.Lock()
	delete(a.totpPending, key)
	a.loginMu.Unlock()
	event := "user.mfa_enabled"
	if pending.Regenerate {
		event = "user.recovery_keys_regenerated"
	} else {
		a.notifyUser(r.Context(), user, "two_factor_changed", "security", "Two-factor authentication enabled", "Two-factor authentication was enabled for your account.", "/users/security", true)
	}
	a.recordAudit(r, audit.Entry{Event: event, Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Details: map[string]any{"method": "totp"}, Result: "success"})
	http.Redirect(w, r, "/users/security", http.StatusSeeOther)
	_ = session
}

func (a *App) userTOTPDisable(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if parseLimitedForm(w, r, 4096) != nil || !a.validUserCSRF(r) || !service.VerifyPassword(user.PasswordHash, r.FormValue("password")) {
		http.Error(w, translateServerPageText(requestLanguage(r), "The password or security form is invalid."), http.StatusForbidden)
		return
	}
	encrypted, _, err := a.Store.UserTOTPSecret(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	secret, err := service.DecryptSecret(a.installationKey, encrypted)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	code := strings.TrimSpace(r.FormValue("code"))
	valid := service.VerifyTOTP(string(secret), code, time.Now())
	if !valid && code != "" {
		valid, err = a.Store.ConsumeUserRecoveryKey(r.Context(), user.ID, service.HashToken(strings.ToUpper(code)))
		if err != nil {
			a.internalError(w, r, err)
			return
		}
	}
	if !valid {
		http.Error(w, translateServerPageText(requestLanguage(r), "Enter a valid authenticator code or recovery key."), http.StatusUnprocessableEntity)
		return
	}
	if err := a.Store.DisableUserTOTP(r.Context(), user.ID); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.mfa_disabled", Category: "authentication", Severity: "warn", Actor: audit.Actor{Type: "user", ID: user.ID}, Details: map[string]any{"method": "totp"}, Result: "success"})
	a.notifyUser(r.Context(), user, "two_factor_changed", "security", "Two-factor authentication disabled", "Two-factor authentication was disabled for your account.", "/users/security", true)
	http.Redirect(w, r, "/users/security", http.StatusSeeOther)
	_ = session
}

func (a *App) userRecoveryRegenerate(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if parseLimitedForm(w, r, 4096) != nil || !a.validUserCSRF(r) || !service.VerifyPassword(user.PasswordHash, r.FormValue("password")) {
		http.Error(w, translateServerPageText(requestLanguage(r), "The password or security form is invalid."), http.StatusForbidden)
		return
	}
	encrypted, enabled, err := a.Store.UserTOTPSecret(r.Context(), user.ID)
	if err != nil || !enabled {
		http.Error(w, translateServerPageText(requestLanguage(r), "Authenticator setup is required before recovery keys can be regenerated."), http.StatusConflict)
		return
	}
	secret, err := service.DecryptSecret(a.installationKey, encrypted)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !service.VerifyTOTP(string(secret), r.FormValue("code"), time.Now()) {
		http.Error(w, translateServerPageText(requestLanguage(r), "Enter a valid authenticator code."), http.StatusUnprocessableEntity)
		return
	}
	keys, _, err := newRecoveryKeys()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	acknowledgementID, acknowledgementHash, err := newPasskeyCeremonyID()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	key := "user:" + user.ID
	pending := pendingTOTP{Encrypted: encrypted, RecoveryKeys: keys, AcknowledgementIDHash: acknowledgementHash, Regenerate: true, ExpiresAt: time.Now().Add(15 * time.Minute)}
	a.loginMu.Lock()
	a.totpPending[key] = pending
	a.loginMu.Unlock()
	writeUserRecoveryCodes(a, w, r, r.FormValue("csrf_token"), keys, acknowledgementID)
}

func writeUserRecoveryCodes(a *App, w http.ResponseWriter, r *http.Request, csrf string, keys []string, acknowledgementID string) {
	var list strings.Builder
	for _, key := range keys {
		fmt.Fprintf(&list, "<li><code>%s</code></li>", template.HTMLEscapeString(key))
	}
	body := `<section class="section-card" aria-labelledby="recovery-keys-save-heading"><h2 id="recovery-keys-save-heading">Save your recovery keys</h2><p>Each key works once. These keys will not be shown again.</p><ol>` + list.String() + `</ol><form method="post" action="/users/security/recovery-keys/ack"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrf) + `"><input type="hidden" name="acknowledgement_id" value="` + template.HTMLEscapeString(acknowledgementID) + `"><label><input type="checkbox" name="saved" value="true" required> I have saved my recovery keys</label><button class="btn btn-primary" type="submit">Continue</button></form></section>`
	a.userForm(w, r, userPageData{Title: "Save recovery keys", CSRF: csrf, Body: template.HTML(body)}, http.StatusOK)
}

func (a *App) verifyUserSecondFactor(ctx context.Context, userID, code string) (bool, error) {
	encrypted, enabled, err := a.Store.UserTOTPSecret(ctx, userID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	if !enabled {
		return false, nil
	}
	secret, err := service.DecryptSecret(a.installationKey, encrypted)
	if err != nil {
		return false, err
	}
	return service.VerifyTOTP(string(secret), strings.TrimSpace(code), time.Now()), nil
}

func (a *App) userSecurityAPIAuthorize(w http.ResponseWriter, r *http.Request) (store.UserSession, store.User, bool) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(header, "Bearer ") {
		token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
		if strings.HasPrefix(token, userTokenPrefix) {
			apiToken, err := a.Store.UserAPITokenByHash(r.Context(), service.HashToken(token), time.Now())
			if err != nil {
				writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", translateServerPageText(requestLanguage(r), "Authentication is required."))
				return store.UserSession{}, store.User{}, false
			}
			if r.Method != http.MethodGet && apiToken.Scope == "read" {
				writeAPIError(w, http.StatusForbidden, "FORBIDDEN", translateServerPageText(requestLanguage(r), "This token does not allow changes."))
				return store.UserSession{}, store.User{}, false
			}
		}
	}
	session, user, ok := a.currentUser(r)
	if !ok || user.Suspended || !user.Verified {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", translateServerPageText(requestLanguage(r), "Authentication is required."))
		return store.UserSession{}, store.User{}, false
	}
	if cookie, err := r.Cookie(a.userSessionCookieName()); err == nil && r.Method != http.MethodGet {
		csrf := r.Header.Get("X-CSRF-Token")
		if csrf == "" || !service.CSRFMatches(csrf, session.CSRFHash) || !service.CSRFMatches(cookie.Value, session.TokenHash) {
			writeAPIError(w, http.StatusForbidden, "CSRF_FAILED", translateServerPageText(requestLanguage(r), "The security request could not be verified."))
			return store.UserSession{}, store.User{}, false
		}
	}
	return session, user, true
}

func (a *App) userSecurityTOTPAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.userSecurityAPIAuthorize(w, r)
	if !ok {
		return
	}
	secret, enabled, err := a.Store.UserTOTPSecret(r.Context(), user.ID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	count, err := a.Store.UserRecoveryKeyCount(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"totp_enabled": enabled && len(secret) > 0, "recovery_keys_remaining": count}})
}

func (a *App) userSecurityTOTPEnableAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.userSecurityAPIAuthorize(w, r)
	if !ok {
		return
	}
	var request struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeAdminSecurityJSON(w, r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", translateServerPageText(requestLanguage(r), "Invalid authenticator setup request."))
		return
	}
	key := "user:" + user.ID
	if strings.HasSuffix(r.URL.Path, "/2fa/start") {
		if !service.VerifyPassword(user.PasswordHash, request.Password) {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", translateServerPageText(requestLanguage(r), "Current password is required to set up an authenticator."))
			return
		}
		secret, err := service.NewTOTPSecret()
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		a.loginMu.Lock()
		a.totpPending[key] = pendingTOTP{Secret: secret, ExpiresAt: time.Now().Add(15 * time.Minute)}
		a.loginMu.Unlock()
		uri := fmt.Sprintf("otpauth://totp/usenexus:%s?secret=%s&issuer=usenexus&digits=6&period=30", user.Username, secret)
		qr, err := qrcode.Encode(uri, qrcode.Medium, 256)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"secret": secret, "qr_payload": base64.StdEncoding.EncodeToString(qr), "expires_at": time.Now().Add(15 * time.Minute).UTC()}})
		return
	}
	a.loginMu.Lock()
	pending, exists := a.totpPending[key]
	a.loginMu.Unlock()
	if !exists || !pending.ExpiresAt.After(time.Now()) || pending.Secret == "" || !service.VerifyTOTP(pending.Secret, request.Code, time.Now()) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", translateServerPageText(requestLanguage(r), "The authenticator code is invalid or setup expired."))
		return
	}
	encrypted, err := service.EncryptSecret(a.installationKey, []byte(pending.Secret))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	keys, _, err := newRecoveryKeys()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	acknowledgementID, acknowledgementHash, err := newPasskeyCeremonyID()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	pending.Encrypted, pending.RecoveryKeys, pending.Secret = encrypted, keys, ""
	pending.AcknowledgementIDHash = acknowledgementHash
	pending.ExpiresAt = time.Now().Add(15 * time.Minute)
	a.loginMu.Lock()
	a.totpPending[key] = pending
	a.loginMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_keys": keys, "acknowledgement_id": acknowledgementID, "acknowledgement_required": true}})
}

func (a *App) userSecurityTOTPDisableAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.userSecurityAPIAuthorize(w, r)
	if !ok {
		return
	}
	var request struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeAdminSecurityJSON(w, r, &request); err != nil || !service.VerifyPassword(user.PasswordHash, request.Password) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", translateServerPageText(requestLanguage(r), "Current password is required to disable the authenticator."))
		return
	}
	encrypted, enabled, err := a.Store.UserTOTPSecret(r.Context(), user.ID)
	if err != nil || !enabled {
		writeAPIError(w, http.StatusConflict, "CONFLICT", translateServerPageText(requestLanguage(r), "The authenticator is not enabled."))
		return
	}
	secret, err := service.DecryptSecret(a.installationKey, encrypted)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	valid := service.VerifyTOTP(string(secret), request.Code, time.Now())
	if !valid && request.Code != "" {
		valid, err = a.Store.ConsumeUserRecoveryKey(r.Context(), user.ID, service.HashToken(strings.ToUpper(strings.TrimSpace(request.Code))))
		if err != nil {
			a.internalError(w, r, err)
			return
		}
	}
	if !valid {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", translateServerPageText(requestLanguage(r), "Enter a valid authenticator code or recovery key."))
		return
	}
	if err := a.Store.DisableUserTOTP(r.Context(), user.ID); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.mfa_disabled", Category: "authentication", Severity: "warn", Actor: audit.Actor{Type: "user", ID: user.ID}, Details: map[string]any{"method": "totp"}, Result: "success"})
	a.notifyUser(r.Context(), user, "two_factor_changed", "security", "Two-factor authentication disabled", "Two-factor authentication was disabled for your account.", "/users/security", true)
	writeJSON(w, http.StatusOK, map[string]string{"status": "disabled"})
}

func (a *App) userSecurityRecoveryAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.userSecurityAPIAuthorize(w, r)
	if !ok {
		return
	}
	count, err := a.Store.UserRecoveryKeyCount(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]int{"remaining": count}})
}

func (a *App) userSecurityRecoveryRegenerateAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.userSecurityAPIAuthorize(w, r)
	if !ok {
		return
	}
	var request struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := decodeAdminSecurityJSON(w, r, &request); err != nil || !service.VerifyPassword(user.PasswordHash, request.Password) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", translateServerPageText(requestLanguage(r), "Current password is required to regenerate recovery keys."))
		return
	}
	encrypted, enabled, err := a.Store.UserTOTPSecret(r.Context(), user.ID)
	if err != nil || !enabled {
		writeAPIError(w, http.StatusConflict, "CONFLICT", translateServerPageText(requestLanguage(r), "Authenticator setup is required before recovery keys can be regenerated."))
		return
	}
	secret, err := service.DecryptSecret(a.installationKey, encrypted)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !service.VerifyTOTP(string(secret), request.Code, time.Now()) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", translateServerPageText(requestLanguage(r), "Enter a valid authenticator code."))
		return
	}
	keys, _, err := newRecoveryKeys()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	acknowledgementID, acknowledgementHash, err := newPasskeyCeremonyID()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	key := "user:" + user.ID
	a.loginMu.Lock()
	a.totpPending[key] = pendingTOTP{Encrypted: encrypted, RecoveryKeys: keys, AcknowledgementIDHash: acknowledgementHash, Regenerate: true, ExpiresAt: time.Now().Add(15 * time.Minute)}
	a.loginMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_keys": keys, "acknowledgement_id": acknowledgementID, "acknowledgement_required": true}})
}

func (a *App) userSecurityAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.userSecurityAPIAuthorize(w, r)
	if !ok {
		return
	}
	totpSecret, totpEnabled, err := a.Store.UserTOTPSecret(r.Context(), user.ID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	passkeys, err := a.Store.UserPasskeys(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	recoveryCount, err := a.Store.UserRecoveryKeyCount(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	sessions, err := a.Store.ListUserSessions(r.Context(), user.ID, time.Now())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"totp_enabled": totpEnabled && len(totpSecret) > 0, "passkeys": passkeys, "recovery_keys_remaining": recoveryCount, "sessions": sessions}})
}

func (a *App) userSecuritySessionsAPI(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.userSecurityAPIAuthorize(w, r)
	if !ok {
		return
	}
	sessions, err := a.Store.ListUserSessions(r.Context(), user.ID, time.Now())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	type sessionSummary struct {
		ID         string    `json:"id"`
		IPAddress  string    `json:"ip_address"`
		UserAgent  string    `json:"user_agent,omitempty"`
		CreatedAt  time.Time `json:"created_at"`
		ExpiresAt  time.Time `json:"expires_at"`
		LastActive time.Time `json:"last_active_at"`
		Current    bool      `json:"current"`
	}
	result := make([]sessionSummary, 0, len(sessions))
	for _, item := range sessions {
		id := service.HashToken(item.TokenHash)
		result = append(result, sessionSummary{ID: id, IPAddress: item.IPAddress, UserAgent: item.UserAgent, CreatedAt: item.CreatedAt, ExpiresAt: item.ExpiresAt, LastActive: item.LastActive, Current: session.TokenHash != "" && subtle.ConstantTimeCompare([]byte(session.TokenHash), []byte(item.TokenHash)) == 1})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"sessions": result}})
}

func (a *App) userSecuritySessionAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.userSecurityAPIAuthorize(w, r)
	if !ok {
		return
	}
	requestedID := chi.URLParam(r, "session_id")
	sessions, err := a.Store.ListUserSessions(r.Context(), user.ID, time.Now())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	for _, item := range sessions {
		candidate := service.HashToken(item.TokenHash)
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(requestedID)) != 1 {
			continue
		}
		if err := a.Store.DeleteUserSession(r.Context(), user.ID, item.TokenHash); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "user.session_revoked", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "session", "id": candidate}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
		return
	}
	writeAPIError(w, http.StatusNotFound, "NOT_FOUND", translateServerPageText(requestLanguage(r), "Session not found."))
}

func (a *App) userPasswordAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.userSecurityAPIAuthorize(w, r)
	if !ok {
		return
	}
	var request struct {
		CurrentPassword string `json:"current_password"`
		Password        string `json:"password"`
		PasswordConfirm string `json:"password_confirm"`
	}
	if err := decodeAdminSecurityJSON(w, r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", translateServerPageText(requestLanguage(r), "Invalid password change request."))
		return
	}
	if !service.VerifyPassword(user.PasswordHash, request.CurrentPassword) || len(request.Password) < 12 || len(request.Password) > 1024 || request.Password != request.PasswordConfirm {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", translateServerPageText(requestLanguage(r), "Enter your current password and a matching new password of at least 12 characters."))
		return
	}
	if err := a.validatePasswordCandidate(r.Context(), "user", user.ID, user.PasswordHash, request.Password); err != nil {
		if !isPasswordChangeValidationError(err) {
			a.internalError(w, r, err)
			return
		}
		writeAPIError(w, http.StatusUnprocessableEntity, "PASSWORD_POLICY_FAILED", passwordChangeErrorMessage(err))
		return
	}
	hash, err := service.HashPassword(request.Password)
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", translateServerPageText(requestLanguage(r), "The new password could not be accepted."))
		return
	}
	if err := a.Store.ChangeUserPasswordWithHistory(r.Context(), user.ID, user.PasswordHash, hash, a.configSnapshot().Server.Security.Password.HistoryCount, time.Now().UTC()); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.password_changed", Category: "users", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Result: "success", Details: map[string]any{"method": "api"}})
	writeJSON(w, http.StatusOK, map[string]string{"status": "changed"})
}
