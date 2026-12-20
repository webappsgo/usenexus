package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type adminWebAuthnUser struct {
	admin       store.Admin
	userHandle  []byte
	credentials []webauthn.Credential
}

type regularWebAuthnUser struct {
	account     store.User
	userHandle  []byte
	credentials []webauthn.Credential
}

func (u regularWebAuthnUser) WebAuthnID() []byte          { return u.userHandle }
func (u regularWebAuthnUser) WebAuthnName() string        { return u.account.Username }
func (u regularWebAuthnUser) WebAuthnDisplayName() string { return u.account.DisplayName }
func (u regularWebAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	return u.credentials
}

func (u adminWebAuthnUser) WebAuthnID() []byte          { return u.userHandle }
func (u adminWebAuthnUser) WebAuthnName() string        { return u.admin.Username }
func (u adminWebAuthnUser) WebAuthnDisplayName() string { return u.admin.Username }
func (u adminWebAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	return u.credentials
}

func (a *App) webAuthnForRequest(r *http.Request) (*webauthn.WebAuthn, string, string, error) {
	publicAddress := a.BuildURL(r, "")
	if r != nil && r.TLS == nil && !a.isTrustedPeer(r) {
		if host, _ := requestHost(r); isLocalWebAuthnHost(host) {
			publicAddress = "http://" + r.Host
		}
	}
	publicURL, err := url.Parse(publicAddress)
	if err != nil || publicURL.Hostname() == "" || (publicURL.Scheme != "https" && !isLocalWebAuthnHost(publicURL.Hostname())) {
		return nil, "", "", errors.New("WebAuthn requires a valid HTTPS origin, or localhost")
	}
	origin := publicURL.Scheme + "://" + publicURL.Host
	instance, err := webauthn.New(&webauthn.Config{RPID: publicURL.Hostname(), RPDisplayName: "usenexus", RPOrigins: []string{origin}})
	if err != nil {
		return nil, "", "", fmt.Errorf("configure WebAuthn relying party: %w", err)
	}
	return instance, publicURL.Hostname(), origin, nil
}

func isLocalWebAuthnHost(host string) bool {
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return true
	}
	return netParseIPLoopback(host)
}

func netParseIPLoopback(host string) bool {
	address := net.ParseIP(host)
	return address != nil && address.IsLoopback()
}

func (a *App) adminWebAuthnUser(ctx context.Context, admin store.Admin, rpID string) (adminWebAuthnUser, error) {
	records, err := a.Store.AdminPasskeys(ctx, admin.ID)
	if err != nil {
		return adminWebAuthnUser{}, err
	}
	user := adminWebAuthnUser{admin: admin, userHandle: a.webAuthnUserHandle("admin", admin.ID)}
	for _, record := range records {
		if record.RPID != rpID || len(record.CredentialData) == 0 {
			continue
		}
		var credential webauthn.Credential
		if err := json.Unmarshal(record.CredentialData, &credential); err != nil {
			return adminWebAuthnUser{}, fmt.Errorf("decode stored WebAuthn credential: %w", err)
		}
		user.credentials = append(user.credentials, credential)
	}
	return user, nil
}

func (a *App) regularWebAuthnUser(ctx context.Context, account store.User, rpID string) (regularWebAuthnUser, error) {
	records, err := a.Store.UserPasskeys(ctx, account.ID)
	if err != nil {
		return regularWebAuthnUser{}, err
	}
	user := regularWebAuthnUser{account: account, userHandle: a.webAuthnUserHandle("user", account.ID)}
	for _, record := range records {
		if record.RPID != rpID || len(record.CredentialData) == 0 {
			continue
		}
		var credential webauthn.Credential
		if err := json.Unmarshal(record.CredentialData, &credential); err != nil {
			return regularWebAuthnUser{}, fmt.Errorf("decode stored WebAuthn credential: %w", err)
		}
		user.credentials = append(user.credentials, credential)
	}
	return user, nil
}

func (a *App) webAuthnUserHandle(userType, userID string) []byte {
	mac := hmac.New(sha256.New, a.installationSecret())
	_, _ = mac.Write([]byte("usenexus-webauthn-user:" + userType + ":" + userID))
	return mac.Sum(nil)
}

func newPasskeyCeremonyID() (string, string, error) {
	id, err := service.NewSecret(32)
	if err != nil {
		return "", "", err
	}
	return id, service.HashToken(id), nil
}

func (a *App) storePendingPasskey(key string, pending pendingPasskey) {
	now := time.Now()
	a.loginMu.Lock()
	for existingKey, existing := range a.pendingPasskeys {
		if !existing.ExpiresAt.After(now) {
			delete(a.pendingPasskeys, existingKey)
		}
	}
	a.pendingPasskeys[key] = pending
	a.loginMu.Unlock()
}

func (a *App) adminPasskeyAPI(w http.ResponseWriter, r *http.Request) {
	mutating := r.Method != http.MethodGet
	admin, ok := a.adminAPIRequest(w, r, mutating)
	if !ok {
		return
	}
	if admin.ID == "operator" || admin.Username != chi.URLParam(r, "admin_username") {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Administrator account not found.")
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		a.adminPasskeyPageAction(w, r, admin)
		return
	}
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/passkey/setup"):
		a.adminPasskeySetupAPI(w, r, admin)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/passkey/register"):
		a.adminPasskeyRegisterAPI(w, r, admin)
	case r.Method == http.MethodPatch && chi.URLParam(r, "id") != "":
		a.adminPasskeyRenameAPI(w, r, admin, chi.URLParam(r, "id"))
	case r.Method == http.MethodDelete && chi.URLParam(r, "id") != "":
		a.adminPasskeyRevokeAPI(w, r, admin, chi.URLParam(r, "id"))
	default:
		w.Header().Set("Allow", "POST, PATCH, DELETE")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func (a *App) adminPasskeySetupAPI(w http.ResponseWriter, r *http.Request, admin store.Admin) {
	var input struct {
		Password string `json:"password" secret:"true"`
		Name     string `json:"name"`
	}
	if err := decodeAdminSecurityJSON(w, r, &input); err != nil || !service.VerifyPassword(admin.PasswordHash, input.Password) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Current password is required to set up a passkey.")
		return
	}
	name := strings.TrimSpace(input.Name)
	if len(name) < 1 || len(name) > 100 {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Passkey name must contain 1 to 100 characters.")
		return
	}
	instance, rpID, origin, err := a.webAuthnForRequest(r)
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "WEBAUTHN_UNAVAILABLE", "Passkey setup requires a trusted HTTPS origin.")
		return
	}
	user, err := a.adminWebAuthnUser(r.Context(), admin, rpID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	creation, session, err := instance.BeginRegistration(user, webauthn.WithRegistrationOrigin(origin), webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	sessionData, err := json.Marshal(session)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	id, key, err := newPasskeyCeremonyID()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.storePendingPasskey(key, pendingPasskey{AdminID: admin.ID, Username: admin.Username, SessionData: sessionData, Name: name, Origin: origin, Purpose: "register", ExpiresAt: time.Now().Add(15 * time.Minute)})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"ceremony_id": id, "options": creation}})
}

func (a *App) adminPasskeyRegisterAPI(w http.ResponseWriter, r *http.Request, admin store.Admin) {
	var input struct {
		CeremonyID string          `json:"ceremony_id"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := decodeAdminSecurityJSON(w, r, &input); err != nil || len(input.Credential) == 0 || len(input.Credential) > 65536 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid passkey registration response.")
		return
	}
	key := service.HashToken(input.CeremonyID)
	a.loginMu.Lock()
	pending, exists := a.pendingPasskeys[key]
	if exists {
		delete(a.pendingPasskeys, key)
	}
	a.loginMu.Unlock()
	if !exists || pending.Purpose != "register" || pending.AdminID != admin.ID || !pending.ExpiresAt.After(time.Now()) {
		writeAPIError(w, http.StatusGone, "EXPIRED", "Passkey registration expired. Start the setup again.")
		return
	}
	var session webauthn.SessionData
	if err := json.Unmarshal(pending.SessionData, &session); err != nil {
		a.internalError(w, r, err)
		return
	}
	instance, rpID, origin, err := a.webAuthnForRequest(r)
	if err != nil || origin != pending.Origin {
		writeAPIError(w, http.StatusForbidden, "ORIGIN_MISMATCH", "Passkey registration must finish on the origin where it started.")
		return
	}
	user, err := a.adminWebAuthnUser(r.Context(), admin, rpID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	request, err := requestWithCredentialJSON(r, input.Credential)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid passkey registration response.")
		return
	}
	credential, err := instance.FinishRegistration(user, session, request)
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "WEBAUTHN_FAILED", "The passkey could not be verified.")
		return
	}
	record, err := passkeyRecord(pending.Name, rpID, credential)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	existing, err := a.Store.AdminPasskeys(r.Context(), admin.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if len(existing) == 0 && len(admin.TOTPSecret) == 0 {
		recovery, _, err := newRecoveryKeys()
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		credentialData, err := json.Marshal(credential)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		pending.Credential = credentialData
		pending.RecoveryKeys = recovery
		pending.Purpose = "ack"
		pending.SessionData = nil
		pending.ExpiresAt = time.Now().Add(15 * time.Minute)
		a.storePendingPasskey(key, pending)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"recovery_keys": recovery, "acknowledgement_required": true}})
		return
	}
	if err := a.Store.CreateAdminPasskey(r.Context(), admin.ID, record); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusConflict, "CONFLICT", "This passkey is already registered.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "admin.passkey_registered", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Result: "success"})
	writeJSON(w, http.StatusCreated, map[string]string{"status": "registered"})
}

func (a *App) adminPasskeyRenameAPI(w http.ResponseWriter, r *http.Request, admin store.Admin, id string) {
	var input struct {
		Name string `json:"name"`
	}
	if err := decodeAdminSecurityJSON(w, r, &input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid passkey name request.")
		return
	}
	name := strings.TrimSpace(input.Name)
	if len(name) < 1 || len(name) > 100 {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Passkey name must contain 1 to 100 characters.")
		return
	}
	if err := a.Store.RenameAdminPasskey(r.Context(), admin.ID, id, name); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Passkey not found.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "admin.passkey_renamed", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]string{"status": "renamed"})
}

func (a *App) adminPasskeyRevokeAPI(w http.ResponseWriter, r *http.Request, admin store.Admin, id string) {
	if err := a.Store.DeleteAdminPasskey(r.Context(), admin.ID, id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Passkey not found.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "admin.passkey_revoked", Category: "authentication", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func requestWithCredentialJSON(r *http.Request, credential json.RawMessage) (*http.Request, error) {
	request, err := http.NewRequestWithContext(r.Context(), http.MethodPost, r.URL.String(), bytes.NewReader(credential))
	if err != nil {
		return nil, err
	}
	request.Header = r.Header.Clone()
	request.Host = r.Host
	request.TLS = r.TLS
	return request, nil
}

func passkeyRecord(name, rpID string, credential *webauthn.Credential) (store.PasskeyRecord, error) {
	encoded, err := json.Marshal(credential)
	if err != nil {
		return store.PasskeyRecord{}, err
	}
	transports := make([]string, len(credential.Transport))
	for i, transport := range credential.Transport {
		transports[i] = string(transport)
	}
	return store.PasskeyRecord{ID: base64.RawURLEncoding.EncodeToString(credential.ID), Name: name, PublicKey: base64.StdEncoding.EncodeToString(credential.PublicKey), CredentialData: encoded, RPID: rpID, SignCount: credential.Authenticator.SignCount, Transports: transports, AAGUID: hex.EncodeToString(credential.Authenticator.AAGUID)}, nil
}

func pendingPasskeyRecord(pending pendingPasskey) (store.PasskeyRecord, error) {
	var credential webauthn.Credential
	if err := json.Unmarshal(pending.Credential, &credential); err != nil {
		return store.PasskeyRecord{}, err
	}
	return passkeyRecord(pending.Name, hostOnly(pending.Origin), &credential)
}

func hostOnly(origin string) string {
	parsed, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

func (a *App) activatePendingAdminPasskey(ctx context.Context, adminID string, pending pendingPasskey) error {
	record, err := pendingPasskeyRecord(pending)
	if err != nil {
		return fmt.Errorf("decode pending passkey: %w", err)
	}
	hashes := make([]string, len(pending.RecoveryKeys))
	for i, recovery := range pending.RecoveryKeys {
		hashes[i] = service.HashToken(strings.ToUpper(recovery))
	}
	if len(hashes) != 10 {
		return errors.New("pending passkey recovery keys are incomplete")
	}
	return a.Store.EnableAdminPasskey(ctx, adminID, record, hashes)
}

func (a *App) acknowledgeAdminPasskey(ctx context.Context, adminID string) (bool, error) {
	a.loginMu.Lock()
	key := ""
	var pending pendingPasskey
	for candidateKey, candidate := range a.pendingPasskeys {
		if candidate.AdminID == adminID && candidate.Purpose == "ack" {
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
	if err := a.activatePendingAdminPasskey(ctx, adminID, pending); err != nil {
		return false, err
	}
	a.loginMu.Lock()
	delete(a.pendingPasskeys, key)
	a.loginMu.Unlock()
	return true, nil
}

func (a *App) adminPasskeyPageAction(w http.ResponseWriter, r *http.Request, admin store.Admin) {
	session, _, ok := a.currentAdmin(r)
	if !ok || parseLimitedForm(w, r, 8192, "current_password") != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "The security settings form expired. Reload the page and try again.", http.StatusForbidden)
		return
	}
	id := chi.URLParam(r, "id")
	var err error
	switch {
	case strings.HasSuffix(r.URL.Path, "/rename"):
		name := strings.TrimSpace(r.FormValue("name"))
		if len(name) < 1 || len(name) > 100 {
			http.Error(w, "Passkey name must contain 1 to 100 characters.", http.StatusUnprocessableEntity)
			return
		}
		err = a.Store.RenameAdminPasskey(r.Context(), admin.ID, id, name)
	case strings.HasSuffix(r.URL.Path, "/revoke"):
		err = a.Store.DeleteAdminPasskey(r.Context(), admin.ID, id)
	case strings.HasSuffix(r.URL.Path, "/delete"):
		if !service.VerifyPassword(admin.PasswordHash, r.FormValue("current_password")) {
			http.Error(w, "Current password could not be verified.", http.StatusForbidden)
			return
		}
		err = a.Store.DeleteAdminPasskey(r.Context(), admin.ID, id)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		a.internalError(w, r, err)
		return
	}
	http.Redirect(w, r, a.adminSecurityPath(admin.Username), http.StatusSeeOther)
}

func (a *App) adminPasskeyPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if username := chi.URLParam(r, "admin_username"); username != "" && username != admin.Username {
		http.NotFound(w, r)
		return
	}
	csrf := a.adminCSRFCookie(w, r, session)
	if csrf == "" {
		a.internalError(w, r, errors.New("administrator CSRF token is unavailable"))
		return
	}
	records, err := a.Store.AdminPasskeys(r.Context(), admin.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body strings.Builder
	page := struct {
		AdminPath   string
		Username    string
		CSRF        string
		APIVersion  string
		Passkeys    []store.PasskeyRecord
		TOTPEnabled bool
	}{a.configSnapshot().Server.AdminPath, admin.Username, csrf, a.configSnapshot().Server.APIVersion, records, len(admin.TOTPSecret) > 0}
	err = template.Must(template.New("admin-passkey-security").Parse(`<section class="section-card" aria-labelledby="security-totp-heading"><h2 id="security-totp-heading">Authenticator app</h2>{{if .TOTPEnabled}}<p role="status">TOTP is enabled.</p><form method="post" action="/server/{{.AdminPath}}/{{.Username}}/profile/security/totp/disable"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="disable-password">Current password</label><input class="input" id="disable-password" name="password" type="password" autocomplete="current-password" required><label for="disable-totp">Current authenticator code or recovery key</label><input class="input" id="disable-totp" name="totp" required autocomplete="one-time-code"><button class="btn btn-danger" type="submit">Disable authenticator</button></form><form method="post" action="/server/{{.AdminPath}}/{{.Username}}/profile/security/totp/recovery-keys"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="regen-password">Current password</label><input class="input" id="regen-password" name="password" type="password" autocomplete="current-password" required><label for="regen-totp">Current authenticator code</label><input class="input" id="regen-totp" name="totp" required autocomplete="one-time-code"><button class="btn btn-secondary" type="submit">Regenerate recovery keys</button></form>{{else}}<p>TOTP is not enabled.</p><p><a class="btn btn-primary" href="/server/{{.AdminPath}}/{{.Username}}/profile/security/totp/setup">Set up authenticator</a></p>{{end}}</section><section class="section-card" aria-labelledby="passkeys-heading"><h2 id="passkeys-heading">Passkeys</h2><p>Passkeys let you sign in with a device authenticator or security key. Use a distinct name for each device.</p>{{if .Passkeys}}<ul>{{range .Passkeys}}<li><form method="post" action="/server/{{$.AdminPath}}/{{$.Username}}/profile/security/passkey/{{.ID}}/rename"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><label for="passkey-{{.ID}}">Passkey name</label><input class="input" id="passkey-{{.ID}}" name="name" value="{{.Name}}" maxlength="100" required><button class="btn btn-secondary" type="submit">Rename</button></form><form method="post" action="/server/{{$.AdminPath}}/{{$.Username}}/profile/security/passkey/{{.ID}}/delete"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><label for="delete-passkey-{{.ID}}">Current password</label><input class="input" id="delete-passkey-{{.ID}}" name="current_password" type="password" autocomplete="current-password" required><button class="btn btn-danger" type="submit">Delete {{.Name}}</button></form></li>{{end}}</ul>{{else}}<p>No passkeys are registered.</p>{{end}}<h3>Register a passkey</h3><form id="passkey-registration" data-setup-url="/api/{{.APIVersion}}/server/{{.AdminPath}}/{{.Username}}/profile/security/passkey/setup" data-register-url="/api/{{.APIVersion}}/server/{{.AdminPath}}/{{.Username}}/profile/security/passkey/register" data-ack-url="/api/{{.APIVersion}}/server/{{.AdminPath}}/{{.Username}}/profile/security/recovery-keys/ack" data-csrf="{{.CSRF}}"><label for="passkey-password">Current password</label><input class="input" id="passkey-password" name="password" type="password" autocomplete="current-password" required><label for="passkey-name">Passkey name</label><input class="input" id="passkey-name" name="name" maxlength="100" required><button class="btn btn-primary" type="submit">Register passkey</button><p id="passkey-status" role="status" aria-live="polite"></p><div id="recovery-key-ack" hidden><p>Save these recovery keys now. They will not be shown again.</p><ol id="recovery-key-list"></ol><label><input id="recovery-key-saved" type="checkbox"> I have saved my recovery keys.</label><button id="recovery-key-continue" class="btn btn-primary" type="button" disabled>Continue</button></div></form><noscript><p>Passkey registration requires JavaScript support in the browser. TOTP remains available above as a server-rendered setup flow.</p></noscript><script defer src="/static/js/app.js"></script></section>`)).Execute(&body, page)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	sessions, err := a.Store.AdminSessionsForAdmin(r.Context(), admin.ID, time.Now())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	appendAdminSessionSection(&body, sessions, session.TokenHash, csrf, a.configSnapshot().Server.AdminPath, admin.Username)
	a.writeAdminUserForm(w, r, userPageData{Title: "Account security", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) passkeyLoginChallenge(w http.ResponseWriter, r *http.Request) {
	if !allowLoginRequest(w, r, a) {
		return
	}
	var input struct {
		PartialToken string `json:"partial_token"`
	}
	decoder := newRequestJSONDecoder(http.MaxBytesReader(w, r.Body, 8192))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil && !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid passkey sign-in request.")
		return
	}
	if input.PartialToken == "" {
		if cookie, err := r.Cookie(partialSessionCookie); err == nil {
			input.PartialToken = cookie.Value
		}
	}
	purpose, partialHash := "login", ""
	if input.PartialToken != "" {
		if len(input.PartialToken) > 128 {
			writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Passkey sign-in failed.")
			return
		}
		partialHash = service.HashToken(input.PartialToken)
		if _, err := a.Store.PartialSessionByHash(r.Context(), partialHash); err != nil {
			writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Passkey sign-in failed.")
			return
		}
		purpose = "twofa"
	}
	instance, _, origin, err := a.webAuthnForRequest(r)
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "WEBAUTHN_UNAVAILABLE", "Passkey sign-in requires a trusted HTTPS origin.")
		return
	}
	options, session, err := instance.BeginDiscoverableLogin(webauthn.WithLoginOrigin(origin))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	data, err := json.Marshal(session)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	id, key, err := newPasskeyCeremonyID()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.storePendingPasskey(key, pendingPasskey{SessionData: data, Origin: origin, Purpose: purpose, PartialTokenHash: partialHash, ExpiresAt: time.Now().Add(5 * time.Minute)})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"ceremony_id": id, "options": options}})
}

func allowLoginRequest(w http.ResponseWriter, r *http.Request, a *App) bool {
	key := a.clientIP(r)
	allowed, retry := a.allowLogin(key)
	if !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeAPIError(w, http.StatusTooManyRequests, "RATE_LIMITED", "Too many sign-in attempts.")
		return false
	}
	return true
}

func (a *App) passkeyLoginVerify(w http.ResponseWriter, r *http.Request) {
	var input struct {
		CeremonyID string          `json:"ceremony_id"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := decodeAdminSecurityJSON(w, r, &input); err != nil || len(input.Credential) == 0 || len(input.Credential) > 65536 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid passkey sign-in response.")
		return
	}
	key := service.HashToken(input.CeremonyID)
	a.loginMu.Lock()
	pending, exists := a.pendingPasskeys[key]
	if exists {
		delete(a.pendingPasskeys, key)
	}
	a.loginMu.Unlock()
	if !exists || (pending.Purpose != "login" && pending.Purpose != "twofa") || !pending.ExpiresAt.After(time.Now()) {
		writeAPIError(w, http.StatusGone, "EXPIRED", "Passkey sign-in expired. Start again.")
		return
	}
	var session webauthn.SessionData
	if err := json.Unmarshal(pending.SessionData, &session); err != nil {
		a.internalError(w, r, err)
		return
	}
	instance, rpID, origin, err := a.webAuthnForRequest(r)
	if err != nil || origin != pending.Origin {
		writeAPIError(w, http.StatusForbidden, "ORIGIN_MISMATCH", "Passkey sign-in must finish on the origin where it started.")
		return
	}
	request, err := requestWithCredentialJSON(r, input.Credential)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid passkey sign-in response.")
		return
	}
	var matchedAdmin store.Admin
	var matchedUser store.User
	var matchedOwnerType string
	var matchedRecord store.PasskeyRecord
	callback := func(rawID, userHandle []byte) (webauthn.User, error) {
		credentialID := base64.RawURLEncoding.EncodeToString(rawID)
		adminID, record, err := a.Store.AdminPasskeyOwner(r.Context(), credentialID)
		if err == nil {
			if record.RPID != rpID || !hmac.Equal(userHandle, a.webAuthnUserHandle("admin", adminID)) {
				return nil, errors.New("passkey owner or relying party did not match")
			}
			matchedAdmin, err = a.Store.AdminByID(r.Context(), adminID)
			if err != nil {
				return nil, err
			}
			if matchedAdmin.Disabled || a.adminRecoveryPending(r.Context(), matchedAdmin.ID) {
				return nil, errors.New("disabled administrator passkey owner")
			}
			matchedRecord = record
			matchedOwnerType = "admin"
			user, err := a.adminWebAuthnUser(r.Context(), matchedAdmin, rpID)
			if err != nil {
				return nil, err
			}
			return user, nil
		}
		userID, userRecord, userErr := a.Store.UserPasskeyOwner(r.Context(), credentialID)
		if userErr != nil {
			return nil, userErr
		}
		if userRecord.RPID != rpID || !hmac.Equal(userHandle, a.webAuthnUserHandle("user", userID)) {
			return nil, errors.New("passkey owner or relying party did not match")
		}
		matchedUser, userErr = a.Store.UserByID(r.Context(), userID)
		if userErr != nil || matchedUser.Suspended || !matchedUser.Verified {
			return nil, errors.New("user account is unavailable")
		}
		matchedRecord = userRecord
		matchedOwnerType = "user"
		user, userErr := a.regularWebAuthnUser(r.Context(), matchedUser, rpID)
		if userErr != nil {
			return nil, userErr
		}
		return user, nil
	}
	_, credential, err := instance.FinishPasskeyLogin(callback, session, request)
	if err != nil {
		if matchedUser.ID != "" {
			a.recordModerationUserActivity(r.Context(), matchedUser.ID, "login_failure", "failure")
		}
		a.recordAuthentication("passkey", "failed")
		a.recordLoginFailureAndMaybeBlock(r, a.clientIP(r))
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Passkey sign-in failed.")
		return
	}
	if credential == nil || credential.Authenticator.CloneWarning || matchedRecord.ID == "" || matchedOwnerType == "" {
		if matchedUser.ID != "" {
			a.recordModerationUserActivity(r.Context(), matchedUser.ID, "login_failure", "failure")
		}
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Passkey sign-in failed.")
		return
	}
	if matchedRecord.SignCount > 0 && credential.Authenticator.SignCount <= matchedRecord.SignCount {
		if matchedOwnerType == "user" {
			a.recordModerationUserActivity(r.Context(), matchedUser.ID, "login_failure", "failure")
		}
		a.recordAudit(r, audit.Entry{Event: "security.passkey_clone_warning", Category: "authentication", Severity: "critical", Actor: audit.Actor{Type: "anonymous"}, Result: "failure"})
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Passkey sign-in failed.")
		return
	}
	updated, err := json.Marshal(credential)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var updateErr error
	if matchedOwnerType == "admin" {
		updateErr = a.Store.UpdateAdminPasskeyCredential(r.Context(), matchedAdmin.ID, matchedRecord.ID, matchedRecord.SignCount, credential.Authenticator.SignCount, time.Now().Unix(), updated)
	} else {
		updateErr = a.Store.UpdateUserPasskeyCredential(r.Context(), matchedUser.ID, matchedRecord.ID, matchedRecord.SignCount, credential.Authenticator.SignCount, time.Now().Unix(), updated)
	}
	if updateErr != nil {
		a.internalError(w, r, updateErr)
		return
	}
	if matchedOwnerType == "user" {
		a.recordModerationUserActivity(r.Context(), matchedUser.ID, "login_success", "success")
	}
	if pending.Purpose == "twofa" {
		partial, consumeErr := a.Store.ConsumePartialSession(r.Context(), pending.PartialTokenHash)
		if consumeErr != nil || partial.AccountType != matchedOwnerType || (matchedOwnerType == "admin" && partial.AccountID != matchedAdmin.ID) || (matchedOwnerType == "user" && partial.AccountID != matchedUser.ID) {
			writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Passkey sign-in failed.")
			return
		}
		a.recordAudit(r, audit.Entry{Event: "auth.partial_token_consumed", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: matchedOwnerType, ID: partial.AccountID}, Result: "success", Details: map[string]any{"method": "passkey"}})
		a.recordAudit(r, audit.Entry{Event: matchedOwnerType + ".login", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: matchedOwnerType, ID: partial.AccountID}, Result: "success", Details: map[string]any{"mfa_used": true, "method": "passkey"}})
		a.recordAuthentication("2fa", "success")
		a.clearLoginFailure(a.clientIP(r))
		if strings.HasPrefix(r.URL.Path, "/api/") {
			a.writeAuthenticatedLoginToken(w, r, matchedOwnerType, partial.AccountID)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: partialSessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: a.sessionCookieSecure(r), SameSite: a.sessionSameSite()})
		if matchedOwnerType == "admin" {
			if err := a.startSession(w, r, matchedAdmin); err != nil {
				a.internalError(w, r, err)
				return
			}
			http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath, http.StatusSeeOther)
			return
		}
		if err := a.createUserSession(w, r, matchedUser); err != nil {
			a.internalError(w, r, err)
			return
		}
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}
	a.clearLoginFailure(a.clientIP(r))
	a.recordAuthentication("passkey", "success")
	actor := audit.Actor{Type: matchedOwnerType, ID: matchedAdmin.ID}
	if matchedOwnerType == "user" {
		actor.ID = matchedUser.ID
		a.notifyUserLoginIfNew(r.Context(), r, matchedUser)
	}
	a.recordAudit(r, audit.Entry{Event: matchedOwnerType + ".login", Category: "authentication", Severity: "info", Actor: actor, Result: "success", Details: map[string]any{"mfa_used": true, "method": "passkey"}})
	if strings.HasPrefix(r.URL.Path, "/server/") {
		if matchedOwnerType == "admin" {
			if err := a.startSession(w, r, matchedAdmin); err != nil {
				a.internalError(w, r, err)
				return
			}
			http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath, http.StatusSeeOther)
			return
		}
		if err := a.createUserSession(w, r, matchedUser); err != nil {
			a.internalError(w, r, err)
			return
		}
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}
	if matchedOwnerType == "admin" {
		a.issueAdminPasskeyAPIToken(w, r, matchedAdmin)
		return
	}
	a.issueUserPasskeyAPIToken(w, r, matchedUser)
}

func (a *App) issueAdminPasskeyAPIToken(w http.ResponseWriter, r *http.Request, admin store.Admin) {
	secret, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	secret = "adm_" + secret
	expires := time.Now().Add(24 * time.Hour)
	name := "passkey-login-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if err := a.Store.CreateAdminAPIToken(r.Context(), store.AdminAPIToken{AdminID: admin.ID, Name: name, TokenHash: service.HashToken(secret), TokenPrefix: secret[:8], TokenLast4: secret[len(secret)-4:], Scope: "global", ExpiresAt: &expires}); err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"token": secret, "token_type": "Bearer", "expires_at": expires.UTC(), "admin": map[string]string{"id": admin.ID, "username": admin.Username}}})
}

func (a *App) issueUserPasskeyAPIToken(w http.ResponseWriter, r *http.Request, user store.User) {
	secret, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	secret = "usr_" + secret
	expires := time.Now().Add(24 * time.Hour)
	if err := a.Store.CreateUserAPIToken(r.Context(), store.UserAPIToken{UserID: user.ID, Name: "passkey-login-" + strconv.FormatInt(time.Now().UnixNano(), 10), TokenHash: service.HashToken(secret), TokenPrefix: secret[:8], TokenLast4: secret[len(secret)-4:], Scope: "global", ExpiresAt: &expires}); err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"access_token": secret, "token_type": "Bearer", "expires_at": expires.UTC(), "user": map[string]string{"id": user.ID, "username": user.Username}}})
}

func (a *App) passkeyRecoveryAcknowledgement(w http.ResponseWriter, r *http.Request, session store.Session, admin store.Admin) bool {
	if handled, err := a.acknowledgeAdminPasskey(r.Context(), admin.ID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "Passkey confirmation expired. Start registration again.", http.StatusGone)
		} else {
			a.internalError(w, r, err)
		}
		return true
	} else if handled {
		a.recordAudit(r, audit.Entry{Event: "admin.passkey_registered", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Result: "success"})
		http.Redirect(w, r, a.adminSecurityPath(admin.Username), http.StatusSeeOther)
		return true
	}
	return false
}
