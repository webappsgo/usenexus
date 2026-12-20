package server

import (
	"crypto/hmac"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

// userReauthenticate verifies a password and, when enrolled, a second factor.
func (a *App) userReauthenticate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	if _, ok := r.Context().Value(organizationTokenContextKey{}).(organizationTokenPrincipal); ok {
		writeReauthRequired(w)
		return
	}
	_, user, ok := a.userSecurityAPIAuthorize(w, r)
	if !ok {
		return
	}
	var input struct {
		Password     string `json:"password" secret:"true"`
		SecondFactor *struct {
			Type      string          `json:"type"`
			Proof     json.RawMessage `json:"proof"`
			Challenge string          `json:"challenge_id"`
		} `json:"second_factor"`
	}
	if err := decodeAdminSecurityJSON(w, r, &input); err != nil || len(input.Password) > 1024 || !service.VerifyPassword(user.PasswordHash, input.Password) {
		writeReauthRequired(w)
		return
	}
	fingerprint := a.userDataSessionFingerprint(r, user.ID)
	if fingerprint == "" {
		writeReauthRequired(w)
		return
	}
	encryptedTOTP, totpEnabled, err := a.Store.UserTOTPSecret(r.Context(), user.ID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	passkeys, err := a.Store.UserPasskeys(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	enrolled := totpEnabled || len(passkeys) > 0
	validFactor := false
	if enrolled {
		if input.SecondFactor == nil {
			writeReauthRequired(w)
			return
		}
		switch input.SecondFactor.Type {
		case "totp", "recovery_key":
			if input.SecondFactor.Challenge != "" || len(input.SecondFactor.Proof) == 0 || input.SecondFactor.Type == "totp" && !totpEnabled {
				writeReauthRequired(w)
				return
			}
			var proof string
			if json.Unmarshal(input.SecondFactor.Proof, &proof) != nil || len(proof) > 512 {
				writeReauthRequired(w)
				return
			}
			if input.SecondFactor.Type == "totp" {
				secret, _, err := a.decryptInstallationSecret(r.Context(), encryptedTOTP)
				validFactor = err == nil && service.VerifyTOTP(string(secret), strings.ToUpper(strings.TrimSpace(proof)), time.Now())
			} else {
				validFactor, err = a.Store.ConsumeUserRecoveryKey(r.Context(), user.ID, service.HashToken(strings.ToUpper(strings.TrimSpace(proof))))
				if err != nil {
					a.internalError(w, r, err)
					return
				}
			}
		case "passkey":
			if len(input.SecondFactor.Proof) == 0 || input.SecondFactor.Challenge == "" {
				writeReauthRequired(w)
				return
			}
			validFactor = a.verifyUserReauthPasskey(r, user, fingerprint, input.SecondFactor.Challenge, input.SecondFactor.Proof)
		default:
			writeReauthRequired(w)
			return
		}
	} else if input.SecondFactor != nil {
		writeReauthRequired(w)
		return
	}
	if !validFactor && enrolled {
		writeReauthRequired(w)
		return
	}
	expires := time.Now().UTC().Add(15 * time.Minute)
	if err := a.Store.SaveUserReauthProof(r.Context(), user.ID, fingerprint, expires); err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"verified": true, "expires_at": expires.Format(time.RFC3339)})
}

// userReauthenticatePasskeyChallenge issues a single-use, session-bound assertion challenge.
func (a *App) userReauthenticatePasskeyChallenge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	if _, ok := r.Context().Value(organizationTokenContextKey{}).(organizationTokenPrincipal); ok {
		writeReauthRequired(w)
		return
	}
	_, user, ok := a.userSecurityAPIAuthorize(w, r)
	if !ok {
		return
	}
	fingerprint := a.userDataSessionFingerprint(r, user.ID)
	passkeys, err := a.Store.UserPasskeys(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if fingerprint == "" || len(passkeys) == 0 {
		writeReauthRequired(w)
		return
	}
	instance, _, origin, err := a.webAuthnForRequest(r)
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, "REAUTHENTICATION_REQUIRED", "Fresh identity verification is required.")
		return
	}
	options, ceremony, err := instance.BeginDiscoverableLogin(webauthn.WithLoginOrigin(origin), webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	sessionData, err := json.Marshal(ceremony)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	id, key, err := newPasskeyCeremonyID()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.storePendingPasskey(key, pendingPasskey{UserID: user.ID, SessionData: sessionData, Origin: origin, Purpose: "user-reauth", PartialTokenHash: fingerprint, ExpiresAt: time.Now().Add(5 * time.Minute)})
	writeJSON(w, http.StatusOK, map[string]any{"challenge_id": id, "public_key": options})
}

func (a *App) verifyUserReauthPasskey(r *http.Request, user store.User, fingerprint, challengeID string, proof json.RawMessage) bool {
	if len(proof) > 65536 {
		return false
	}
	key := service.HashToken(challengeID)
	a.loginMu.Lock()
	pending, exists := a.pendingPasskeys[key]
	if exists {
		delete(a.pendingPasskeys, key)
	}
	a.loginMu.Unlock()
	if !exists || pending.Purpose != "user-reauth" || pending.UserID != user.ID || pending.PartialTokenHash != fingerprint || !pending.ExpiresAt.After(time.Now()) {
		return false
	}
	var ceremony webauthn.SessionData
	if json.Unmarshal(pending.SessionData, &ceremony) != nil {
		return false
	}
	instance, rpID, origin, err := a.webAuthnForRequest(r)
	if err != nil || origin != pending.Origin {
		return false
	}
	request, err := requestWithCredentialJSON(r, proof)
	if err != nil {
		return false
	}
	var record store.PasskeyRecord
	callback := func(rawID, userHandle []byte) (webauthn.User, error) {
		credentialID := base64.RawURLEncoding.EncodeToString(rawID)
		ownerID, ownedRecord, err := a.Store.UserPasskeyOwner(r.Context(), credentialID)
		if err != nil || ownerID != user.ID || ownedRecord.RPID != rpID || !hmac.Equal(userHandle, a.webAuthnUserHandle("user", user.ID)) {
			return nil, errors.New("passkey owner or relying party mismatch")
		}
		record = ownedRecord
		return a.regularWebAuthnUser(r.Context(), user, rpID)
	}
	_, credential, err := instance.FinishPasskeyLogin(callback, ceremony, request)
	if err != nil || credential == nil || credential.Authenticator.CloneWarning || (record.SignCount > 0 && credential.Authenticator.SignCount <= record.SignCount) {
		return false
	}
	updated, err := json.Marshal(credential)
	if err != nil || a.Store.UpdateUserPasskeyCredential(r.Context(), user.ID, record.ID, record.SignCount, credential.Authenticator.SignCount, time.Now().Unix(), updated) != nil {
		return false
	}
	return true
}

func writeReauthRequired(w http.ResponseWriter) {
	writeAPIError(w, http.StatusUnauthorized, userDataReauthenticationRequired, "Fresh identity verification is required.")
}
