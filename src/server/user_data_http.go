package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

const userDataReauthenticationRequired = "REAUTHENTICATION_REQUIRED"

// userDataExportPage serves the signed-in user's server-rendered export and deletion controls.
func (a *App) userDataExportPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	session, user, ok := a.currentUser(r)
	if !ok || user.Suspended || !user.Verified {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		} else {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		}
		return
	}
	if r.Method == http.MethodPost {
		if parseLimitedForm(w, r, 16384) != nil || !a.validUserCSRF(r) || session.UserID != user.ID {
			http.Error(w, "The form expired. Reload and try again.", http.StatusForbidden)
			return
		}
		if !a.verifyUserDataProof(r, user) {
			http.Error(w, "Confirm your password and second factor to continue.", http.StatusUnauthorized)
			return
		}
		fingerprint := a.userDataSessionFingerprint(r, user.ID)
		consumed, err := a.Store.ConsumeUserReauthProof(r.Context(), user.ID, fingerprint, time.Now())
		if err != nil || !consumed {
			http.Error(w, "Confirm your password and second factor to continue.", http.StatusUnauthorized)
			return
		}
		requestID := uuid.NewString()
		now := time.Now().UTC()
		kind := "export"
		request := store.UserDataRequest{ID: requestID, UserID: user.ID, Kind: kind, CreatedAt: now, UpdatedAt: now}
		if r.PostFormValue("request_type") == "delete" || r.URL.Path == "/users/data/delete" {
			if r.PostFormValue("confirm") != "true" {
				http.Error(w, "Explicit confirmation is required.", http.StatusUnprocessableEntity)
				return
			}
			owner, err := a.Store.OwnsOrganization(r.Context(), user.ID)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			if owner {
				http.Error(w, "Transfer organization ownership before requesting account deletion.", http.StatusConflict)
				return
			}
			capabilityBytes := make([]byte, 32)
			if _, err := rand.Read(capabilityBytes); err != nil {
				a.internalError(w, r, err)
				return
			}
			capability := hex.EncodeToString(capabilityBytes)
			request.Kind = "delete"
			request.CapabilityHash = service.HashToken(capability)
			request.CooldownUntil = sql.NullTime{Time: now.Add(24 * time.Hour), Valid: true}
			if err := a.Store.CreateUserDataRequest(r.Context(), request); err != nil {
				a.internalError(w, r, err)
				return
			}
			request.State = "queued"
			a.recordUserDataAudit(r, "compliance.data_deletion_requested", request, request.State, "success", 0)
			a.setClearSiteData(w, "account_delete", "cache", "storage")
			w.Header().Set("Cache-Control", "no-store")
			body := `<p>Your account remains active during the 24-hour cancellation period.</p><p>Save this one-time status capability: <code>` + template.HTMLEscapeString(capability) + `</code></p><a href="/users/data/export">Return to data requests</a>`
			a.userForm(w, r, userPageData{Title: "Deletion request scheduled", Body: template.HTML(body)}, http.StatusAccepted)
			return
		}
		if err := a.Store.CreateUserDataRequest(r.Context(), request); err != nil {
			if errors.Is(err, store.ErrUserDataRequestActive) {
				http.Redirect(w, r, "/users/data/export", http.StatusSeeOther)
				return
			}
			a.internalError(w, r, err)
			return
		}
		request.State = "queued"
		a.recordUserDataAudit(r, "compliance.data_export_requested", request, request.State, "success", 0)
		http.Redirect(w, r, "/users/data/export", http.StatusSeeOther)
		return
	}
	requests, err := a.Store.ListUserDataRequests(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	csrf := ""
	if cookie, err := r.Cookie(userCSRFCookie); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = cookie.Value
	}
	if csrf == "" {
		csrf, err = service.NewSecret(32)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		a.setUserCSRFCookie(w, r, csrf, session.ExpiresAt)
	}
	var body strings.Builder
	fmt.Fprintf(&body, `<p>Exports are encrypted and expire seven days after readiness.</p><form method="post" action="/users/data/export"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="request_type" value="export">`, template.HTMLEscapeString(csrf))
	a.writeUserDataProofFields(&body, "export")
	body.WriteString(`<button type="submit">Request export</button></form><h2>Requests</h2><ul>`)
	for index, request := range requests {
		fmt.Fprintf(&body, `<li>%s: %s`, template.HTMLEscapeString(request.Kind), template.HTMLEscapeString(request.State))
		if request.Kind == "export" && request.State == "ready" {
			fmt.Fprintf(&body, ` — <a href="/users/data/export/%s">Download export</a>`, template.HTMLEscapeString(request.ID))
		}
		if request.Kind == "delete" && request.State == "queued" {
			fmt.Fprintf(&body, `<form method="post" action="/users/data/delete/%s/cancel"><input type="hidden" name="csrf_token" value="%s">`, template.HTMLEscapeString(request.ID), template.HTMLEscapeString(csrf))
			a.writeUserDataProofFields(&body, "cancel-"+strconv.Itoa(index))
			body.WriteString(`<button type="submit">Cancel deletion request</button></form>`)
		}
		body.WriteString(`</li>`)
	}
	body.WriteString(`</ul><h2>Delete account</h2><p>Deletion begins after a 24-hour cancellation period. Transfer organization ownership first.</p><form method="post" action="/users/data/delete"><input type="hidden" name="csrf_token" value="`)
	body.WriteString(template.HTMLEscapeString(csrf))
	body.WriteString(`"><input type="hidden" name="request_type" value="delete"><input type="hidden" name="confirm" value="true">`)
	a.writeUserDataProofFields(&body, "delete")
	body.WriteString(`<button type="submit">Request account deletion</button></form>`)
	a.userForm(w, r, userPageData{Title: "Your data", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) writeUserDataProofFields(body *strings.Builder, prefix string) {
	body.WriteString(`<label for="` + prefix + `-data-password">Current password</label><input id="` + prefix + `-data-password" name="password" type="password" autocomplete="current-password" required><label for="` + prefix + `-data-factor">Authenticator code or recovery key</label><input id="` + prefix + `-data-factor" name="second_factor" type="password" autocomplete="one-time-code">`)
}

func (a *App) verifyUserDataProof(r *http.Request, user store.User) bool {
	if !service.VerifyPassword(user.PasswordHash, r.PostFormValue("password")) {
		return false
	}
	secret, enabled, err := a.Store.UserTOTPSecret(r.Context(), user.ID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false
	}
	passkeys, err := a.Store.UserPasskeys(r.Context(), user.ID)
	if err != nil {
		return false
	}
	if enabled {
		decrypted, err := service.DecryptSecret(a.installationKey, secret)
		if err != nil {
			return false
		}
		if !service.VerifyTOTP(string(decrypted), strings.ToUpper(strings.TrimSpace(r.PostFormValue("second_factor"))), time.Now()) {
			hash := service.HashToken(strings.ToUpper(strings.TrimSpace(r.PostFormValue("second_factor"))))
			consumed, err := a.Store.ConsumeUserRecoveryKey(r.Context(), user.ID, hash)
			if err != nil || !consumed {
				return false
			}
		}
	} else if len(passkeys) != 0 {
		hash := service.HashToken(strings.ToUpper(strings.TrimSpace(r.PostFormValue("second_factor"))))
		consumed, err := a.Store.ConsumeUserRecoveryKey(r.Context(), user.ID, hash)
		if err != nil || !consumed {
			return false
		}
	} else if r.PostFormValue("second_factor") != "" {
		return false
	}
	fingerprint := a.userDataSessionFingerprint(r, user.ID)
	if fingerprint == "" {
		return false
	}
	return a.Store.SaveUserReauthProof(r.Context(), user.ID, fingerprint, time.Now().Add(15*time.Minute)) == nil
}

func (a *App) userDataSessionFingerprint(r *http.Request, userID string) string {
	if cookie, err := r.Cookie(a.userSessionCookieName()); err == nil && cookie.Value != "" {
		return service.HashToken("session:" + service.HashToken(cookie.Value) + ":" + userID)
	}
	if bearer := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")); bearer != "" {
		return service.HashToken("token:" + service.HashToken(bearer) + ":" + userID)
	}
	return ""
}

func (a *App) userDataRequestStatus(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	requestID := strings.TrimSpace(r.PathValue("request_id"))
	if requestID == "" {
		requestID = strings.TrimPrefix(r.URL.Path, "/users/data/requests/")
	}
	request, err := a.Store.UserDataRequest(r.Context(), requestID, user.ID)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.userForm(w, r, userPageData{Title: "Data request status", Message: request.Kind + " request: " + request.State + "."}, http.StatusOK)
}

func (a *App) userDataStatusCapabilityPage(w http.ResponseWriter, r *http.Request) {
	requestID := strings.TrimSpace(r.PathValue("request_id"))
	if requestID == "" {
		parts := strings.Split(strings.TrimSuffix(r.URL.Path, "/status"), "/")
		if len(parts) > 0 {
			requestID = parts[len(parts)-1]
		}
	}
	request, err := a.Store.UserDataRequestByID(r.Context(), requestID)
	if errors.Is(err, sql.ErrNoRows) || request.Kind != "delete" || (request.State != "completed" && request.State != "failed" && request.State != "cancelled") {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost {
		if parseLimitedForm(w, r, 8192) != nil || !a.validPreferenceCSRF(r) {
			http.Error(w, "The form expired. Reload and try again.", http.StatusForbidden)
			return
		}
		request, err = a.Store.ConsumeUserDataStatusCapability(r.Context(), requestID, service.HashToken(r.PostFormValue("capability")), time.Now().UTC())
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "The status capability is invalid, expired, or already used.", http.StatusGone)
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		a.userForm(w, r, userPageData{Title: "Deletion request result", Message: "The account data request is " + request.State + "."}, http.StatusOK)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	csrf := ensurePreferenceCSRF(w, r)
	body := `<p>Enter the one-time capability saved when you requested account deletion.</p><form method="post" action="/users/data/requests/` + template.HTMLEscapeString(requestID) + `/status"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrf) + `"><label for="status-capability">Status capability</label><input id="status-capability" name="capability" type="password" autocomplete="off" required><button type="submit">View deletion result</button></form>`
	a.userForm(w, r, userPageData{Title: "Deletion request status", Body: template.HTML(body)}, http.StatusOK)
}

// userDataExportDownload serves a ready export only to the account that requested it.
func (a *App) userDataExportDownload(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok || user.Suspended || !user.Verified {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	requestID := strings.TrimSpace(r.PathValue("id"))
	if requestID == "" {
		requestID = strings.TrimPrefix(r.URL.Path, "/users/data/export/")
	}
	request, err := a.Store.UserDataRequest(r.Context(), requestID, user.ID)
	if errors.Is(err, sql.ErrNoRows) || request.Kind != "export" {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if request.State != "ready" || !request.ReadyAt.Valid || time.Since(request.ReadyAt.Time) >= 7*24*time.Hour {
		http.Error(w, "Export is not available.", http.StatusGone)
		return
	}
	root, err := filepath.Abs(filepath.Join(a.DataDir, "privacy", "exports"))
	path, pathErr := filepath.Abs(request.FilePath)
	relative, relErr := filepath.Rel(root, path)
	if err != nil || pathErr != nil || relErr != nil || relative == "." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) || relative == ".." {
		a.internalError(w, r, errors.New("stored export path is outside the export directory"))
		return
	}
	ciphertext, err := os.ReadFile(path)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	plaintext, err := service.DecryptSecret(a.installationKey, ciphertext)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="personal-data.json"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(plaintext)
}

func (a *App) userDataDeleteCancel(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if parseLimitedForm(w, r, 16384) != nil || !a.validUserCSRF(r) || session.UserID != user.ID {
		http.Error(w, "The form expired. Reload and try again.", http.StatusForbidden)
		return
	}
	if !a.verifyUserDataProof(r, user) {
		http.Error(w, "Confirm your password and second factor to continue.", http.StatusUnauthorized)
		return
	}
	fingerprint := a.userDataSessionFingerprint(r, user.ID)
	consumed, err := a.Store.ConsumeUserReauthProof(r.Context(), user.ID, fingerprint, time.Now())
	if err != nil || !consumed {
		http.Error(w, "Confirm your password and second factor to continue.", http.StatusUnauthorized)
		return
	}
	err = a.Store.CancelUserDataDeletion(r.Context(), r.PathValue("request_id"), user.ID, time.Now().UTC())
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "The deletion request can no longer be cancelled.", http.StatusConflict)
			return
		}
		a.internalError(w, r, err)
		return
	}
	request := store.UserDataRequest{ID: r.PathValue("request_id"), UserID: user.ID, Kind: "delete", State: "cancelled"}
	a.recordUserDataAudit(r, "compliance.data_deletion_cancelled", request, request.State, "success", 0)
	http.Redirect(w, r, "/users/data/export", http.StatusSeeOther)
}

func (a *App) userDataExportAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.userDataAPIUser(w, r)
	if !ok {
		return
	}
	fingerprint := a.userDataSessionFingerprint(r, user.ID)
	consumed, err := a.Store.ConsumeUserReauthProof(r.Context(), user.ID, fingerprint, time.Now())
	if err != nil || !consumed {
		writeReauthRequired(w)
		return
	}
	now := time.Now().UTC()
	request := store.UserDataRequest{ID: uuid.NewString(), UserID: user.ID, Kind: "export", CreatedAt: now, UpdatedAt: now}
	if err := a.Store.CreateUserDataRequest(r.Context(), request); err != nil {
		if errors.Is(err, store.ErrUserDataRequestActive) {
			requests, listErr := a.Store.ListUserDataRequests(r.Context(), user.ID)
			if listErr == nil {
				for _, active := range requests {
					if active.Kind == "export" && (active.State == "queued" || active.State == "processing") {
						writeJSON(w, http.StatusAccepted, map[string]any{"request_id": active.ID, "status_url": "/api/" + a.configSnapshot().Server.APIVersion + "/users/data/requests/" + active.ID})
						return
					}
				}
			}
		}
		a.internalError(w, r, err)
		return
	}
	request.State = "queued"
	a.recordUserDataAudit(r, "compliance.data_export_requested", request, request.State, "success", 0)
	writeJSON(w, http.StatusAccepted, map[string]any{"request_id": request.ID, "status_url": "/api/" + a.configSnapshot().Server.APIVersion + "/users/data/requests/" + request.ID})
}

func (a *App) userDataDeleteAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.userDataAPIUser(w, r)
	if !ok {
		return
	}
	var input struct {
		Confirm bool `json:"confirm"`
	}
	if err := decodeAdminSecurityJSON(w, r, &input); err != nil || !input.Confirm {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Explicit confirmation is required.")
		return
	}
	fingerprint := a.userDataSessionFingerprint(r, user.ID)
	consumed, err := a.Store.ConsumeUserReauthProof(r.Context(), user.ID, fingerprint, time.Now())
	if err != nil || !consumed {
		writeReauthRequired(w)
		return
	}
	owner, err := a.Store.OwnsOrganization(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if owner {
		writeAPIError(w, http.StatusConflict, "ORG_OWNERSHIP_TRANSFER_REQUIRED", "Transfer organization ownership before requesting account deletion.")
		return
	}
	capabilityBytes := make([]byte, 32)
	if _, err := rand.Read(capabilityBytes); err != nil {
		a.internalError(w, r, err)
		return
	}
	capability := hex.EncodeToString(capabilityBytes)
	now := time.Now().UTC()
	request := store.UserDataRequest{ID: uuid.NewString(), UserID: user.ID, Kind: "delete", CapabilityHash: service.HashToken(capability), CreatedAt: now, UpdatedAt: now, CooldownUntil: sql.NullTime{Time: now.Add(24 * time.Hour), Valid: true}}
	if err := a.Store.CreateUserDataRequest(r.Context(), request); err != nil {
		if errors.Is(err, store.ErrUserDataRequestActive) {
			writeAPIError(w, http.StatusConflict, "REQUEST_ACTIVE", "A deletion request is already active.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	request.State = "queued"
	a.recordUserDataAudit(r, "compliance.data_deletion_requested", request, request.State, "success", 0)
	writeJSON(w, http.StatusAccepted, map[string]any{"request_id": request.ID, "status_url": "/api/" + a.configSnapshot().Server.APIVersion + "/users/data/requests/" + request.ID, "status_capability": capability})
}

func (a *App) userDataRequestAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.userDataAPIUser(w, r)
	if !ok {
		return
	}
	requestID := strings.TrimSpace(r.PathValue("request_id"))
	if requestID == "" {
		requestID = strings.TrimPrefix(r.URL.Path, "/api/"+a.configSnapshot().Server.APIVersion+"/users/data/requests/")
	}
	request, err := a.Store.UserDataRequest(r.Context(), requestID, user.ID)
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Data request not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	data := map[string]any{"request_id": request.ID, "kind": request.Kind, "state": request.State, "created_at": request.CreatedAt, "updated_at": request.UpdatedAt}
	if request.State == "failed" {
		data["error_code"] = request.ErrorCode
	}
	if request.Kind == "export" && request.State == "ready" {
		data["download_url"] = "/api/" + a.configSnapshot().Server.APIVersion + "/users/data/export/" + request.ID
		data["expires_at"] = request.ReadyAt.Time.Add(7 * 24 * time.Hour)
	}
	if request.Kind == "delete" && request.CooldownUntil.Valid && request.State == "queued" {
		data["cooldown_until"] = request.CooldownUntil.Time
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data})
}

func (a *App) userDataDeleteCancelAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.userDataAPIUser(w, r)
	if !ok {
		return
	}
	fingerprint := a.userDataSessionFingerprint(r, user.ID)
	consumed, err := a.Store.ConsumeUserReauthProof(r.Context(), user.ID, fingerprint, time.Now())
	if err != nil || !consumed {
		writeReauthRequired(w)
		return
	}
	requestID := strings.TrimSpace(r.PathValue("request_id"))
	if requestID == "" {
		parts := strings.Split(strings.TrimSuffix(r.URL.Path, "/cancel"), "/")
		if len(parts) > 0 {
			requestID = parts[len(parts)-1]
		}
	}
	if err := a.Store.CancelUserDataDeletion(r.Context(), requestID, user.ID, time.Now().UTC()); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusConflict, "REQUEST_NOT_CANCELLABLE", "The deletion request is no longer queued.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	request := store.UserDataRequest{ID: requestID, UserID: user.ID, Kind: "delete", State: "cancelled"}
	a.recordUserDataAudit(r, "compliance.data_deletion_cancelled", request, request.State, "success", 0)
	writeJSON(w, http.StatusOK, map[string]string{"request_id": requestID, "state": "cancelled"})
}

func (a *App) userDataAPIUser(w http.ResponseWriter, r *http.Request) (store.UserSession, store.User, bool) {
	if _, org := r.Context().Value(organizationTokenContextKey{}).(organizationTokenPrincipal); org {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return store.UserSession{}, store.User{}, false
	}
	session, user, ok := a.userSecurityAPIAuthorize(w, r)
	if !ok || user.Suspended || !user.Verified {
		return store.UserSession{}, store.User{}, false
	}
	return session, user, true
}

// ProcessUserDataExport advances a queued request and writes an encrypted, owner-scoped export file.
func (a *App) ProcessUserDataExport(r *http.Request, requestID string) error {
	return a.processUserDataExport(r.Context(), requestID)
}

func (a *App) processUserDataExport(ctx context.Context, requestID string) error {
	now := time.Now().UTC()
	request, err := a.Store.ClaimUserDataRequest(ctx, requestID, "export", now)
	if err != nil {
		return err
	}
	payload, err := a.buildUserDataExport(ctx, request.UserID)
	if err != nil {
		return a.retryUserDataRequest(ctx, request.ID, "EXPORT_GENERATION_FAILED", err)
	}
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return a.retryUserDataRequest(ctx, request.ID, "EXPORT_GENERATION_FAILED", err)
	}
	ciphertext, err := service.EncryptSecret(a.installationKey, plaintext)
	if err != nil {
		return a.retryUserDataRequest(ctx, request.ID, "EXPORT_ENCRYPTION_FAILED", err)
	}
	root := filepath.Join(a.DataDir, "privacy", "exports")
	if err := os.MkdirAll(root, 0700); err != nil {
		return a.retryUserDataRequest(ctx, request.ID, "EXPORT_STORAGE_FAILED", err)
	}
	if err := os.Chmod(root, 0700); err != nil {
		return a.retryUserDataRequest(ctx, request.ID, "EXPORT_STORAGE_FAILED", err)
	}
	path := filepath.Join(root, request.ID+".enc")
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return a.retryUserDataRequest(ctx, request.ID, "EXPORT_STORAGE_FAILED", err)
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return a.retryUserDataRequest(ctx, request.ID, "EXPORT_STORAGE_FAILED", err)
	}
	if _, err := file.Write(ciphertext); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return a.retryUserDataRequest(ctx, request.ID, "EXPORT_STORAGE_FAILED", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return a.retryUserDataRequest(ctx, request.ID, "EXPORT_STORAGE_FAILED", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return a.retryUserDataRequest(ctx, request.ID, "EXPORT_STORAGE_FAILED", err)
	}
	if err := a.Store.FinishUserDataRequest(ctx, request.ID, "ready", "", path, int64(len(ciphertext)), time.Now().UTC()); err != nil {
		_ = os.Remove(path)
		return err
	}
	request.State = "ready"
	a.recordUserDataAudit(nil, "compliance.data_export_completed", request, request.State, "success", int64(len(ciphertext)))
	return nil
}

func (a *App) retryUserDataRequest(ctx context.Context, requestID, errorCode string, cause error) error {
	if err := a.Store.RetryUserDataRequest(ctx, requestID, errorCode, time.Now().UTC(), false); err != nil {
		return errors.Join(cause, err)
	}
	if a.Logger != nil {
		a.Logger.Warn("user data request scheduled for retry", "request_id", requestID, "error_code", errorCode)
	}
	a.recordTerminalUserDataFailure(ctx, requestID)
	return nil
}

func (a *App) recordTerminalUserDataFailure(ctx context.Context, requestID string) {
	request, err := a.Store.UserDataRequestByID(ctx, requestID)
	if err != nil || request.State != "failed" {
		return
	}
	event := "compliance.data_export_failed"
	if request.Kind == "delete" {
		event = "compliance.data_deletion_failed"
	}
	a.recordUserDataAudit(nil, event, request, request.State, "failure", request.FileSize)
}

func (a *App) processUserDataRequests(ctx context.Context) error {
	if err := a.queueDueModerationDeletions(ctx); err != nil {
		return err
	}
	failed, err := a.Store.RecoverAbandonedUserDataRequests(ctx, time.Now().UTC())
	if err != nil {
		return err
	}
	for _, request := range failed {
		a.recordTerminalUserDataFailure(ctx, request.ID)
	}
	requests, err := a.Store.QueuedUserDataRequests(ctx, time.Now().UTC(), 25)
	if err != nil {
		return err
	}
	var failures []error
	for _, request := range requests {
		var processErr error
		switch request.Kind {
		case "export":
			processErr = a.processUserDataExport(ctx, request.ID)
		case "delete":
			claimed, claimErr := a.Store.ClaimUserDataRequest(ctx, request.ID, "delete", time.Now().UTC())
			if errors.Is(claimErr, sql.ErrNoRows) {
				continue
			}
			if claimErr != nil {
				processErr = claimErr
				break
			}
			processErr = a.removeUserDataExportFiles(ctx, claimed.UserID)
			if processErr == nil {
				processErr = a.Store.CompleteUserDataDeletion(ctx, claimed.ID, claimed.UserID, time.Now().UTC())
			}
			if processErr != nil {
				code := "USER_DATA_DELETION_FAILED"
				permanent := false
				if errors.Is(processErr, store.ErrUserDataDeletionOwnershipTransferRequired) {
					code = "ORG_OWNERSHIP_TRANSFER_REQUIRED"
					permanent = true
				} else if errors.Is(processErr, store.ErrUserDataDeletionRequiresSharedDatabase) {
					code = "MULTI_STORE_DELETION_UNSUPPORTED"
					permanent = true
				}
				retryErr := a.Store.RetryUserDataRequest(ctx, claimed.ID, code, time.Now().UTC(), permanent)
				if retryErr == nil {
					if a.Logger != nil {
						a.Logger.Warn("user data deletion request processed with an error", "request_id", claimed.ID, "error_code", code)
					}
					a.recordTerminalUserDataFailure(ctx, claimed.ID)
					processErr = nil
				} else {
					processErr = errors.Join(processErr, retryErr)
				}
			} else {
				claimed.State = "completed"
				a.recordUserDataAudit(nil, "compliance.data_deletion_completed", claimed, claimed.State, "success", 0)
			}
		default:
			processErr = fmt.Errorf("unsupported user data request kind %q", request.Kind)
		}
		if processErr != nil {
			failures = append(failures, processErr)
		}
	}
	return errors.Join(failures...)
}

func (a *App) removeUserDataExportFiles(ctx context.Context, userID string) error {
	paths, err := a.Store.UserDataExportFiles(ctx, userID)
	if err != nil {
		return err
	}
	root, err := filepath.Abs(filepath.Join(a.DataDir, "privacy", "exports"))
	if err != nil {
		return err
	}
	for _, path := range paths {
		cleanPath, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		if filepath.Dir(cleanPath) != root || filepath.Ext(cleanPath) != ".enc" {
			return errors.New("refusing to remove a user export outside the export directory")
		}
		if err := os.Remove(cleanPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (a *App) queueDueModerationDeletions(ctx context.Context) error {
	if err := a.ensureModerationDeletionSchema(ctx); err != nil {
		return err
	}
	var userIDs []string
	err := a.Store.Read(ctx, store.UsersOwner, func(ctx context.Context, database store.ReadOnlyDatabase) error {
		rows, err := database.QueryContext(ctx, a.Store.Bind(`SELECT user_id FROM user_moderation_deletions WHERE purge_after <= ? ORDER BY purge_after, user_id LIMIT 25`), time.Now().UTC())
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var userID string
			if err := rows.Scan(&userID); err != nil {
				return err
			}
			userIDs = append(userIDs, userID)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, userID := range userIDs {
		ownsOrganization, err := a.Store.OwnsOrganization(ctx, userID)
		if err != nil {
			return err
		}
		if ownsOrganization {
			continue
		}
		now := time.Now().UTC()
		err = a.Store.CreateUserDataRequest(ctx, store.UserDataRequest{ID: uuid.NewString(), UserID: userID, Kind: "delete", CreatedAt: now, UpdatedAt: now})
		if errors.Is(err, store.ErrUserDataRequestActive) {
			continue
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (a *App) cleanupUserDataRequests(ctx context.Context) error {
	paths, err := a.Store.CleanupUserDataRequests(ctx, time.Now().UTC())
	if err != nil {
		return err
	}
	root, err := filepath.Abs(filepath.Join(a.DataDir, "privacy", "exports"))
	if err != nil {
		return err
	}
	var failures []error
	for _, path := range paths {
		cleanPath, absErr := filepath.Abs(path)
		if absErr != nil {
			failures = append(failures, absErr)
			continue
		}
		if filepath.Dir(cleanPath) != root || filepath.Ext(cleanPath) != ".enc" {
			failures = append(failures, errors.New("refusing to remove a user export outside the export directory"))
			continue
		}
		if removeErr := os.Remove(cleanPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			failures = append(failures, removeErr)
			continue
		}
		if clearErr := a.Store.ClearExpiredUserDataExportPath(ctx, path); clearErr != nil {
			failures = append(failures, clearErr)
		}
	}
	return errors.Join(failures...)
}

func (a *App) buildUserDataExport(ctx context.Context, userID string) (map[string]any, error) {
	user, err := a.Store.UserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	owned := make(map[string][]map[string]any)
	owners := []store.DatabaseOwner{store.UsersOwner, store.ServerOwner}
	if a.Store.OwnersShareTransaction() {
		owners = []store.DatabaseOwner{store.UsersOwner}
	}
	for _, owner := range owners {
		tables, err := a.Store.UserDataTables(ctx, owner)
		if err != nil {
			return nil, err
		}
		if err := a.Store.Read(ctx, owner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
			for _, table := range tables {
				if excludedUserDataExportTable(table.Name) {
					continue
				}
				filter, ok := store.UserDataOwnershipFilter(table)
				if !ok {
					continue
				}
				rows, err := db.QueryContext(ctx, a.Store.Bind(`SELECT * FROM `+table.Name+` WHERE `+filter), userID)
				if err != nil {
					return err
				}
				columns, err := rows.Columns()
				if err != nil {
					_ = rows.Close()
					return err
				}
				for rows.Next() {
					values := make([]any, len(columns))
					pointers := make([]any, len(columns))
					for index := range values {
						pointers[index] = &values[index]
					}
					if err := rows.Scan(pointers...); err != nil {
						_ = rows.Close()
						return err
					}
					row := make(map[string]any, len(columns))
					for index, column := range columns {
						if excludedUserDataExportColumn(column) {
							continue
						}
						value := values[index]
						if data, ok := value.([]byte); ok {
							value = string(data)
						}
						row[column] = value
					}
					owned[string(owner)+"."+table.Name] = append(owned[string(owner)+"."+table.Name], row)
				}
				if err := rows.Err(); err != nil {
					_ = rows.Close()
					return err
				}
				if err := rows.Close(); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return map[string]any{"format": 1, "generated_at": time.Now().UTC().Format(time.RFC3339), "profile": user, "owned_resources": owned}, nil
}

func excludedUserDataExportTable(table string) bool {
	table = strings.TrimPrefix(strings.ToLower(table), "usr_")
	table = strings.TrimPrefix(table, "srv_")
	if strings.Contains(table, "audit") || strings.Contains(table, "security_report") || strings.Contains(table, "abuse_report") {
		return true
	}
	switch table {
	case "admin_recovery_keys", "admin_preferences", "admin_notifications", "admins", "passkeys", "totp_secrets", "trusted_devices", "user_moderation_deletions", "user_recovery_keys", "user_reauth_challenges", "user_reauth_proofs", "user_totp_secrets", "tokens":
		return true
	default:
		return false
	}
}

func excludedUserDataExportColumn(column string) bool {
	column = strings.ToLower(column)
	for _, fragment := range []string{"token", "secret", "password", "credential", "private", "cipher", "_hash", "_key", "_pem", "challenge", "file_path", "body_path", "headers", "last_error"} {
		if strings.Contains(column, fragment) {
			return true
		}
	}
	return column == "ip_address" || column == "user_agent"
}
