package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
)

var installationSecretRotationForm = template.Must(template.New("installation-secret-rotation").Parse(`<section class="section-card" aria-labelledby="installation-secret-rotation-heading"><h2 id="installation-secret-rotation-heading">Rotate installation secret</h2><p>The previous secret remains available for seven days while protected data is re-encrypted. Rotation is refused while another rotation is active.</p><form method="post" action="{{.Base}}/secrets/installation_secret/rotate"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label>Current administrator password <input class="input" type="password" name="current_password" autocomplete="current-password" required></label><label>Type ROTATE to confirm <input class="input" name="confirm" pattern="ROTATE" required></label><label>Reason for rotation <textarea class="input" name="reason" minlength="10" maxlength="500" required></textarea></label><button class="btn btn-danger" type="submit">Rotate installation secret</button></form></section>`))

func (a *App) adminSecretRotationAction(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := parseLimitedForm(w, r, 8192, "current_password", "password"); err != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "request verification failed", http.StatusForbidden)
		return
	}
	name := chi.URLParam(r, "name")
	if name != "installation_secret" && name != "encryption_key" {
		http.NotFound(w, r)
		return
	}
	password := r.FormValue("current_password")
	if password == "" {
		password = r.FormValue("password")
	}
	confirm := r.FormValue("confirm")
	reason := strings.TrimSpace(r.FormValue("reason"))
	if admin.ID == "operator" || !service.VerifyPassword(admin.PasswordHash, password) || confirm != "ROTATE" || len(reason) < 10 || len(reason) > 500 {
		a.recordAudit(r, audit.Entry{Event: "security." + name + "_rotation_refused", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Source: a.clientIP(r), Reason: reason, Result: "failure"})
		http.Error(w, "current credentials, confirmation, or reason could not be verified", http.StatusForbidden)
		return
	}
	if name == "installation_secret" {
		if err := a.RotateInstallationSecret(r.Context(), "admin:"+admin.Username, reason, a.clientIP(r)); err != nil {
			a.Logger.Error("installation secret rotation failed", "request_id", RequestIDFromContext(r.Context()), "error", err)
			http.Error(w, "installation secret rotation could not be completed", http.StatusServiceUnavailable)
			return
		}
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/security/keypair?status=Installation+secret+rotated.", http.StatusSeeOther)
		return
	}
	if err := a.RotateEncryptionKey(r.Context(), "admin:"+admin.Username, reason, a.clientIP(r)); err != nil {
		a.Logger.Error("encryption key rotation failed", "request_id", RequestIDFromContext(r.Context()), "error", err)
		http.Error(w, "encryption key rotation could not be completed", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/security/encryption?status=Encryption+key+rotated.", http.StatusSeeOther)
}

// RotateInstallationSecret begins, migrates, and audits an installation-secret rotation.
func (a *App) RotateInstallationSecret(ctx context.Context, actor, reason, source string) error {
	if a.Store == nil {
		return errors.New("installation secret rotation store is unavailable")
	}
	if a.Store.IsDegraded() {
		return errors.New("secret rotation is unavailable while the database is degraded")
	}
	if a.AuditLog == nil {
		return errors.New("installation secret rotation audit writer is unavailable")
	}
	current, err := a.Store.AppSecret(ctx, "installation_secret")
	if err != nil {
		return fmt.Errorf("read current installation secret: %w", err)
	}
	decoded, err := base64.RawStdEncoding.DecodeString(current.Value)
	if err != nil || len(decoded) != 32 {
		return errors.New("stored installation secret is malformed")
	}
	active := a.installationSecret()
	if len(active) != 32 || subtle.ConstantTimeCompare(decoded, active) != 1 {
		clear(decoded)
		return errors.New("loaded installation secret does not match the primary database")
	}
	clear(decoded)
	replacement := make([]byte, 32)
	if _, err := rand.Read(replacement); err != nil {
		return fmt.Errorf("generate replacement installation secret: %w", err)
	}
	encoded := base64.RawStdEncoding.EncodeToString(replacement)
	if err := a.Store.BeginAppSecretRotation(ctx, "installation_secret", encoded, actor, reason, source, time.Now()); err != nil {
		clear(replacement)
		return err
	}
	a.setInstallationSecret(replacement)
	clear(replacement)
	if err := a.RecoverInstallationSecretRotation(ctx, a.AuditLog.Append); err != nil {
		return err
	}
	return nil
}
