package server

import (
	"errors"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type operatorTokenPageData struct {
	Action, CSRF, Token, MaskedToken, Message string
	HasTOTP, HasPasskey, OperatorSession      bool
}

var operatorTokenPageTemplate = template.Must(template.New("admin-operator-token").Funcs(serverPageTemplateFuncs()).Parse(`<section class="section-card" aria-labelledby="operator-token-heading">
  <h2 id="operator-token-heading">{{t .Lang "Operator token"}}</h2>
  <p>{{t .Lang "The operator token is the server-wide administrator credential. It is stored in secrets.yml and accepted by server administration APIs."}}</p>
  {{if .Message}}<p role="alert" class="error">{{tr .Lang .Message}}</p>{{end}}
  {{if .Token}}<p role="status">{{t .Lang "Copy this token now. It will be shown only once."}}</p><label for="operator-token-value">{{t .Lang "New operator token"}}</label><textarea class="input long-string" id="operator-token-value" rows="3" readonly>{{.Token}}</textarea>{{else}}<p>{{t .Lang "Current token"}}: <code class="long-string">{{.MaskedToken}}</code></p>{{end}}
  <form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}">
    {{if .OperatorSession}}<label for="operator-current-token">{{t .Lang "Current operator token"}}</label><input class="input long-string" id="operator-current-token" name="server_token" type="password" autocomplete="current-password" required>{{else}}<label for="operator-current-password">{{t .Lang "Current administrator password"}}</label><input class="input" id="operator-current-password" name="current_password" type="password" autocomplete="current-password" required>{{end}}
    {{if .HasTOTP}}<label for="operator-totp-code">{{t .Lang "Authenticator code"}}</label><input class="input" id="operator-totp-code" name="totp_code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required>{{else if .HasPasskey}}<label for="operator-recovery-key">{{t .Lang "Passkey recovery key"}}</label><input class="input" id="operator-recovery-key" name="recovery_key" autocomplete="off" maxlength="64" required>{{end}}
    <button class="btn btn-danger" type="submit">{{t .Lang "Regenerate operator token"}}</button>
  </form>
</section><section class="section-card"><h2>{{t .Lang "Encryption key"}}</h2><p>{{t .Lang "The server encryption key protects sensitive data at rest."}}</p><p><a href="/server/{{.AdminPath}}/security/encryption">{{t .Lang "Review encryption key settings"}}</a></p></section>`))

func (a *App) adminSecurityOverviewPage(w http.ResponseWriter, r *http.Request) {
	session, _, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	csrf := ""
	csrf = a.adminCSRFCookie(w, r, session)
	a.renderOperatorTokenPage(w, r, csrf, "", "", http.StatusOK)
}

func (a *App) adminOperatorTokenRegeneratePage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost || parseLimitedForm(w, r, 8192, "current_password") != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "request verification failed", http.StatusForbidden)
		return
	}
	if admin.ID == "operator" {
		if subtleCompare(a.operatorTokenValue(), r.FormValue("server_token")) != 1 {
			a.operatorTokenRotationFailure(w, r, session, admin, "Current credentials could not be verified.", http.StatusForbidden)
			return
		}
	} else if !service.VerifyPassword(admin.PasswordHash, r.FormValue("current_password")) {
		a.operatorTokenRotationFailure(w, r, session, admin, "Current credentials could not be verified.", http.StatusForbidden)
		return
	}
	if admin.ID == "operator" {
		// Operator-token sessions have no account-level second factor.
	} else if len(admin.TOTPSecret) > 0 {
		secret, _, err := a.decryptInstallationSecret(r.Context(), admin.TOTPSecret)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if !service.VerifyTOTP(string(secret), strings.TrimSpace(r.FormValue("totp_code")), time.Now()) {
			a.operatorTokenRotationFailure(w, r, session, admin, "Current credentials could not be verified.", http.StatusForbidden)
			return
		}
	} else if passkeys, err := a.Store.AdminPasskeys(r.Context(), admin.ID); err != nil {
		a.internalError(w, r, err)
		return
	} else if len(passkeys) > 0 {
		valid, consumeErr := a.Store.ConsumeRecoveryKey(r.Context(), admin.ID, service.HashToken(strings.ToUpper(strings.TrimSpace(r.FormValue("recovery_key")))))
		if consumeErr != nil {
			a.internalError(w, r, consumeErr)
			return
		}
		if !valid {
			a.operatorTokenRotationFailure(w, r, session, admin, "Current credentials could not be verified.", http.StatusForbidden)
			return
		}
	}
	if a.ConfigPath == "" {
		a.internalError(w, r, errors.New("server configuration path is unavailable"))
		return
	}
	a.operatorTokenMu.Lock()
	if err := a.Store.DeleteSessionsByAuthMethod(r.Context(), "server_token"); err != nil {
		a.operatorTokenMu.Unlock()
		a.internalError(w, r, err)
		return
	}
	if admin.ID == "operator" {
		if err := a.Store.DeleteAdminSessions(r.Context(), admin.ID); err != nil {
			a.operatorTokenMu.Unlock()
			a.internalError(w, r, err)
			return
		}
	}
	token, err := config.RotateOperatorToken(a.ConfigPath)
	if err == nil {
		a.operatorToken = token
	}
	a.operatorTokenMu.Unlock()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.updateConfig(func(cfg *appConfig) { cfg.Server.OperatorToken = token })
	a.recordAudit(r, audit.Entry{Event: "security.operator_token_regenerated", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
	a.notifyAdmins(r.Context(), "token_regenerated", "security", "Operator token regenerated", "The server operator token was regenerated.", "/server/"+a.configSnapshot().Server.AdminPath+"/security", true)
	a.renderOperatorTokenPage(w, r, "", token, "", http.StatusOK)
}

func (a *App) operatorTokenRotationFailure(w http.ResponseWriter, r *http.Request, session store.Session, admin store.Admin, message string, status int) {
	a.recordAudit(r, audit.Entry{Event: "security.operator_token_regeneration_failed", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "failure"})
	csrf := ""
	csrf = a.adminCSRFCookie(w, r, session)
	a.renderOperatorTokenPage(w, r, csrf, "", message, status)
}

func (a *App) renderOperatorTokenPage(w http.ResponseWriter, r *http.Request, csrf, token, message string, status int) {
	current := a.operatorTokenValue()
	masked := "unavailable"
	if current != "" {
		masked = "••••••••"
	}
	adminID := ""
	operatorSession := false
	if _, admin, ok := a.currentAdmin(r); ok {
		adminID = admin.ID
		operatorSession = admin.ID == "operator"
	}
	hasTOTP, hasPasskey := false, false
	if adminID != "" && adminID != "operator" && a.Store != nil {
		admin, err := a.Store.AdminByID(r.Context(), adminID)
		if err == nil {
			hasTOTP = len(admin.TOTPSecret) > 0
			if passkeys, err := a.Store.AdminPasskeys(r.Context(), admin.ID); err == nil {
				hasPasskey = len(passkeys) > 0
			}
		}
	}
	var body strings.Builder
	data := struct {
		operatorTokenPageData
		Lang, AdminPath string
	}{operatorTokenPageData{Action: "/server/" + a.configSnapshot().Server.AdminPath + "/security/token/regenerate", CSRF: csrf, Token: token, MaskedToken: masked, Message: message, HasTOTP: hasTOTP, HasPasskey: hasPasskey, OperatorSession: operatorSession}, requestLanguage(r), a.configSnapshot().Server.AdminPath}
	if err := operatorTokenPageTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Security", Body: template.HTML(body.String())}, status)
}
