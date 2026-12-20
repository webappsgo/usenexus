package server

import (
	"encoding/base64"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/common/i18n"
)

type setupPageData struct {
	Lang, Dir, Theme, Action, BasePath, CSRF, Token                  string
	Message, StepName, Username, APIToken                            string
	RecoveryToken                                                    string
	Secret, QRPayload, AcknowledgementID                             string
	BuildStamp, Version                                              string
	RecoveryKeys                                                     []string
	Step                                                             int
	TOTPRequired, TOTPActive, ShowTokenEntry, Completed, Unavailable bool
	RecoveryPending                                                  bool
}

var setupPageTemplate = template.Must(template.New("setup-page").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark light"><title>{{t .Lang "Initial server setup"}} · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/admin.css"><script defer src="/static/js/app.js"></script></head><body><a class="skip-link" href="#main-content">{{t .Lang "Skip to main content"}}</a><a class="skip-link" href="#admin-navigation">{{t .Lang "Skip to navigation"}}</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="{{t .Lang "Toggle administration navigation"}}"><header class="topbar"><label for="nav-toggle" class="nav-toggle" aria-label="{{t .Lang "Toggle administration navigation"}}">☰</label><a href="{{.BasePath}}" class="site-brand">usenexus setup</a></header><div class="grid"><nav id="admin-navigation" class="sidebar" aria-label="{{t .Lang "Administration"}}"><label for="nav-toggle" class="nav-close" aria-label="{{t .Lang "Close administration navigation"}}">{{t .Lang "Close"}}</label><a class="dropdown-item" href="{{.BasePath}}">{{t .Lang "Initial server setup"}}</a></nav><main id="main-content" class="site-main"><div class="container container-sm"><header class="page-header"><h1 class="page-title">{{t .Lang "Initial server setup"}}</h1><p class="page-lead">{{t .Lang "Configure the administrator account and server settings in six steps."}}</p></header>{{if .Message}}<p class="alert alert-danger" role="alert">{{tr .Lang .Message}}</p>{{end}}{{if .Completed}}<section class="section-card" aria-labelledby="setup-complete-heading"><h2 id="setup-complete-heading">{{t .Lang "Setup is complete"}}</h2><p>{{t .Lang "The server setup has already been completed. Sign in to continue to administration."}}</p><a class="btn btn-primary" href="/server/auth/login">{{t .Lang "Sign in"}}</a></section>{{else if .Unavailable}}<section class="section-card" aria-labelledby="setup-unavailable-heading"><h2 id="setup-unavailable-heading">{{t .Lang "Setup is unavailable"}}</h2><p>{{t .Lang "There is no pending setup token. Ask the server operator to rotate the setup token from an interactive terminal."}}</p></section>{{else if .ShowTokenEntry}}<section class="section-card" aria-labelledby="setup-token-heading"><h2 id="setup-token-heading">{{t .Lang "Enter setup token"}}</h2><p>{{t .Lang "Enter the one-time setup token provided by the server operator."}}</p><form method="post" action="{{.BasePath}}"><div class="form-group"><label for="setup-token">{{t .Lang "Setup token"}}</label><input class="input long-string" id="setup-token" name="setup_token" type="password" inputmode="text" autocomplete="off" minlength="32" maxlength="32" pattern="[A-Fa-f0-9]{32}" required></div><button class="btn btn-primary" type="submit">{{t .Lang "Continue"}}</button></form></section>{{else}}<p class="status" role="status">{{tf .Lang "Setup step {step} of 6: {name}" "step" .Step "name" .StepName}}</p>{{if .APIToken}}<section class="section-card" aria-labelledby="setup-api-token-heading"><h2 id="setup-api-token-heading">{{t .Lang "API token created"}}</h2><p>{{t .Lang "Copy this token now. It cannot be shown again."}}</p><label for="setup-api-token">{{t .Lang "Administrator API token"}}</label><textarea class="input api-token" id="setup-api-token" rows="3" readonly>{{.APIToken}}</textarea><button class="btn btn-secondary copy-btn" type="button" data-copy-target="setup-api-token">{{t .Lang "Copy token"}}</button><form method="post" action="{{.BasePath}}/config"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="setup_token" value="{{.Token}}"><label class="form-check"><input type="checkbox" name="token_ack" value="1" required> {{t .Lang "I copied the API token and stored it safely."}}</label><button class="btn btn-primary" type="submit">{{t .Lang "Continue"}}</button></form></section>{{else if .Secret}}<section class="section-card" aria-labelledby="setup-authenticator-heading"><h2 id="setup-authenticator-heading">{{t .Lang "Set up authenticator"}}</h2><p>{{t .Lang "Scan this QR code with an authenticator app, or enter the secret manually. The code expires in 15 minutes."}}</p><img src="data:image/png;base64,{{.QRPayload}}" alt="{{t .Lang "Authenticator setup QR code"}}"><p><label for="totp-secret">{{t .Lang "Authenticator secret"}}</label></p><textarea class="input hash" id="totp-secret" rows="2" readonly>{{.Secret}}</textarea><form method="post" action="{{.BasePath}}/totp/verify"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="setup_token" value="{{.Token}}"><div class="form-group"><label for="totp-code">{{t .Lang "Six-digit authenticator code"}}</label><input class="input" id="totp-code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" minlength="6" maxlength="6" pattern="[0-9]{6}" required></div><button class="btn btn-primary" type="submit">{{t .Lang "Verify authenticator"}}</button></form></section>{{else if .RecoveryKeys}}<section class="section-card" aria-labelledby="setup-recovery-keys-heading"><h2 id="setup-recovery-keys-heading">{{t .Lang "Save recovery keys"}}</h2><p>{{t .Lang "Save these recovery keys somewhere secure. Each key can be used once if you lose access to your authenticator."}}</p><ul class="long-string">{{range .RecoveryKeys}}<li class="hash">{{.}}</li>{{end}}</ul><form method="post" action="{{.BasePath}}/totp/recovery-keys/ack"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="setup_token" value="{{.Token}}"><input type="hidden" name="acknowledgement_id" value="{{.AcknowledgementID}}"><label class="form-check"><input type="checkbox" name="acknowledged" value="1" required> {{t .Lang "I saved these recovery keys."}}</label><button class="btn btn-primary" type="submit">{{t .Lang "Finish authenticator setup"}}</button></form></section>{{else}}<section class="section-card" aria-labelledby="setup-step-heading"><h2 id="setup-step-heading">{{tf .Lang "Setup step {step} of 6: {name}" "step" .Step "name" .StepName}}</h2><form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="setup_token" value="{{.Token}}">{{if eq .Step 1}}<input type="hidden" name="step" value="account"><div class="form-group"><label for="username">{{t .Lang "Administrator username"}}</label><input class="input" id="username" name="username" value="steward" minlength="3" maxlength="64" pattern="[a-zA-Z0-9_-]+" autocomplete="username" required></div><p>{{t .Lang "The username administrator is reserved."}}</p><div class="form-group"><label for="email">{{t .Lang "Administrator email"}}</label><input class="input" id="email" name="email" type="email" maxlength="254" autocomplete="email" required></div><p>{{t .Lang "Choose and confirm a password for the administrator account."}}</p><div class="form-group"><label for="password">{{t .Lang "Password"}}</label><input class="input" id="password" name="password" type="password" minlength="12" maxlength="1024" autocomplete="new-password" required></div><div class="form-group"><label for="password-confirm">{{t .Lang "Confirm password"}}</label><input class="input" id="password-confirm" name="confirm_password" type="password" minlength="12" maxlength="1024" autocomplete="new-password" required></div>{{else if eq .Step 2}}<input type="hidden" name="step" value="token"><button class="btn btn-primary" type="submit">{{t .Lang "Generate API token"}}</button>{{else if eq .Step 3}}<input type="hidden" name="step" value="config"><div class="form-group"><label for="app-name">{{t .Lang "Application name"}}</label><input class="input" id="app-name" name="app_name" maxlength="100" required></div><div class="form-group"><label for="fqdn">{{t .Lang "Domain or FQDN"}}</label><input class="input" id="fqdn" name="fqdn" maxlength="253" autocomplete="url"></div><div class="form-group"><label for="mode">{{t .Lang "Server mode"}}</label><select class="input" id="mode" name="mode" required><option value="production">{{t .Lang "Production"}}</option><option value="development">{{t .Lang "Development"}}</option></select></div><div class="form-group"><label for="timezone">{{t .Lang "Timezone"}}</label><input class="input" id="timezone" name="timezone" value="UTC" required></div><button class="btn btn-primary" type="submit">{{t .Lang "Save server configuration"}}</button>{{else if eq .Step 4}}<input type="hidden" name="step" value="security"><p>{{t .Lang "A backup encryption password is recommended to protect server backups."}}</p><div class="form-group"><label for="backup-password">{{t .Lang "Backup encryption password"}}</label><input class="input" id="backup-password" name="backup_password" type="password" maxlength="4096" autocomplete="new-password"></div><div class="form-group"><label for="backup-password-confirm">{{t .Lang "Confirm backup encryption password"}}</label><input class="input" id="backup-password-confirm" name="confirm_password" type="password" maxlength="4096" autocomplete="new-password"></div><label class="form-check"><input type="checkbox" name="two_factor" value="1"> {{t .Lang "Enable two-factor authentication for this administrator"}}</label><button class="btn btn-primary" type="submit">{{t .Lang "Save security settings"}}</button></form>{{if .TOTPRequired}}<form method="post" action="{{.BasePath}}/totp/setup"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="setup_token" value="{{.Token}}"><button class="btn btn-secondary" type="submit">{{t .Lang "Begin authenticator setup"}}</button></form>{{end}}{{else if eq .Step 5}}<input type="hidden" name="step" value="services"><p>{{t .Lang "Review HTTPS and certificate settings. Leave the defaults when they are already managed by your deployment."}}</p><label class="form-check"><input type="checkbox" name="ssl_enabled" value="1"> {{t .Lang "Enable HTTPS in this application"}}</label><div class="form-group"><label for="ssl-cert">{{t .Lang "Certificate path"}}</label><input class="input long-string" id="ssl-cert" name="ssl_cert" maxlength="4096"></div><div class="form-group"><label for="ssl-key">{{t .Lang "Private key path"}}</label><input class="input long-string" id="ssl-key" name="ssl_key" type="password" maxlength="4096" autocomplete="off"></div><label class="form-check"><input type="checkbox" name="lets_encrypt" value="1"> {{t .Lang "Use Let's Encrypt"}}</label><div class="form-group"><label for="lets-encrypt-email">{{t .Lang "Certificate contact email"}}</label><input class="input" id="lets-encrypt-email" name="lets_encrypt_email" type="email" maxlength="254"></div><div class="form-group"><label for="challenge">{{t .Lang "Certificate challenge"}}</label><select class="input" id="challenge" name="challenge"><option value="http-01">HTTP-01</option><option value="dns-01">DNS-01</option><option value="tls-alpn-01">TLS-ALPN-01</option></select></div><label class="form-check"><input type="checkbox" name="users_enabled" value="1"> {{t .Lang "Enable multi-user accounts"}}</label><button class="btn btn-primary" type="submit">{{t .Lang "Save optional services"}}</button>{{else}}<input type="hidden" name="step" value="complete"><p>{{t .Lang "Review complete. Saving will finish setup. Sign in to continue to server administration."}}</p><button class="btn btn-primary" type="submit">{{t .Lang "Complete setup"}}</button>{{end}}</form></section>{{end}}{{end}}</div></main></div><footer class="admin-footer"><div class="admin-footer-content"><span>usenexus · {{.Version}}</span><span class="admin-footer-separator">·</span><span>{{t .Lang "Initial server setup"}}</span></div></footer></body></html>`))

var setupRecoveryPageTemplate = template.Must(template.New("setup-recovery-page").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark light"><title>{{t .Lang "Administrator credential recovery"}} · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/admin.css"></head><body><a class="skip-link" href="#main-content">{{t .Lang "Skip to main content"}}</a><header class="topbar"><a href="{{.BasePath}}" class="site-brand">usenexus setup</a></header><main id="main-content" class="site-main"><div class="container container-sm"><header class="page-header"><h1 class="page-title">{{t .Lang "Administrator credential recovery"}}</h1></header>{{if .Message}}<p class="alert alert-danger" role="alert">{{tr .Lang .Message}}</p>{{end}}{{if .RecoveryToken}}<section class="section-card" aria-labelledby="recovery-complete-heading"><h2 id="recovery-complete-heading">{{t .Lang "Recovery complete"}}</h2><p>{{t .Lang "Copy this profile token now. It will not be shown again."}}</p><label for="recovery-profile-token">{{t .Lang "Administrator profile token"}}</label><textarea class="input api-token" id="recovery-profile-token" rows="3" readonly>{{.RecoveryToken}}</textarea><button class="btn btn-secondary copy-btn" type="button" data-copy-target="recovery-profile-token">{{t .Lang "Copy token"}}</button><p><a class="btn btn-primary" href="/server/auth/login">{{t .Lang "Continue to sign in"}}</a></p></section>{{else}}<section class="section-card" aria-labelledby="recovery-form-heading"><h2 id="recovery-form-heading">{{t .Lang "Set a new password"}}</h2><p>{{t .Lang "Your administrator account and authenticator remain unchanged. Completing recovery revokes the existing profile token and all administrator sessions."}}</p><form method="post" action="{{.BasePath}}/recovery"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="setup_token" value="{{.Token}}"><div class="form-group"><label for="recovery-password">{{t .Lang "New password"}}</label><input class="input" id="recovery-password" name="password" type="password" minlength="12" maxlength="1024" autocomplete="new-password" required></div><div class="form-group"><label for="recovery-password-confirm">{{t .Lang "Confirm new password"}}</label><input class="input" id="recovery-password-confirm" name="confirm_password" type="password" minlength="12" maxlength="1024" autocomplete="new-password" required></div><button class="btn btn-primary" type="submit">{{t .Lang "Recover administrator credentials"}}</button></form></section>{{end}}</div></main></body></html>`))

func (a *App) setupPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	basePath := r.URL.Path
	if suffix := "/token"; strings.HasSuffix(basePath, suffix) {
		basePath = strings.TrimSuffix(basePath, suffix)
	}
	if suffix := "/recovery"; strings.HasSuffix(basePath, suffix) {
		basePath = strings.TrimSuffix(basePath, suffix)
	}
	for _, step := range []string{"account", "config", "security", "services", "complete"} {
		suffix := "/" + step
		if strings.HasSuffix(basePath, suffix) {
			basePath = strings.TrimSuffix(basePath, suffix)
			break
		}
	}
	if suffix := "/totp/setup"; strings.HasSuffix(basePath, suffix) {
		basePath = strings.TrimSuffix(basePath, suffix)
	}
	if suffix := "/totp/verify"; strings.HasSuffix(basePath, suffix) {
		basePath = strings.TrimSuffix(basePath, suffix)
	}
	if suffix := "/totp/recovery-keys/ack"; strings.HasSuffix(basePath, suffix) {
		basePath = strings.TrimSuffix(basePath, suffix)
	}
	language := requestLanguage(r)
	data := setupPageData{
		Lang: language, Dir: i18n.Direction(language), Theme: preferenceTheme(r),
		BasePath: basePath, Action: basePath, ShowTokenEntry: true, Step: 1, StepName: "Create administrator account", Version: nonempty(a.version, "devel"), BuildStamp: setupBuildStamp(a.buildDate),
	}
	if r.Method == http.MethodGet {
		if basePath != r.URL.Path {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
			return
		}
		a.setupMu.Lock()
		progress, err := a.loadSetupProgress(r.Context())
		pending := a.currentSetupTokenHash() != ""
		a.setupMu.Unlock()
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		data.Completed = progress.Completed
		data.Unavailable = !progress.Completed && !pending
		data.ShowTokenEntry = !progress.Completed && pending
		if a.currentSetupTokenScope() != "" {
			data.Completed, data.Unavailable, data.ShowTokenEntry = false, false, true
		}
		a.renderSetupPage(w, data)
		return
	}
	if err := parseLimitedForm(w, r, 16384, "password", "password_confirm", "confirm_password", "backup_password", "backup_password_confirm"); err != nil {
		data.Message = "The form could not be read. Please try again."
		a.renderSetupPage(w, data)
		return
	}
	initialEntry := r.URL.Path == basePath
	if !initialEntry && !a.validLoginCSRF(r) {
		a.recordAudit(r, audit.Entry{Event: "security.csrf_failure", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "anonymous"}, Result: "failure", Details: map[string]any{"endpoint": r.URL.Path}})
		data.Message = "The setup form expired. Reload the page and try again."
		a.renderSetupPage(w, data)
		return
	}
	token := r.FormValue("setup_token")
	if !a.validSetupCredential(token) {
		data.Message = "The setup token is invalid."
		a.renderSetupPage(w, data)
		return
	}
	if initialEntry {
		data.CSRF = a.setupPageCSRF(w, r)
	} else {
		data.CSRF = r.PostFormValue("csrf_token")
	}
	data.Token, data.ShowTokenEntry = token, false
	a.setupMu.Lock()
	defer a.setupMu.Unlock()
	scope := a.currentSetupTokenScope()
	if scope == "restore" && initialEntry {
		if err := a.finishSetupRestoreVerification(r); err != nil {
			a.internalError(w, r, err)
			return
		}
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if scope == "credentials" {
		data.RecoveryPending = true
		if initialEntry {
			a.renderSetupRecoveryPage(w, data, http.StatusOK)
			return
		}
		if r.URL.Path != basePath+"/recovery" {
			data.Message = "The recovery form is unavailable. Restart credential recovery and try again."
			a.renderSetupRecoveryPage(w, data, http.StatusConflict)
			return
		}
		password, confirmation := r.FormValue("password"), r.FormValue("confirm_password")
		if password != confirmation {
			data.Message = "Password confirmation does not match."
			a.renderSetupRecoveryPage(w, data, http.StatusUnprocessableEntity)
			return
		}
		recoveryToken, _, err := a.recoverPrimaryAdminCredentials(r, password)
		if err != nil {
			data.Message = passwordChangeErrorMessage(err)
			status := http.StatusUnprocessableEntity
			if !isPasswordChangeValidationError(err) {
				status = http.StatusInternalServerError
			}
			a.renderSetupRecoveryPage(w, data, status)
			return
		}
		data.Token, data.RecoveryToken = "", recoveryToken
		a.renderSetupRecoveryPage(w, data, http.StatusOK)
		return
	}
	progress, err := a.loadSetupProgress(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if progress.Completed {
		data.Completed = true
		data.ShowTokenEntry = false
		data.Token = ""
		a.renderSetupPage(w, data)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/totp/setup") {
		a.setupTOTPPageStart(w, r, data, progress)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/totp/verify") {
		a.setupTOTPPageVerify(w, r, data, progress)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/totp/recovery-keys/ack") {
		a.setupTOTPPageAcknowledge(w, r, data, &progress)
		return
	}
	step := setupPageStep(r.URL.Path, basePath)
	if initialEntry {
		a.renderSetupProgress(w, data, progress, setupStepResponse{})
		return
	}
	if step == "config" && !progress.TokenAck && r.FormValue("token_ack") != "1" {
		replacement, _, replaceErr := a.applySetupStep(r.Context(), progress, "token", setupStepInput{})
		if replaceErr != nil {
			data.Message = "The API token could not be replaced. Try again."
			a.renderSetupProgress(w, data, progress, setupStepResponse{})
			return
		}
		progress, err = a.loadSetupProgress(r.Context())
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		data.Message = "Confirm that you saved the one-time credential before continuing."
		a.renderSetupProgress(w, data, progress, replacement)
		return
	}
	passwordConfirm := r.FormValue("confirm_password")
	if passwordConfirm == "" {
		passwordConfirm = r.FormValue("password_confirm")
	}
	backupPasswordConfirm := r.FormValue("confirm_password")
	if backupPasswordConfirm == "" {
		backupPasswordConfirm = r.FormValue("backup_password_confirm")
	}
	input := setupStepInput{Username: r.FormValue("username"), Email: r.FormValue("email"), Password: r.FormValue("password"), PasswordConfirm: passwordConfirm, AppName: r.FormValue("app_name"), FQDN: r.FormValue("fqdn"), Mode: r.FormValue("mode"), Timezone: r.FormValue("timezone"), BackupPassword: r.FormValue("backup_password"), BackupPasswordConfirm: backupPasswordConfirm, EnableTOTP: r.FormValue("two_factor") == "1" || r.FormValue("enable_totp") == "1", SSLEnabled: r.FormValue("ssl_enabled") == "1", SSLCert: r.FormValue("ssl_cert"), SSLKey: r.FormValue("ssl_key"), LetsEncrypt: r.FormValue("lets_encrypt") == "1", LetsEncryptEmail: r.FormValue("lets_encrypt_email"), Challenge: r.FormValue("challenge"), UsersEnabled: r.FormValue("users_enabled") == "1"}
	response, status, err := a.applySetupStep(r.Context(), progress, step, input)
	if err != nil {
		if status >= http.StatusInternalServerError {
			data.Message = "The setup step could not be saved. Try again."
		} else {
			data.Message = err.Error()
		}
		a.renderSetupProgress(w, data, progress, setupStepResponse{})
		return
	}
	if step == "account" {
		if admin, e := a.Store.AdminByID(r.Context(), progress.AdminID); e == nil {
			a.recordAudit(r, audit.Entry{Event: "admin.created", Category: "users", Severity: "info", Actor: audit.Actor{Type: "anonymous"}, Target: map[string]any{"type": "admin", "id": admin.ID}, Details: map[string]any{"created_by": "initial_setup", "username": admin.Username}, Result: "success"})
		}
	}
	progress, err = a.loadSetupProgress(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if step == "complete" {
		if err := a.finishSetup(r.Context(), &progress); err != nil {
			a.internalError(w, r, err)
			return
		}
		data.Completed, data.Token = true, ""
		a.renderSetupPage(w, data)
		return
	}
	data.Token = token
	a.renderSetupProgress(w, data, progress, response)
}

func (a *App) setupTOTPPageStart(w http.ResponseWriter, r *http.Request, data setupPageData, progress setupProgress) {
	secret, qr, _, err := a.startSetupTOTP(progress)
	if err != nil {
		data.Message = "Authenticator setup could not be started. Try again."
		a.renderSetupProgress(w, data, progress, setupStepResponse{})
		return
	}
	data.Secret, data.QRPayload = secret, qr
	data.Step, data.StepName = 4, "Security settings"
	a.renderSetupPage(w, data)
}

func (a *App) setupTOTPPageVerify(w http.ResponseWriter, r *http.Request, data setupPageData, progress setupProgress) {
	keys, ack, err := a.verifySetupTOTP(progress, r.FormValue("code"))
	if err != nil {
		data.Message = "The authenticator code was not accepted. Check the code and try again."
		a.loginMu.Lock()
		pending := a.totpPending["setup:"+progress.AdminID]
		if pending.Secret != "" && pending.Encrypted == nil && pending.ExpiresAt.After(time.Now()) {
			data.Secret = pending.Secret
			uri := fmt.Sprintf("otpauth://totp/usenexus:%s?secret=%s&issuer=usenexus&digits=6&period=30", progress.AdminUsername, pending.Secret)
			if png, qrErr := qrcode.Encode(uri, qrcode.Medium, 256); qrErr == nil {
				data.QRPayload = base64.StdEncoding.EncodeToString(png)
			}
		}
		a.loginMu.Unlock()
		if data.Secret != "" {
			data.Step, data.StepName = 4, "Security settings"
			a.renderSetupPage(w, data)
			return
		}
		a.renderSetupProgress(w, data, progress, setupStepResponse{})
		return
	}
	data.RecoveryKeys, data.AcknowledgementID = keys, ack
	data.Step, data.StepName = 4, "Security settings"
	a.renderSetupPage(w, data)
}

func (a *App) setupTOTPPageAcknowledge(w http.ResponseWriter, r *http.Request, data setupPageData, progress *setupProgress) {
	if r.FormValue("acknowledged") != "1" {
		data.Message = "Confirm that you saved the recovery keys."
		data.AcknowledgementID = r.FormValue("acknowledgement_id")
		a.loginMu.Lock()
		pending := a.totpPending["setup:"+progress.AdminID]
		if pending.ExpiresAt.After(time.Now()) && len(pending.RecoveryKeys) == 10 {
			data.RecoveryKeys = append([]string(nil), pending.RecoveryKeys...)
		}
		a.loginMu.Unlock()
		data.Step, data.StepName = 4, "Security settings"
		a.renderSetupPage(w, data)
		return
	}
	if err := a.ackSetupTOTP(r.Context(), progress, r.FormValue("acknowledgement_id")); err != nil {
		data.Message = "Recovery key acknowledgment failed or expired. Start authenticator setup again if needed."
		a.renderSetupProgress(w, data, *progress, setupStepResponse{})
		return
	}
	a.recordAudit(r, audit.Entry{Event: "admin.mfa_enabled", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: progress.AdminID}, Details: map[string]any{"method": "totp"}, Result: "success"})
	a.renderSetupProgress(w, data, *progress, setupStepResponse{})
}

func (a *App) setupPageCSRF(w http.ResponseWriter, r *http.Request) string {
	token, err := a.newCSRFToken(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return ""
	}
	a.setCSRFCookie(w, r, token, time.Now().Add(2*time.Hour))
	return token
}

func setupBuildStamp(value string) string {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return value
	}
	return parsed.Local().Format("January 2, 2006 at 15:04:05 MST")
}

func (a *App) renderSetupProgress(w http.ResponseWriter, data setupPageData, progress setupProgress, response setupStepResponse) {
	data.Step, data.Username = progress.Step, progress.AdminUsername
	data.TOTPRequired, data.TOTPActive = progress.TOTPRequired, progress.TOTPActive
	data.StepName = map[int]string{1: "Create administrator account", 2: "Create API token", 3: "Configure server", 4: "Security settings", 5: "Optional services", 6: "Review and complete"}[progress.Step]
	data.APIToken = response.APIToken
	data.Action = setupPageAction(data.BasePath, progress.Step)
	a.renderSetupPage(w, data)
}

func setupPageStep(path, basePath string) string {
	if path == basePath {
		return ""
	}
	step := strings.TrimPrefix(path, basePath+"/")
	if strings.Contains(step, "/") {
		return ""
	}
	switch step {
	case "account", "token", "config", "security", "services", "complete":
		return step
	default:
		return ""
	}
}

func setupPageAction(basePath string, step int) string {
	suffix := map[int]string{1: "/account", 2: "/token", 3: "/config", 4: "/security", 5: "/services", 6: "/complete"}[step]
	return basePath + suffix
}

func (a *App) renderSetupPage(w http.ResponseWriter, data setupPageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := setupPageTemplate.Execute(w, data); err != nil {
		http.Error(w, "The setup page could not be rendered.", http.StatusInternalServerError)
	}
}

func (a *App) renderSetupRecoveryPage(w http.ResponseWriter, data setupPageData, status int) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := setupRecoveryPageTemplate.Execute(w, data); err != nil {
		a.Logger.Error("render administrator credential recovery page", "error", err)
	}
}
