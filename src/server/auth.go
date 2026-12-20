package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/common/adminroute"
	"github.com/webappsgo/usenexus/src/common/i18n"
	nameutil "github.com/webappsgo/usenexus/src/name"

	"github.com/skip2/go-qrcode"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

const adminSessionDuration = 30 * 24 * time.Hour
const adminSessionIdleTimeout = 24 * time.Hour
const adminSessionCookie = "admin_session"

type loginWindow struct {
	Count int
	Until time.Time
}

type pendingTOTP struct {
	Secret                string
	Encrypted             []byte
	RecoveryKeys          []string
	AcknowledgementIDHash string
	Regenerate            bool
	ExpiresAt             time.Time
}

type pendingPasskey struct {
	AdminID               string
	UserID                string
	Username              string
	SessionData           []byte
	Credential            []byte
	RecoveryKeys          []string
	AcknowledgementIDHash string
	Name                  string
	Origin                string
	Purpose               string
	PartialTokenHash      string
	ExpiresAt             time.Time
}

const partialSessionCookie = "usenexus_partial_session"
const defaultPartialSessionTTL = 5 * time.Minute

type authTwoFactorPage struct {
	Message, CSRF, APIVersion, PageLang, PageDir string
	Theme, NextTheme, ThemeIcon, GuestCSRF       string
	ToastDuration, ToastWarningDuration          int
	RuntimeCSSVersion                            string
	Tracking, TrackingNoscript, ConsentBanner    template.HTML
	AnnouncementBanners, HeaderHTML, FooterHTML  template.HTML
}

type authFormData struct {
	Title                               string
	Message                             string
	Action                              string
	Setup                               bool
	CSRF                                string
	Username                            string
	Email                               string
	SetupToken                          string
	AdminPath                           string
	APIVersion                          string
	TOTPRequired                        bool
	Theme                               string
	NextTheme                           string
	ThemeIcon                           string
	GuestCSRF                           string
	PageLang                            string
	PageDir                             string
	ToastDuration, ToastWarningDuration int
	RuntimeCSSVersion                   string
}

var authFormTemplate = template.Must(template.New("auth-form").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html>
<html lang="{{.PageLang}}" dir="{{.PageDir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark light"><title>{{tr .PageLang .Title}} · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/runtime.css?v={{.RuntimeCSSVersion}}"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/public.css"><script defer src="/static/js/app.js"></script></head><body><a class="skip-link" href="#main-content">{{t .PageLang "Skip to main content"}}</a><a class="skip-link" href="#main-navigation">{{t .PageLang "Skip to navigation"}}</a><div id="toast-container" class="toast-container" role="status" aria-label="Notifications" data-toast-duration="{{.ToastDuration}}" data-toast-warning-duration="{{.ToastWarningDuration}}"></div><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="{{t .PageLang "Toggle navigation"}}"><header class="site-header"><a href="/" class="site-brand">usenexus</a><nav id="main-navigation" class="nav-links" aria-label="{{t .PageLang "Main navigation"}}"><a class="nav-link" href="/">{{t .PageLang "Home"}}</a><a class="nav-link" href="/groups">{{t .PageLang "Groups"}}</a></nav><label for="nav-toggle" class="nav-toggle" aria-label="{{t .PageLang "Toggle navigation"}}">☰</label><div class="site-header-actions"><a href="/server/preferences" class="site-header-link">{{t .PageLang "common.preferences"}}</a><form class="theme-toggle-form" action="/server/preferences" method="post"><input type="hidden" name="csrf_token" value="{{.GuestCSRF}}"><input type="hidden" name="theme" value="{{.NextTheme}}"><button class="theme-button" type="submit" aria-label="Switch theme (currently {{.Theme}})" title="Switch theme">{{.ThemeIcon}}</button></form></div></header><div class="nav-panel" id="nav-panel"><label for="nav-toggle" class="nav-close" aria-label="{{t .PageLang "Close menu"}}">Close</label><a class="nav-link" href="/">{{t .PageLang "Home"}}</a><a class="nav-link" href="/groups">{{t .PageLang "Groups"}}</a></div><label for="nav-toggle" class="nav-overlay"></label><main id="main-content" class="site-main"><div class="container container-sm"><header class="page-header"><h1 class="page-title">{{tr .PageLang .Title}}</h1></header>{{if .Message}}<p class="alert alert-danger" role="status">{{tr .PageLang .Message}}</p>{{end}}<section class="section-card" aria-labelledby="auth-form-heading"><h2 id="auth-form-heading">{{if .Setup}}{{t .PageLang "Administrator setup"}}{{else}}{{t .PageLang "Sign in"}}{{end}}</h2><form method="post" action="{{.Action}}" autocomplete="on"><input type="hidden" name="csrf_token" value="{{.CSRF}}">{{if .Setup}}<p>{{t .PageLang "Enter the one-time setup token printed by the server on first start."}}</p><div class="form-group"><label for="setup-token">{{t .PageLang "Setup token"}}</label><input class="input" id="setup-token" name="setup_token" type="password" required autocomplete="off"></div><div class="form-group"><label for="email">{{t .PageLang "Administrator email"}}</label><input class="input" id="email" name="email" type="email" required maxlength="254" autocomplete="email"></div><div class="form-group"><label for="username">{{t .PageLang "Administrator username"}}</label><input class="input" id="username" name="username" type="text" required minlength="3" maxlength="64" pattern="[a-zA-Z0-9_-]+" autocomplete="username"></div><div class="form-group"><label for="password">{{t .PageLang "Password"}}</label><input class="input" id="password" name="password" type="password" required minlength="12" maxlength="1024" autocomplete="new-password"></div><div class="form-group"><label for="password-confirm">{{t .PageLang "Confirm password"}}</label><input class="input" id="password-confirm" name="password_confirm" type="password" required minlength="12" maxlength="1024" autocomplete="new-password"></div>{{else}}<div class="form-group"><label for="username">{{t .PageLang "Username"}}</label><input class="input" id="username" name="username" type="text" maxlength="64" autocomplete="username"></div><div class="form-group"><label for="password">{{t .PageLang "Password"}}</label><input class="input" id="password" name="password" type="password" maxlength="1024" autocomplete="current-password"></div>{{end}}{{if not .Setup}}<div class="form-group"><label for="server-token">{{t .PageLang "Operator token"}}</label><input class="input" id="server-token" name="server_token" type="password" maxlength="256" autocomplete="off"></div><button class="btn btn-secondary" id="passkey-login" type="button" data-challenge-url="/api/{{.APIVersion}}/server/auth/passkey/challenge" data-verify-url="/server/auth/passkey/verify">{{t .PageLang "Sign in with a passkey"}}</button><p id="passkey-login-status" role="status" aria-live="polite"></p><noscript><p>{{t .PageLang "Passkey sign-in requires JavaScript support. Password and authenticator sign-in remain available."}}</p></noscript><p><a href="/server/auth/passkey">{{t .PageLang "Open the passkey sign-in page"}}</a></p>{{end}}<button class="btn btn-primary" type="submit">{{if .Setup}}{{t .PageLang "Create administrator"}}{{else}}{{t .PageLang "Sign in"}}{{end}}</button></form></section></div></main><footer class="site-footer"><nav aria-label="{{t .PageLang "Footer"}}"><a href="/server/about">{{t .PageLang "About"}}</a><a href="/server/help">{{t .PageLang "Help"}}</a><a href="/server/privacy">{{t .PageLang "Privacy"}}</a><a href="/server/terms">{{t .PageLang "Terms"}}</a><a href="/server/preferences">{{t .PageLang "common.preferences"}}</a></nav><span>usenexus</span></footer></body></html>`))

var adminDashboardTemplate = template.Must(template.New("admin-dashboard").Parse(`<!doctype html><html lang="{{.PageLang}}" dir="{{.PageDir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark light"><title>Administration · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/admin.css"></head><body><a class="skip-link" href="#main-content">Skip to main content</a><a class="skip-link" href="#admin-navigation">Skip to navigation</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="Toggle administration navigation"><header class="topbar"><label for="nav-toggle" class="nav-toggle" aria-label="Toggle administration navigation">☰</label><a href="/server/{{.AdminPath}}" class="site-brand">usenexus</a><span class="status status-ok" aria-label="Signed in as {{.Username}}">{{.Username}}</span><form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Sign out</button></form></header><div class="grid"><nav id="admin-navigation" class="sidebar" aria-label="Administration"><label for="nav-toggle" class="nav-toggle" aria-label="Close administration navigation">Close</label><a class="dropdown-item" href="/server/{{.AdminPath}}">Dashboard</a><strong>Server</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/groups">Groups</a><a class="dropdown-item" href="/server/{{.AdminPath}}/users">Users</a><a class="dropdown-item" href="/server/{{.AdminPath}}/domains">Domains</a><a class="dropdown-item" href="/server/{{.AdminPath}}/scheduler">Scheduler</a><a class="dropdown-item" href="/server/{{.AdminPath}}/email">Email</a><a class="dropdown-item" href="/server/{{.AdminPath}}/backup">Backup</a><a class="dropdown-item" href="/server/{{.AdminPath}}/info">Information</a><strong>Security</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/security/ratelimit">Rate limits</a><a class="dropdown-item" href="/server/{{.AdminPath}}/network/geoip">GeoIP</a><a class="dropdown-item" href="/server/{{.AdminPath}}/logs/audit">Audit log</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peers">NNTP peers</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peer-controls">Peer control review</a></nav><main id="main-content" class="site-main"><div class="container container-lg"><header class="page-header"><h1 class="page-title">Server administration</h1></header><section class="section-card" aria-labelledby="dashboard-status"><h2 id="dashboard-status">Server status</h2><p>Signed in as {{.Username}}</p><dl><dt>Status</dt><dd>{{.HealthStatus}}</dd><dt>Uptime</dt><dd>{{.Uptime}}</dd><dt>HTTP requests in the last 24 hours</dt><dd>{{.Requests24h}}</dd><dt>HTTP 5xx responses in the last 24 hours</dt><dd>{{.Errors24h}}</dd></dl></section><section class="section-card" aria-labelledby="dashboard-restart"><h2 id="dashboard-restart">Restart server</h2><p>Restart the service after current requests finish. The service manager will start it again.</p><form method="post" action="/server/{{.AdminPath}}/restart"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label>Type RESTART to confirm <input class="input" name="confirm" required autocomplete="off"></label><button class="btn btn-secondary" type="submit">Restart server</button></form></section><section class="section-card" aria-labelledby="dashboard-scheduled"><h2 id="dashboard-scheduled">Scheduled tasks</h2>{{if .Scheduled}}<ul>{{range .Scheduled}}<li><a href="/server/{{$.AdminPath}}/scheduler/{{.ID}}">{{.Label}}</a> — {{.Status}} — next run {{.NextRun}}</li>{{end}}</ul>{{else}}<p>No upcoming scheduled tasks are available.</p>{{end}}<p><a href="/server/{{.AdminPath}}/scheduler">View all scheduled tasks</a></p></section><section class="section-card" aria-labelledby="dashboard-groups"><h2 id="dashboard-groups">Groups</h2>{{if .Groups}}<ul>{{range .Groups}}<li><a href="/groups/{{.Name}}">{{.Name}}</a> — {{.Visibility}} — articles {{.ArticleLow}}–{{.ArticleHigh}}</li>{{end}}</ul>{{else}}<p>No groups have been created.</p>{{end}}</section><section class="section-card" aria-labelledby="dashboard-listeners"><h2 id="dashboard-listeners">Listeners</h2><ul><li>HTTP: {{.HTTPAddress}}</li><li>NNTP: {{.NNTPAddress}}</li><li>NNTPS: {{.NNTPSAddress}}</li><li>SMTP listeners: {{.SMTPAddress}}</li></ul></section><section class="section-card" aria-labelledby="dashboard-server"><h2 id="dashboard-server">Server</h2><ul><li><a href="/server/healthz">Health</a></li><li><a href="/server/{{.AdminPath}}/info">Server information</a></li><li><a href="/server/{{.AdminPath}}/groups">Group management</a></li><li><a href="/server/{{.AdminPath}}/roles">Regular-user roles</a></li><li><a href="/server/{{.AdminPath}}/scheduler">Scheduled tasks</a></li><li><a href="/server/{{.AdminPath}}/peers">NNTP peers</a></li><li><a href="/server/{{.AdminPath}}/security/ratelimit">Security and rate limits</a></li><li><a href="/server/{{.AdminPath}}/network/geoip">GeoIP country controls</a></li><li><a href="/api/{{.APIVersion}}/server/swagger">OpenAPI</a></li>{{if .EmailEnabled}}<li><a href="/server/{{.AdminPath}}/email/templates">Email templates</a></li><li><a href="/server/{{.AdminPath}}/email">Email and SMTP settings</a></li>{{else}}<li>Email features are disabled. <a href="/server/{{.AdminPath}}/email">Configure SMTP</a>.</li>{{end}}</ul></section></div></main></div><footer class="admin-footer"><div class="admin-footer-content"><span><a href="/server/{{.AdminPath}}/info">usenexus server information</a></span><span class="admin-footer-separator">·</span><span>Server administration</span></div></footer></body></html>`))

var authTwoFactorTemplate = template.Must(template.New("auth-two-factor").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html>
<html lang="{{.PageLang}}" dir="{{.PageDir}}" class="theme-{{.Theme}}">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark light">
  <title>{{t .PageLang "Verify sign in"}} · usenexus</title>
  <link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/runtime.css?v={{.RuntimeCSSVersion}}"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/public.css">
  {{.Tracking}}<script defer src="/static/js/app.js"></script>
</head>
<body>
  
  <a class="skip-link" href="#main-content">{{t .PageLang "Skip to main content"}}</a><a class="skip-link" href="#navigation">{{t .PageLang "Skip to navigation"}}</a>
  {{.ConsentBanner}}{{.AnnouncementBanners}}
  <div id="toast-container" class="toast-container" role="status" aria-label="Notifications" data-toast-duration="{{.ToastDuration}}" data-toast-warning-duration="{{.ToastWarningDuration}}"></div>
  <input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="{{t .PageLang "Toggle navigation"}}">
  <header class="site-header"><a href="/" class="site-brand">usenexus</a><nav id="navigation" class="nav-links" aria-label="{{t .PageLang "Main navigation"}}"><a class="nav-link" href="/">{{t .PageLang "Home"}}</a><a class="nav-link" href="/groups">{{t .PageLang "Groups"}}</a></nav><label for="nav-toggle" class="nav-toggle" aria-label="{{t .PageLang "Toggle navigation"}}">☰</label><div class="site-header-actions"><a href="/server/preferences" class="site-header-link" aria-label="{{t .PageLang "common.preferences"}}">{{t .PageLang "common.preferences"}}</a><form class="theme-toggle-form" action="/server/preferences" method="post"><input type="hidden" name="csrf_token" value="{{.GuestCSRF}}"><input type="hidden" name="theme" value="{{.NextTheme}}"><button class="theme-button" type="submit" aria-label="Switch theme (currently {{.Theme}})" title="Switch theme">{{.ThemeIcon}}</button></form></div>{{.HeaderHTML}}</header>
  <div class="nav-panel" id="nav-panel"><label for="nav-toggle" class="nav-close" aria-label="{{t .PageLang "Close menu"}}">{{t .PageLang "Close menu"}}</label><a class="nav-link" href="/">{{t .PageLang "Home"}}</a><a class="nav-link" href="/groups">{{t .PageLang "Groups"}}</a></div><label for="nav-toggle" class="nav-overlay"></label>
  <main id="main-content" class="site-main"><div class="container container-sm"><header class="page-header"><h1 class="page-title">{{t .PageLang "Verify sign in"}}</h1></header>{{if .Message}}<p class="alert alert-danger" role="status">{{tr .PageLang .Message}}</p>{{end}}<section class="section-card" aria-labelledby="two-factor-details-heading"><h2 id="two-factor-details-heading">{{t .PageLang "Verify your identity"}}</h2><p>{{t .PageLang "Enter an authenticator code, recovery key, or use a registered passkey to continue."}}</p><button class="btn btn-secondary" id="passkey-login" type="button" data-challenge-url="/api/{{.APIVersion}}/server/auth/passkey/challenge" data-verify-url="/server/auth/passkey/verify">{{t .PageLang "Use a passkey"}}</button><p id="passkey-login-status" role="status" aria-live="polite"></p><noscript><p>{{t .PageLang "Use the authenticator code or recovery key form below when JavaScript is unavailable."}}</p></noscript><form method="post" action="/server/auth/2fa"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="two-factor-code">{{t .PageLang "Authenticator code"}}</label><input class="input" id="two-factor-code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="64" required><button class="btn btn-primary" type="submit">{{t .PageLang "Verify"}}</button></form><form method="post" action="/server/auth/recovery/use"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="recovery-key">{{t .PageLang "Recovery key"}}</label><input class="input" id="recovery-key" name="recovery_key" autocomplete="off" maxlength="64" required><button class="btn btn-secondary" type="submit">{{t .PageLang "Use recovery key"}}</button></form></section></div></main>
  <footer class="site-footer">{{.FooterHTML}}<nav aria-label="{{t .PageLang "Footer"}}"><a href="/server/about">{{t .PageLang "About"}}</a><a href="/server/help">{{t .PageLang "Help"}}</a><a href="/server/privacy">{{t .PageLang "Privacy"}}</a><a href="/server/terms">{{t .PageLang "Terms"}}</a><a href="/server/preferences">{{t .PageLang "common.preferences"}}</a></nav><span>usenexus · {{t .PageLang "Self-hosted Usenet and mailing-list bridge"}}</span></footer>
{{.TrackingNoscript}}
</body>
</html>`))

func (a *App) passkeyLoginPage(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.currentAdmin(r); ok {
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath, http.StatusSeeOther)
		return
	}
	csrf, err := a.newCSRFToken(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.setCSRFCookie(w, r, csrf, time.Now().Add(15*time.Minute))
	a.renderAuthForm(w, r, authFormData{Title: "Passkey sign in", Action: "/server/auth/login", CSRF: csrf, TOTPRequired: true}, true)
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if _, _, ok := a.currentAdmin(r); ok {
			http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath, http.StatusSeeOther)
			return
		}
		csrf, err := a.newCSRFToken(r.Context())
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		a.setCSRFCookie(w, r, csrf, time.Now().Add(15*time.Minute))
		action := r.URL.Path
		if r.URL.Query().Get("admin") == "1" {
			action += "?admin=1"
		}
		a.renderAuthForm(w, r, authFormData{Title: "Administrator sign in", Action: action, CSRF: csrf, TOTPRequired: true}, true)
		return
	}
	if err := parseLimitedForm(w, r, 8192, "password"); err != nil {
		a.authFailure(w, r, "The form could not be read. Please try again.", false)
		return
	}
	if !a.validLoginCSRF(r) {
		a.recordAudit(r, audit.Entry{Event: "security.csrf_failure", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "anonymous"}, Result: "failure", Details: map[string]any{"endpoint": r.URL.Path}})
		a.authFailure(w, r, "The sign-in form expired. Please try again.", false)
		return
	}
	remote := a.clientIP(r)
	serverToken := r.FormValue("server_token")
	username := strings.TrimSpace(r.FormValue("username"))
	loginIdentity := strings.ToLower(username)
	if serverToken != "" {
		loginIdentity = "operator-token"
	}
	loginKey := remote + "\x00" + loginIdentity
	allowed, retry := a.allowLogin(loginKey)
	if !allowed {
		a.recordLoginFailureAndMaybeBlock(r, loginKey)
		a.recordAuthentication("password", "blocked")
		a.recordAudit(r, audit.Entry{Event: "security.rate_limit_exceeded", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "anonymous"}, Result: "failure", Details: map[string]any{"endpoint": r.URL.Path}})
		a.recordAudit(r, audit.Entry{Event: "admin.login_failed", Category: "authentication", Severity: "warn", Actor: audit.Actor{Type: "anonymous"}, Result: "failure", Details: map[string]any{"reason": "rate_limited", "attempted_username": username}})
		w.Header().Set("Retry-After", fmt.Sprint(retry))
		a.authFailure(w, r, "Too many sign-in attempts. Try again later.", false, http.StatusTooManyRequests)
		return
	}
	if serverToken != "" {
		a.loginWithOperatorToken(w, r, serverToken, loginKey)
		return
	}
	password := r.FormValue("password")
	admin, err := a.Store.AdminByIdentifier(r.Context(), username)
	recoveryPending := err == nil && a.adminRecoveryPending(r.Context(), admin.ID)
	if err == nil && !admin.Disabled && !recoveryPending {
		lock, locked, lockErr := a.accountLoginLock(r.Context(), r, "admin", admin.ID)
		if lockErr != nil {
			a.internalError(w, r, lockErr)
			return
		}
		if locked {
			w.Header().Set("Retry-After", fmt.Sprint(accountLockRetryAfter(lock)))
			a.authFailure(w, r, "Too many attempts. Try again later or reset your password.", false, http.StatusTooManyRequests)
			return
		}
	}
	valid := false
	if err == nil {
		valid = service.VerifyPassword(admin.PasswordHash, password) && !admin.Disabled && !recoveryPending
	} else {
		_ = service.VerifyPassword(a.dummyPasswordHash, password)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	if !valid {
		a.recordAuthentication("password", "failed")
		if err == nil && !admin.Disabled && !recoveryPending {
			if _, _, lockErr := a.recordAccountLoginFailure(r, "admin", admin.ID); lockErr != nil {
				a.Logger.Warn("record administrator login failure", "error", lockErr)
			}
		}
		a.recordLoginFailureAndMaybeBlock(r, loginKey)
		a.recordAudit(r, audit.Entry{Event: "admin.login_failed", Category: "authentication", Severity: "warn", Actor: audit.Actor{Type: "anonymous"}, Result: "failure", Details: map[string]any{"reason": "invalid_credentials", "attempted_username": username}})
		a.authFailure(w, r, "Invalid credentials.", true)
		return
	}
	a.clearLoginFailure(loginKey)
	if err := a.Store.ClearAccountLoginFailures(r.Context(), "admin", admin.ID); err != nil {
		a.internalError(w, r, err)
		return
	}
	passkeys, err := a.Store.AdminPasskeys(r.Context(), admin.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if len(admin.TOTPSecret) > 0 || len(passkeys) > 0 {
		if err := a.issuePartialSession(w, r, "admin", admin.ID); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAuthentication("password", "success")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			return
		}
		http.Redirect(w, r, "/server/auth/2fa", http.StatusSeeOther)
		return
	}
	if err := a.startSession(w, r, admin); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAuthentication("password", "success")
	a.recordAudit(r, audit.Entry{Event: "admin.login", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Result: "success", Details: map[string]any{"mfa_used": false}})
	a.notifyOtherAdminsOfLogin(r.Context(), admin)
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath, http.StatusSeeOther)
}

func (a *App) loginWithOperatorToken(w http.ResponseWriter, r *http.Request, token, loginKey string) {
	if subtleCompare(a.operatorTokenValue(), token) != 1 {
		a.recordAuthentication("server_token", "failed")
		a.recordLoginFailureAndMaybeBlock(r, loginKey)
		a.recordAudit(r, audit.Entry{Event: "admin.login_failed", Category: "authentication", Severity: "warn", Actor: audit.Actor{Type: "anonymous"}, Result: "failure", Details: map[string]any{"reason": "invalid_credentials"}})
		a.authFailure(w, r, "Invalid credentials.", true)
		return
	}
	admin, err := a.Store.PrimaryAdmin(r.Context())
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			a.internalError(w, r, err)
			return
		}
		a.recordAuthentication("server_token", "failed")
		a.recordLoginFailureAndMaybeBlock(r, loginKey)
		a.authFailure(w, r, "Invalid credentials.", true)
		return
	}
	if admin.Disabled || a.adminRecoveryPending(r.Context(), admin.ID) {
		a.recordAuthentication("server_token", "failed")
		a.recordLoginFailureAndMaybeBlock(r, loginKey)
		a.authFailure(w, r, "Invalid credentials.", true)
		return
	}
	a.clearLoginFailure(loginKey)
	if err := a.Store.ClearAccountLoginFailures(r.Context(), "admin", admin.ID); err != nil {
		a.internalError(w, r, err)
		return
	}
	passkeys, err := a.Store.AdminPasskeys(r.Context(), admin.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAuthentication("server_token", "success")
	if len(admin.TOTPSecret) > 0 || len(passkeys) > 0 {
		if err := a.issuePartialSession(w, r, "admin", admin.ID, "server_token"); err != nil {
			a.internalError(w, r, err)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			return
		}
		http.Redirect(w, r, "/server/auth/2fa", http.StatusSeeOther)
		return
	}
	if err := a.startSessionWithAuthMethod(w, r, admin, "server_token"); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "admin.login", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Result: "success", Details: map[string]any{"auth_method": "server_token", "mfa_used": false}})
	a.notifyOtherAdminsOfLogin(r.Context(), admin)
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath, http.StatusSeeOther)
}

func (a *App) issuePartialSession(w http.ResponseWriter, r *http.Request, accountType, accountID string, authMethods ...string) error {
	token, err := service.NewSecret(32)
	if err != nil {
		return err
	}
	ttl := a.partialSessionDuration()
	expires := time.Now().Add(ttl)
	authMethod := "password"
	if len(authMethods) > 0 && authMethods[0] != "" {
		authMethod = authMethods[0]
	}
	if err := a.Store.CreatePartialSession(r.Context(), service.HashToken(token), store.PartialSession{AccountType: accountType, AccountID: accountID, AuthMethod: authMethod, ExpiresAt: expires}); err != nil {
		return err
	}
	a.recordAudit(r, audit.Entry{Event: "auth.partial_token_issued", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: accountType, ID: accountID}, Result: "success"})
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"requires_2fa": true, "partial_token": token, "expires_in": int(ttl.Seconds()), "expires_at": expires.UTC()}})
		return nil
	}
	http.SetCookie(w, &http.Cookie{Name: partialSessionCookie, Value: token, Path: "/", Expires: expires, MaxAge: int(ttl.Seconds()), HttpOnly: true, Secure: a.sessionCookieSecure(r), SameSite: a.sessionSameSite()})
	return nil
}

func (a *App) partialSessionDuration() time.Duration {
	if a.configSnapshot().Auth.PartialSessionTTL != "" {
		if duration, err := time.ParseDuration(a.configSnapshot().Auth.PartialSessionTTL); err == nil && duration > 0 {
			return duration
		}
	}
	return defaultPartialSessionTTL
}

func (a *App) adminAPILogin(w http.ResponseWriter, r *http.Request, identifier, password, key string) {
	admin, err := a.Store.AdminByIdentifier(r.Context(), identifier)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	recoveryPending := err == nil && a.adminRecoveryPending(r.Context(), admin.ID)
	if err == nil && !admin.Disabled && !recoveryPending {
		lock, locked, lockErr := a.accountLoginLock(r.Context(), r, "admin", admin.ID)
		if lockErr != nil {
			a.internalError(w, r, lockErr)
			return
		}
		if locked {
			w.Header().Set("Retry-After", fmt.Sprint(accountLockRetryAfter(lock)))
			writeAPIError(w, http.StatusTooManyRequests, "ACCOUNT_LOCKED", "Too many attempts. Try again later or reset your password.")
			return
		}
	}
	if err != nil || admin.Disabled || recoveryPending || !service.VerifyPassword(admin.PasswordHash, password) {
		if err == nil && !admin.Disabled && !recoveryPending {
			if _, _, lockErr := a.recordAccountLoginFailure(r, "admin", admin.ID); lockErr != nil {
				a.Logger.Warn("record administrator login failure", "error", lockErr)
			}
		}
		a.recordLoginFailureAndMaybeBlock(r, key)
		_ = service.VerifyPassword(a.dummyPasswordHash, password)
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid credentials.")
		return
	}
	if err := a.Store.ClearAccountLoginFailures(r.Context(), "admin", admin.ID); err != nil {
		a.internalError(w, r, err)
		return
	}
	passkeys, err := a.Store.AdminPasskeys(r.Context(), admin.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.clearLoginFailure(key)
	if len(admin.TOTPSecret) > 0 || len(passkeys) > 0 {
		if err := a.issuePartialSession(w, r, "admin", admin.ID); err != nil {
			a.internalError(w, r, err)
		}
		return
	}
	a.writeAuthenticatedLoginToken(w, r, "admin", admin.ID)
}

func (a *App) authTwoFactor(w http.ResponseWriter, r *http.Request) {
	api := strings.HasPrefix(r.URL.Path, "/api/")
	if r.Method == http.MethodGet && !api {
		csrf, err := a.newCSRFToken(r.Context())
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		a.setCSRFCookie(w, r, csrf, time.Now().Add(a.partialSessionDuration()))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		language := requestLanguage(r)
		_ = authTwoFactorTemplate.Execute(w, a.authTwoFactorPageData(w, r, "", csrf, language))
		return
	}
	var partial, code string
	if api {
		var input struct {
			PartialToken string `json:"partial_token"`
			Code         string `json:"code"`
		}
		decoder := newRequestJSONDecoder(http.MaxBytesReader(w, r.Body, 8192))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid verification request.")
			return
		}
		partial, code = input.PartialToken, strings.TrimSpace(input.Code)
	} else {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validLoginCSRF(r) {
			a.renderTwoFactorFailure(w, r, "The verification form expired. Reload and try again.", http.StatusForbidden)
			return
		}
		cookie, err := r.Cookie(partialSessionCookie)
		if err == nil {
			partial = cookie.Value
		}
		code = strings.TrimSpace(r.FormValue("code"))
	}
	if len(partial) > 128 || partial == "" || code == "" {
		a.twoFactorFailure(w, r, api)
		return
	}
	if allowed, retry := a.allowLogin(a.clientIP(r)); !allowed {
		a.recordLoginFailureAndMaybeBlock(r, a.clientIP(r))
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		a.twoFactorFailure(w, r, api)
		return
	}
	session, err := a.Store.PartialSessionByHash(r.Context(), service.HashToken(partial))
	if err != nil {
		a.twoFactorFailure(w, r, api)
		return
	}
	if _, locked, lockErr := a.accountLoginLock(r.Context(), r, session.AccountType, session.AccountID); lockErr != nil {
		a.internalError(w, r, lockErr)
		return
	} else if locked {
		a.twoFactorFailure(w, r, api)
		return
	}
	valid := false
	switch session.AccountType {
	case "admin":
		admin, getErr := a.Store.AdminByID(r.Context(), session.AccountID)
		if getErr == nil && !admin.Disabled && !a.adminRecoveryPending(r.Context(), admin.ID) && len(admin.TOTPSecret) > 0 {
			secret, _, decryptErr := a.decryptInstallationSecret(r.Context(), admin.TOTPSecret)
			if decryptErr != nil {
				a.internalError(w, r, decryptErr)
				return
			}
			valid = service.VerifyTOTP(string(secret), code, time.Now())
		}
	case "user":
		valid, err = a.verifyUserSecondFactor(r.Context(), session.AccountID, code)
	default:
		err = sql.ErrNoRows
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	if !valid {
		if (session.AccountType == "admin" && !a.adminRecoveryPending(r.Context(), session.AccountID)) || session.AccountType == "user" {
			if _, _, lockErr := a.recordAccountLoginFailure(r, session.AccountType, session.AccountID); lockErr != nil {
				a.internalError(w, r, lockErr)
				return
			}
		}
		if session.AccountType == "user" {
			a.recordModerationUserActivity(r.Context(), session.AccountID, "login_failure", "failure")
		}
		a.recordAuthentication("2fa", "failed")
		a.recordLoginFailureAndMaybeBlock(r, a.clientIP(r))
		a.recordAudit(r, audit.Entry{Event: session.AccountType + ".login_failed", Category: "authentication", Severity: "warn", Actor: audit.Actor{Type: "anonymous"}, Result: "failure", Details: map[string]any{"reason": "invalid_mfa"}})
		a.twoFactorFailure(w, r, api)
		return
	}
	consumed, err := a.Store.ConsumePartialSession(r.Context(), service.HashToken(partial))
	if err != nil || consumed.AccountType != session.AccountType || consumed.AccountID != session.AccountID {
		a.twoFactorFailure(w, r, api)
		return
	}
	if session.AccountType == "admin" {
		admin, getErr := a.Store.AdminByID(r.Context(), session.AccountID)
		if getErr == nil {
			a.notifyOtherAdminsOfLogin(r.Context(), admin)
		} else {
			a.Logger.Warn("load administrator for login notification", "admin_id", session.AccountID, "error", getErr)
		}
		a.recordAudit(r, audit.Entry{Event: "admin.login", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: session.AccountID}, Result: "success", Details: map[string]any{"mfa_used": true, "method": "totp_or_recovery"}})
	} else {
		user, getErr := a.Store.UserByID(r.Context(), session.AccountID)
		if getErr == nil {
			a.notifyUserLoginIfNew(r.Context(), r, user)
		} else {
			a.Logger.Warn("load user for login alert", "user_id", session.AccountID, "error", getErr)
		}
		a.recordModerationUserActivity(r.Context(), session.AccountID, "login_success", "success")
		a.recordAudit(r, audit.Entry{Event: "user.login", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "user", ID: session.AccountID}, Result: "success", Details: map[string]any{"mfa_used": true, "method": "totp_or_recovery"}})
	}
	a.recordAudit(r, audit.Entry{Event: "auth.partial_token_consumed", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: session.AccountType, ID: session.AccountID}, Result: "success"})
	a.clearLoginFailure(a.clientIP(r))
	a.recordAuthentication("2fa", "success")
	if api {
		a.writeAuthenticatedLoginToken(w, r, session.AccountType, session.AccountID)
		return
	}
	if session.AccountType == "admin" {
		admin, getErr := a.Store.AdminByID(r.Context(), session.AccountID)
		if getErr != nil || a.startSessionWithAuthMethod(w, r, admin, consumed.AuthMethod) != nil {
			a.internalError(w, r, errors.New("could not establish administrator session"))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: partialSessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: a.sessionCookieSecure(r), SameSite: a.sessionSameSite()})
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath, http.StatusSeeOther)
		return
	}
	user, getErr := a.Store.UserByID(r.Context(), session.AccountID)
	if getErr != nil || a.createUserSession(w, r, user) != nil {
		a.internalError(w, r, errors.New("could not establish user session"))
		return
	}
	http.SetCookie(w, &http.Cookie{Name: partialSessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: a.sessionCookieSecure(r), SameSite: a.sessionSameSite()})
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func (a *App) authRecoveryUse(w http.ResponseWriter, r *http.Request) {
	api := strings.HasPrefix(r.URL.Path, "/api/")
	var partial, recovery string
	if api {
		var input struct {
			PartialToken string `json:"partial_token"`
			RecoveryKey  string `json:"recovery_key"`
		}
		decoder := newRequestJSONDecoder(http.MaxBytesReader(w, r.Body, 8192))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid recovery request.")
			return
		}
		partial, recovery = input.PartialToken, strings.ToUpper(strings.TrimSpace(input.RecoveryKey))
	} else {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validLoginCSRF(r) {
			a.renderTwoFactorFailure(w, r, "The recovery form expired. Reload and try again.", http.StatusForbidden)
			return
		}
		cookie, err := r.Cookie(partialSessionCookie)
		if err == nil {
			partial = cookie.Value
		}
		recovery = strings.ToUpper(strings.TrimSpace(r.FormValue("recovery_key")))
	}
	if partial == "" || len(partial) > 128 || recovery == "" {
		a.twoFactorFailure(w, r, api)
		return
	}
	if allowed, retry := a.allowLogin(a.clientIP(r)); !allowed {
		a.recordLoginFailureAndMaybeBlock(r, a.clientIP(r))
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		a.twoFactorFailure(w, r, api)
		return
	}
	session, err := a.Store.PartialSessionByHash(r.Context(), service.HashToken(partial))
	if err != nil {
		a.twoFactorFailure(w, r, api)
		return
	}
	if _, locked, lockErr := a.accountLoginLock(r.Context(), r, session.AccountType, session.AccountID); lockErr != nil {
		a.internalError(w, r, lockErr)
		return
	} else if locked {
		a.twoFactorFailure(w, r, api)
		return
	}
	var valid bool
	switch session.AccountType {
	case "admin":
		if !a.adminRecoveryPending(r.Context(), session.AccountID) {
			valid, err = a.Store.ConsumeRecoveryKey(r.Context(), session.AccountID, service.HashToken(recovery))
		}
	case "user":
		valid, err = a.Store.ConsumeUserRecoveryKey(r.Context(), session.AccountID, service.HashToken(recovery))
	default:
		err = sql.ErrNoRows
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	if !valid {
		if (session.AccountType == "admin" && !a.adminRecoveryPending(r.Context(), session.AccountID)) || session.AccountType == "user" {
			if _, _, lockErr := a.recordAccountLoginFailure(r, session.AccountType, session.AccountID); lockErr != nil {
				a.internalError(w, r, lockErr)
				return
			}
		}
		a.recordAuthentication("2fa", "failed")
		a.recordLoginFailureAndMaybeBlock(r, a.clientIP(r))
		a.twoFactorFailure(w, r, api)
		return
	}
	consumed, err := a.Store.ConsumePartialSession(r.Context(), service.HashToken(partial))
	if err != nil || consumed.AccountType != session.AccountType || consumed.AccountID != session.AccountID {
		a.twoFactorFailure(w, r, api)
		return
	}
	a.clearLoginFailure(a.clientIP(r))
	a.recordAudit(r, audit.Entry{Event: "auth.partial_token_consumed", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: session.AccountType, ID: session.AccountID}, Result: "success", Details: map[string]any{"method": "recovery_key"}})
	a.recordAudit(r, audit.Entry{Event: session.AccountType + ".login", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: session.AccountType, ID: session.AccountID}, Result: "success", Details: map[string]any{"mfa_used": true, "method": "recovery_key"}})
	a.recordAuthentication("2fa", "success")
	remaining := 0
	if session.AccountType == "admin" {
		remaining, err = a.Store.AdminRecoveryKeyCount(r.Context(), session.AccountID)
	} else {
		remaining, err = a.Store.UserRecoveryKeyCount(r.Context(), session.AccountID)
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.notifyRecoveryKeyUsed(r.Context(), session.AccountType, session.AccountID, remaining)
	if api {
		a.writeAuthenticatedLoginToken(w, r, session.AccountType, session.AccountID, map[string]any{"remaining_keys": remaining})
		return
	}
	if session.AccountType == "admin" {
		admin, getErr := a.Store.AdminByID(r.Context(), session.AccountID)
		if getErr != nil || a.startSessionWithAuthMethod(w, r, admin, consumed.AuthMethod) != nil {
			a.internalError(w, r, errors.New("could not establish administrator session"))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: partialSessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: a.sessionCookieSecure(r), SameSite: a.sessionSameSite()})
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/"+admin.Username+"/profile/security", http.StatusSeeOther)
		return
	}
	user, getErr := a.Store.UserByID(r.Context(), session.AccountID)
	if getErr != nil || a.createUserSession(w, r, user) != nil {
		a.internalError(w, r, errors.New("could not establish user session"))
		return
	}
	http.SetCookie(w, &http.Cookie{Name: partialSessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: a.sessionCookieSecure(r), SameSite: a.sessionSameSite()})
	http.Redirect(w, r, "/users/security", http.StatusSeeOther)
}

func (a *App) twoFactorFailure(w http.ResponseWriter, r *http.Request, api bool) {
	if api {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid verification code.")
		return
	}
	a.renderTwoFactorFailure(w, r, "Invalid verification code.", http.StatusUnauthorized)
}

func (a *App) authTwoFactorPageData(w http.ResponseWriter, r *http.Request, message, csrf, language string) authTwoFactorPage {
	theme := preferenceTheme(r)
	guestCSRF := ensurePreferenceCSRF(w, r, a)
	notifications := a.configSnapshot().Server.Notifications.WebUI
	return authTwoFactorPage{
		Message: message, CSRF: csrf, APIVersion: a.configSnapshot().Server.APIVersion, PageLang: language, PageDir: i18n.Direction(language),
		Theme: theme, NextTheme: nextPreferenceTheme(theme), ThemeIcon: themeIcon(theme), GuestCSRF: guestCSRF,
		ToastDuration: notifications.Duration, ToastWarningDuration: notifications.WarningDuration, RuntimeCSSVersion: runtimeCSSVersion(a.configSnapshot()),
		Tracking: a.trackingScriptMarkup(r), TrackingNoscript: a.trackingNoscriptMarkup(r),
		ConsentBanner: consentBannerHTML([]*App{a}, r, guestCSRF), AnnouncementBanners: announcementBannersHTML([]*App{a}, r, guestCSRF),
		HeaderHTML: infoOperatorHTML([]*App{a}, r, "header"), FooterHTML: infoOperatorHTML([]*App{a}, r, "footer"),
	}
}

func (a *App) renderTwoFactorFailure(w http.ResponseWriter, r *http.Request, message string, status int) {
	csrf := ""
	if cookie, err := r.Cookie(csrfCookieName); err == nil {
		csrf = cookie.Value
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	language := requestLanguage(r)
	_ = authTwoFactorTemplate.Execute(w, a.authTwoFactorPageData(w, r, message, csrf, language))
}

func (a *App) writeAuthenticatedLoginToken(w http.ResponseWriter, r *http.Request, accountType, accountID string, extra ...map[string]any) {
	secret, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	expires := time.Now().Add(24 * time.Hour)
	var token string
	if accountType == "admin" {
		admin, getErr := a.Store.AdminByID(r.Context(), accountID)
		if getErr != nil {
			a.internalError(w, r, getErr)
			return
		}
		if admin.Disabled || a.adminRecoveryPending(r.Context(), admin.ID) {
			writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid credentials.")
			return
		}
		token = "adm_" + secret
		err = a.Store.CreateAdminAPIToken(r.Context(), store.AdminAPIToken{AdminID: admin.ID, Name: "login-" + strconv.FormatInt(time.Now().UnixNano(), 10), TokenHash: service.HashToken(token), TokenPrefix: token[:8], TokenLast4: token[len(token)-4:], Scope: "global", ExpiresAt: &expires})
	} else {
		user, getErr := a.Store.UserByID(r.Context(), accountID)
		if getErr != nil {
			a.internalError(w, r, getErr)
			return
		}
		token = "usr_" + secret
		err = a.Store.CreateUserAPIToken(r.Context(), store.UserAPIToken{UserID: user.ID, Name: "login-" + strconv.FormatInt(time.Now().UnixNano(), 10), TokenHash: service.HashToken(token), TokenPrefix: token[:8], TokenLast4: token[len(token)-4:], Scope: "global", ExpiresAt: &expires})
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	data := map[string]any{"token": token, "token_type": "Bearer", "expires_at": expires.UTC()}
	for _, fields := range extra {
		for name, value := range fields {
			data[name] = value
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (a *App) renderAuthForm(w http.ResponseWriter, r *http.Request, data authFormData, setStatus bool) {
	data.PageLang = requestLanguage(r)
	data.PageDir = i18n.Direction(data.PageLang)
	data.APIVersion = a.configSnapshot().Server.APIVersion
	data.Theme = preferenceTheme(r)
	data.NextTheme = nextPreferenceTheme(data.Theme)
	data.ThemeIcon = themeIcon(data.Theme)
	data.GuestCSRF = ensurePreferenceCSRF(w, r, a)
	notifications := a.configSnapshot().Server.Notifications.WebUI
	data.ToastDuration = notifications.Duration
	data.ToastWarningDuration = notifications.WarningDuration
	data.RuntimeCSSVersion = runtimeCSSVersion(a.configSnapshot())
	if data.CSRF == "" {
		if cookie, err := r.Cookie(csrfCookieName); err == nil {
			data.CSRF = cookie.Value
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if setStatus {
		w.WriteHeader(http.StatusOK)
	}
	_ = authFormTemplate.Execute(w, data)
}

func (a *App) authFailure(w http.ResponseWriter, r *http.Request, message string, totp bool, statuses ...int) {
	status := http.StatusUnauthorized
	if len(statuses) > 0 {
		status = statuses[0]
	}
	if a.userAuthEnabled() && r.URL.Path == "/server/auth/login" && r.URL.Query().Get("admin") != "1" {
		a.newUserForm(w, r, "Sign in", "/server/auth/login", loginFormFields(""), message, status)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	language := requestLanguage(r)
	notifications := a.configSnapshot().Server.Notifications.WebUI
	_ = authFormTemplate.Execute(w, authFormData{Title: "Administrator sign in", Message: message, Action: "/server/auth/login", TOTPRequired: true, APIVersion: a.configSnapshot().Server.APIVersion, PageLang: language, PageDir: i18n.Direction(language), ToastDuration: notifications.Duration, ToastWarningDuration: notifications.WarningDuration, RuntimeCSSVersion: runtimeCSSVersion(a.configSnapshot())})
}

func (a *App) currentAdmin(r *http.Request) (store.Session, store.Admin, bool) {
	cookie, err := r.Cookie(a.adminSessionCookieName())
	if err != nil || len(cookie.Value) > 128 {
		return store.Session{}, store.Admin{}, false
	}
	session, err := a.Store.SessionByToken(r.Context(), service.HashToken(cookie.Value))
	now := time.Now()
	if err != nil || !session.ExpiresAt.After(now) || now.Sub(session.LastActive) >= a.adminSessionIdleDuration() {
		if err == nil {
			_ = a.Store.DeleteSession(r.Context(), session.TokenHash)
		}
		return store.Session{}, store.Admin{}, false
	}
	if a.configSnapshot().Server.Session.ExtendOnActivity {
		_ = a.Store.TouchSession(r.Context(), session.TokenHash, now)
		session.LastActive = now
	}
	admin, err := a.Store.AdminByID(r.Context(), session.AdminID)
	if err != nil || admin.Disabled {
		_ = a.Store.DeleteSession(r.Context(), session.TokenHash)
		return store.Session{}, store.Admin{}, false
	}
	if a.adminRecoveryPending(r.Context(), session.AdminID) {
		return store.Session{}, store.Admin{}, false
	}
	if session.MustChangePassword {
		required, checkErr := a.Store.AdminPasswordRequiresChange(r.Context(), admin.ID, a.configSnapshot().Server.Security.Password.MaxAgeDays, now)
		if checkErr != nil {
			return store.Session{}, store.Admin{}, false
		}
		session.MustChangePassword = required
	}
	return session, admin, true
}

func (a *App) startSession(w http.ResponseWriter, r *http.Request, admin store.Admin) error {
	return a.startSessionWithAuthMethod(w, r, admin, "password")
}

func (a *App) startSessionWithAuthMethod(w http.ResponseWriter, r *http.Request, admin store.Admin, authMethod string) error {
	token, err := service.NewSecret(32)
	if err != nil {
		return err
	}
	csrf, err := a.newCSRFToken(r.Context())
	if err != nil {
		return err
	}
	maxAge := a.adminSessionMaxAge()
	expires := time.Now().Add(maxAge)
	now := time.Now()
	mustChange := false
	if admin.ID != "operator" {
		mustChange, err = a.Store.AdminPasswordRequiresChange(r.Context(), admin.ID, a.configSnapshot().Server.Security.Password.MaxAgeDays, now)
		if err != nil {
			return err
		}
	}
	session := store.Session{TokenHash: service.HashToken(token), AdminID: admin.ID, AuthMethod: authMethod, CSRFHash: service.HashToken(csrf), ExpiresAt: expires, LastActive: now, IPAddress: a.clientIP(r), UserAgent: r.UserAgent(), MustChangePassword: mustChange}
	if err := a.Store.CreateSession(r.Context(), session); err != nil {
		return err
	}
	a.setSessionCookie(w, r, token, expires)
	a.setCSRFCookie(w, r, csrf, expires)
	return nil
}

func (a *App) setSessionCookie(w http.ResponseWriter, r *http.Request, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{Name: a.adminSessionCookieName(), Value: token, Path: "/", Expires: expires, MaxAge: int(time.Until(expires).Seconds()), HttpOnly: a.configSnapshot().Server.Session.HTTPOnly, Secure: a.sessionCookieSecure(r), SameSite: a.sessionSameSite()})
}

func (a *App) sessionCookieSecure(r *http.Request) bool {
	switch a.configSnapshot().Server.Session.Secure {
	case "true":
		return true
	case "false":
		return false
	default:
		return r.TLS != nil || a.isTrustedPeer(r) && forwardedScheme(r) == "https"
	}
}

func (a *App) csrfCookieSecure(r *http.Request) bool {
	switch a.configSnapshot().Server.CSRF.Secure {
	case "true":
		return true
	case "false":
		return false
	default:
		return secureRequest(a, r)
	}
}

func (a *App) sessionSameSite() http.SameSite {
	switch a.configSnapshot().Server.Session.SameSite {
	case "lax":
		return http.SameSiteLaxMode
	case "none":
		return http.SameSiteNoneMode
	default:
		return http.SameSiteStrictMode
	}
}

func (a *App) setCSRFCookie(w http.ResponseWriter, r *http.Request, csrf string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{Name: csrfCookieName, Value: csrf, Path: "/", Expires: expires, MaxAge: int(time.Until(expires).Seconds()), Secure: a.csrfCookieSecure(r), SameSite: http.SameSiteStrictMode})
}

func (a *App) clearSessionCookies(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: a.adminSessionCookieName(), Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: a.sessionCookieSecure(r), SameSite: a.sessionSameSite()})
	http.SetCookie(w, &http.Cookie{Name: csrfCookieName, Value: "", Path: "/", MaxAge: -1, Secure: a.csrfCookieSecure(r), SameSite: http.SameSiteStrictMode})
}

func (a *App) adminSessionCookieName() string {
	if v := a.configSnapshot().Server.Session.Admin.CookieName; v != "" {
		return v
	}
	return adminSessionCookie
}
func (a *App) adminSessionMaxAge() time.Duration {
	if d, err := sessionDuration(a.configSnapshot().Server.Session.Admin.MaxAge, adminSessionDuration); err == nil {
		return d
	}
	return adminSessionDuration
}
func (a *App) adminSessionIdleDuration() time.Duration {
	if d, err := sessionDuration(a.configSnapshot().Server.Session.Admin.IdleTimeout, adminSessionIdleTimeout); err == nil {
		return d
	}
	return adminSessionIdleTimeout
}
func sessionDuration(value string, fallback time.Duration) (time.Duration, error) {
	if value == "" {
		return fallback, nil
	}
	if strings.HasSuffix(value, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(value, "d"))
		if err != nil || days < 1 || days > 3650 {
			return 0, fmt.Errorf("invalid duration %q", value)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return time.ParseDuration(value)
}

func (a *App) validLoginCSRF(r *http.Request) bool {
	if !a.csrfRequired(r) {
		return true
	}
	return a.validateCSRFCookieRequest(r)
}

func (a *App) validSessionCSRF(r *http.Request, session store.Session) bool {
	if !a.csrfRequired(r) {
		return true
	}
	cookie, err := r.Cookie(csrfCookieName)
	if err != nil || !service.CSRFMatches(cookie.Value, session.CSRFHash) || !a.validSignedCSRF(r.Context(), cookie.Value) {
		a.logCSRFValidationFailure(r, "invalid_session_token")
		return false
	}
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		token = r.PostFormValue("csrf_token")
	}
	if subtleCompare(cookie.Value, token) != 1 {
		a.logCSRFValidationFailure(r, "token_mismatch")
		return false
	}
	return true
}

func (a *App) allowLogin(remote string) (bool, int) {
	if a.loginIPAllowlisted(remote) {
		return true, 0
	}
	key := clientIP(remote)
	now := time.Now()
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	window, ok := a.loginAttempts[key]
	if ok && now.Before(window.Until) && window.Count >= 5 {
		return false, max(1, int(time.Until(window.Until).Seconds()))
	}
	if !ok || !now.Before(window.Until) {
		a.loginAttempts[key] = loginWindow{Until: now.Add(15 * time.Minute)}
	}
	return true, 0
}

func (a *App) recordLoginFailure(remote string) {
	if a.loginIPAllowlisted(remote) {
		return
	}
	key := clientIP(remote)
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	if window, ok := a.loginAttempts[key]; ok && time.Now().Before(window.Until) {
		window.Count++
		a.loginAttempts[key] = window
		return
	}
	if len(a.loginAttempts) >= 10000 {
		return
	}
	a.loginAttempts[key] = loginWindow{Count: 1, Until: time.Now().Add(15 * time.Minute)}
}

func (a *App) loginIPAllowlisted(remote string) bool {
	addressText, _, _ := strings.Cut(remote, "\x00")
	address, err := netip.ParseAddr(clientIP(addressText))
	return err == nil && a.isIPAllowlisted(address)
}

func (a *App) clearLoginFailure(remote string) {
	a.loginMu.Lock()
	delete(a.loginAttempts, clientIP(remote))
	a.loginMu.Unlock()
}

func parseLimitedForm(w http.ResponseWriter, r *http.Request, limit int64, secretFields ...string) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err := r.ParseForm(); err != nil {
		return err
	}
	return normalizeParsedForm(r, secretFields...)
}

func normalizeParsedForm(r *http.Request, secretFields ...string) error {
	secrets := make(map[string]struct{}, len(secretFields))
	for _, field := range secretFields {
		secrets[field] = struct{}{}
	}
	for _, values := range []url.Values{r.Form, r.PostForm} {
		for field, entries := range values {
			_, secret := secrets[field]
			for index, entry := range entries {
				if secret {
					if strings.TrimSpace(entry) != entry {
						return service.ErrPasswordSurroundingWhitespace
					}
					continue
				}
				entries[index] = strings.TrimSpace(entry)
			}
			values[field] = entries
		}
	}
	return nil
}

func validUsername(value string) bool {
	return nameutil.ValidSlugSyntax(value) && !adminroute.IsReservedUsername(value)
}

func validEmail(value string) bool {
	if len(value) > 254 {
		return false
	}
	parsed, err := mail.ParseAddress(value)
	return err == nil && parsed.Address == value
}

func clientIP(remote string) string {
	if address, valid := normalizeClientAddress(remote); valid {
		return address.String()
	}
	return remote
}

func subtleCompare(first, second string) int {
	if len(first) != len(second) {
		return 0
	}
	return subtle.ConstantTimeCompare([]byte(first), []byte(second))
}

func (a *App) totpSetup(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if username := chi.URLParam(r, "admin_username"); username != "" && username != admin.Username {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		csrf := a.adminCSRFCookie(w, r, session)
		if csrf == "" {
			a.internalError(w, r, errors.New("create administrator CSRF token"))
			return
		}
		writeTOTPPasswordPage(a, w, r, csrf, "")
		return
	}
	if r.Method != http.MethodPost || parseLimitedForm(w, r, 4096, "password") != nil || !a.validSessionCSRF(r, session) {
		a.recordAudit(r, audit.Entry{Event: "security.csrf_failure", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Result: "failure", Details: map[string]any{"endpoint": r.URL.Path}})
		http.Error(w, "The security settings form expired. Reload the page and try again.", http.StatusForbidden)
		return
	}
	if !service.VerifyPassword(admin.PasswordHash, r.FormValue("password")) {
		csrf := a.adminCSRFCookie(w, r, session)
		writeTOTPPasswordPage(a, w, r, csrf, "The password was not accepted. Try again.")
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
	csrf := a.adminCSRFCookie(w, r, session)
	if csrf == "" {
		a.internalError(w, r, errors.New("create administrator CSRF token"))
		return
	}
	uri := fmt.Sprintf("otpauth://totp/usenexus:%s?secret=%s&issuer=usenexus&digits=6&period=30", admin.Username, secret)
	qr, err := qrcode.Encode(uri, qrcode.Medium, 256)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeTOTPSetupPage(a, w, r, csrf, secret, base64.StdEncoding.EncodeToString(qr), "")
}

func (a *App) totpEnable(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if username := chi.URLParam(r, "admin_username"); username != "" && username != admin.Username {
		http.NotFound(w, r)
		return
	}
	if parseLimitedForm(w, r, 4096) != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "The security settings form expired. Reload the page and try again.", http.StatusForbidden)
		return
	}
	a.loginMu.Lock()
	pending, exists := a.totpPending[admin.ID]
	a.loginMu.Unlock()
	if !exists || time.Now().After(pending.ExpiresAt) || !service.VerifyTOTP(pending.Secret, r.FormValue("totp"), time.Now()) {
		http.Error(w, "The authenticator code is invalid or setup expired. Start again.", http.StatusUnprocessableEntity)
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
	csrf := a.adminCSRFCookie(w, r, session)
	writeRecoveryCodes(a, w, r, csrf, recovery)
}

func (a *App) adminCSRFCookie(w http.ResponseWriter, r *http.Request, session store.Session) string {
	if cookie, err := r.Cookie(csrfCookieName); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) && a.validSignedCSRF(r.Context(), cookie.Value) {
		return cookie.Value
	}
	if r.Method != http.MethodGet {
		return ""
	}
	for _, header := range w.Header().Values("Set-Cookie") {
		pair, _, _ := strings.Cut(header, ";")
		name, value, ok := strings.Cut(pair, "=")
		if ok && name == csrfCookieName && a.validSignedCSRF(r.Context(), value) {
			if !service.CSRFMatches(value, session.CSRFHash) {
				if err := a.Store.UpdateSessionCSRF(r.Context(), session.TokenHash, service.HashToken(value), time.Now()); err != nil {
					a.internalError(w, r, err)
					return ""
				}
			}
			return value
		}
	}
	csrf, err := a.newCSRFToken(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return ""
	}
	if err := a.Store.UpdateSessionCSRF(r.Context(), session.TokenHash, service.HashToken(csrf), time.Now()); err != nil {
		a.internalError(w, r, err)
		return ""
	}
	a.setCSRFCookie(w, r, csrf, session.ExpiresAt)
	return csrf
}

func newRecoveryKeys() ([]string, []string, error) {
	keys := make([]string, 10)
	hashes := make([]string, 10)
	for i := range keys {
		var raw [6]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, nil, err
		}
		keys[i] = hex.EncodeToString(raw[:4]) + "-" + hex.EncodeToString(raw[4:])
		hashes[i] = service.HashToken(strings.ToUpper(keys[i]))
	}
	return keys, hashes, nil
}

func (a *App) totpRecoveryAck(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if username := chi.URLParam(r, "admin_username"); username != "" && username != admin.Username {
		http.NotFound(w, r)
		return
	}
	if parseLimitedForm(w, r, 4096) != nil || !a.validSessionCSRF(r, session) || r.FormValue("saved") != "yes" {
		http.Error(w, "Confirm that you saved the recovery keys.", http.StatusForbidden)
		return
	}
	if a.passkeyRecoveryAcknowledgement(w, r, session, admin) {
		return
	}
	a.loginMu.Lock()
	pending, exists := a.totpPending[admin.ID]
	a.loginMu.Unlock()
	if !exists || time.Now().After(pending.ExpiresAt) || len(pending.RecoveryKeys) != 10 || len(pending.Encrypted) == 0 {
		http.Error(w, "Recovery key confirmation expired. Start the security setup again.", http.StatusGone)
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
	http.Redirect(w, r, a.adminSecurityPath(admin.Username), http.StatusSeeOther)
}

func (a *App) adminSecurityPath(username string) string {
	return "/server/" + a.configSnapshot().Server.AdminPath + "/" + username + "/profile/security"
}

func (a *App) totpDisable(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if username := chi.URLParam(r, "admin_username"); username != "" && username != admin.Username {
		http.NotFound(w, r)
		return
	}
	if parseLimitedForm(w, r, 4096, "password") != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "The security settings form expired. Reload the page and try again.", http.StatusForbidden)
		return
	}
	if !service.VerifyPassword(admin.PasswordHash, r.FormValue("password")) {
		http.Error(w, "The password was not accepted.", http.StatusUnprocessableEntity)
		return
	}
	valid := false
	if len(admin.TOTPSecret) > 0 {
		secret, _, err := a.decryptInstallationSecret(r.Context(), admin.TOTPSecret)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		code := strings.TrimSpace(r.FormValue("totp"))
		valid = service.VerifyTOTP(string(secret), code, time.Now())
		if !valid && code != "" {
			valid, err = a.Store.ConsumeRecoveryKey(r.Context(), admin.ID, service.HashToken(strings.ToUpper(code)))
			if err != nil {
				a.internalError(w, r, err)
				return
			}
		}
	}
	if !valid {
		http.Error(w, "Enter a valid authenticator code or recovery key.", http.StatusUnprocessableEntity)
		return
	}
	if err := a.Store.Write(r.Context(), store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		if _, err := tx.ExecContext(ctx, a.Store.Bind("UPDATE admins SET totp_secret = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?"), admin.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, a.Store.Bind("DELETE FROM admin_recovery_keys WHERE admin_id = ?"), admin.ID)
		return err
	}); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "admin.mfa_disabled", Category: "authentication", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Details: map[string]any{"method": "totp"}, Result: "success"})
	http.Redirect(w, r, a.adminSecurityPath(admin.Username), http.StatusSeeOther)
}

func (a *App) totpRecoveryKeys(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if username := chi.URLParam(r, "admin_username"); username != "" && username != admin.Username {
		http.NotFound(w, r)
		return
	}
	if parseLimitedForm(w, r, 4096, "password") != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "The security settings form expired. Reload the page and try again.", http.StatusForbidden)
		return
	}
	if !service.VerifyPassword(admin.PasswordHash, r.FormValue("password")) {
		http.Error(w, "The password was not accepted.", http.StatusUnprocessableEntity)
		return
	}
	secret, _, err := a.decryptInstallationSecret(r.Context(), admin.TOTPSecret)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !service.VerifyTOTP(string(secret), r.FormValue("totp"), time.Now()) {
		http.Error(w, "Enter a valid authenticator code to regenerate recovery keys.", http.StatusUnprocessableEntity)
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
	if err := a.Store.ReplaceRecoveryKeys(r.Context(), admin.ID, []string{}); err != nil {
		a.internalError(w, r, err)
		return
	}
	csrf := a.adminCSRFCookie(w, r, session)
	writeRecoveryCodes(a, w, r, csrf, recovery)
}

func (a *App) totpQR(w http.ResponseWriter, r *http.Request) {
	if _, admin, ok := a.currentAdmin(r); !ok {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	} else {
		if username := chi.URLParam(r, "admin_username"); username != "" && username != admin.Username {
			http.NotFound(w, r)
			return
		}
		a.loginMu.Lock()
		pending := a.totpPending[admin.ID]
		a.loginMu.Unlock()
		if time.Now().After(pending.ExpiresAt) || pending.Secret == "" {
			http.NotFound(w, r)
			return
		}
		qr, err := qrcode.Encode("otpauth://totp/usenexus:"+admin.Username+"?secret="+pending.Secret+"&issuer=usenexus", qrcode.Medium, 256)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(qr)
	}
}

func (a *App) adminSecurityPage(w http.ResponseWriter, r *http.Request) {
	a.adminPasskeyPage(w, r)
}

func writeTOTPPasswordPage(a *App, w http.ResponseWriter, r *http.Request, csrf, message string) {
	var body strings.Builder
	data := struct{ CSRF, Message, AdminPath, Username string }{csrf, message, a.configSnapshot().Server.AdminPath, chi.URLParam(r, "admin_username")}
	err := template.Must(template.New("totp-password-body").Parse(`<section class="section-card" aria-labelledby="totp-password-title"><h2 id="totp-password-title">Confirm your password</h2>{{if .Message}}<p class="alert alert-danger" role="alert">{{.Message}}</p>{{end}}<form method="post" action="/server/{{.AdminPath}}/{{.Username}}/profile/security/totp/setup"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="confirm-password">Current password</label><input class="input" id="confirm-password" name="password" type="password" autocomplete="current-password" required><button class="btn btn-primary" type="submit">Continue</button></form></section>`)).Execute(&body, data)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Authenticator setup", Body: template.HTML(body.String())}, http.StatusOK)
}

func writeTOTPSetupPage(a *App, w http.ResponseWriter, r *http.Request, csrf, secret, qr, message string) {
	var body strings.Builder
	data := struct{ CSRF, Secret, QR, Message, AdminPath, Username string }{csrf, secret, qr, message, a.configSnapshot().Server.AdminPath, chi.URLParam(r, "admin_username")}
	err := template.Must(template.New("totp-setup-body").Parse(`<section class="section-card" aria-labelledby="totp-setup-title"><h2 id="totp-setup-title">Set up an authenticator</h2>{{if .Message}}<p class="alert alert-info" role="status">{{.Message}}</p>{{end}}<p>Scan this QR code or enter the key manually. Setup expires in fifteen minutes.</p><img alt="Authenticator setup QR code" width="256" height="256" src="data:image/png;base64,{{.QR}}"><div class="form-group"><label for="totp-secret">Manual key</label><code id="totp-secret" class="copy-value">{{.Secret}}</code></div><form method="post" action="/server/{{.AdminPath}}/{{.Username}}/profile/security/totp/enable"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><div class="form-group"><label for="totp">Six-digit authenticator code</label><input class="input" id="totp" name="totp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required></div><button class="btn btn-primary" type="submit">Verify authenticator</button></form></section>`)).Execute(&body, data)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Authenticator setup", Body: template.HTML(body.String())}, http.StatusOK)
}

func writeRecoveryCodes(a *App, w http.ResponseWriter, r *http.Request, csrf string, codes []string) {
	var body strings.Builder
	data := struct {
		AdminPath string
		Username  string
		CSRF      string
		Codes     []string
	}{AdminPath: a.configSnapshot().Server.AdminPath, Username: chi.URLParam(r, "admin_username"), CSRF: csrf, Codes: codes}
	err := template.Must(template.New("recovery-codes-body").Parse(`<section class="section-card" aria-labelledby="recovery-keys-title"><h2 id="recovery-keys-title">Save your recovery keys</h2><p>Each key works once. Store these somewhere safe; they will not be shown again. TOTP remains unavailable until you confirm that you saved them.</p><ol>{{range .Codes}}<li><code>{{.}}</code></li>{{end}}</ol><form method="post" action="/server/{{.AdminPath}}/{{.Username}}/profile/security/recovery-keys/ack"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label><input type="checkbox" name="saved" value="yes" required> I have saved my recovery keys.</label><button class="btn btn-primary" type="submit">Continue</button></form></section>`)).Execute(&body, data)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Recovery keys", Body: template.HTML(body.String())}, http.StatusOK)
}
