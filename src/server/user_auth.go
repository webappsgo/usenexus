package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/common/i18n"
	nameutil "github.com/webappsgo/usenexus/src/name"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

const (
	userSessionCookie = "user_session"
	userCSRFCookie    = csrfCookieName
	userSessionAge    = 7 * 24 * time.Hour
	userSessionIdle   = 24 * time.Hour
	userTokenPrefix   = "usr_"
)

type organizationTokenContextKey struct{}

type organizationTokenPrincipal struct {
	User  store.User
	Token store.OrganizationAPIToken
}

func (a *App) emailVerificationTTL() time.Duration {
	ttl, err := time.ParseDuration(a.configSnapshot().Users.Registration.EmailVerifyTTL)
	if err != nil || ttl < time.Hour || ttl > 7*24*time.Hour {
		return 48 * time.Hour
	}
	return ttl
}

var userFormTemplate = template.Must(template.New("user-form").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html>
<html lang="{{.PageLang}}" dir="{{.PageDir}}" class="theme-{{.Theme}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>{{.Title}} · usenexus</title>
<link rel="stylesheet" href="/static/css/common.css">
<link rel="stylesheet" href="/static/css/runtime.css?v={{.RuntimeCSSVersion}}">
<link rel="stylesheet" href="/static/css/components.css">
<link rel="stylesheet" href="/static/css/public.css">
{{.Tracking}}
<script defer src="/static/js/app.js"></script>
</head>
<body>

<a class="skip-link" href="#main-content">{{t .PageLang "Skip to main content"}}</a>
<a class="skip-link" href="#navigation">{{t .PageLang "Skip to navigation"}}</a>
<div id="toast-container" class="toast-container" role="status" aria-label="Notifications" data-toast-duration="{{.ToastDuration}}" data-toast-warning-duration="{{.ToastWarningDuration}}"></div>
<input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="{{t .PageLang "Toggle navigation"}}">
<header class="site-header">
  <a href="/" class="site-brand">usenexus</a>
  <nav id="navigation" class="nav-links" aria-label="{{t .PageLang "Main navigation"}}">
    <a class="nav-link" href="/">{{t .PageLang "Home"}}</a>
    <a class="nav-link" href="/groups">{{t .PageLang "Groups"}}</a>
  </nav>
  <label for="nav-toggle" class="nav-toggle" aria-label="{{t .PageLang "Toggle navigation"}}">☰</label>
  <div class="site-header-actions">
    <a href="/server/preferences" class="site-header-link" aria-label="{{t .PageLang "common.preferences"}}">{{t .PageLang "common.preferences"}}</a>
    {{if .ShowNotificationBell}}<a class="notification-bell" href="/users/notifications" aria-label="{{t .PageLang "Notifications"}}{{if gt .UnreadNotificationCount 0}}, {{.UnreadNotificationCount}} {{t .PageLang "unread"}}{{end}}"><span aria-hidden="true">🔔</span>{{if gt .UnreadNotificationCount 0}}<span class="badge badge-error badge-sm" aria-hidden="true">{{if gt .UnreadNotificationCount 99}}99+{{else}}{{.UnreadNotificationCount}}{{end}}</span>{{end}}</a>{{end}}
    <form class="theme-toggle-form" action="/server/preferences" method="post">
      <input type="hidden" name="csrf_token" value="{{.GuestCSRF}}">
      <input type="hidden" name="theme" value="{{.NextTheme}}">
      <button class="theme-button" type="submit" aria-label="Switch theme (currently {{.Theme}})" title="Switch theme">{{.ThemeIcon}}</button>
    </form>
  </div>
  {{.HeaderHTML}}
</header>
<div class="nav-panel" id="nav-panel">
  <label for="nav-toggle" class="nav-close" aria-label="{{t .PageLang "Close menu"}}">{{t .PageLang "Close menu"}}</label>
  <a class="nav-link" href="/">{{t .PageLang "Home"}}</a>
  <a class="nav-link" href="/groups">{{t .PageLang "Groups"}}</a>
</div>
<label for="nav-toggle" class="nav-overlay"></label>
<main id="main-content" class="site-main">
  <div class="container {{if .WideContent}}container-lg{{else}}container-sm{{end}}">
    <header class="page-header">
      <h1 class="page-title">{{.Title}}</h1>
      <p>{{.Lead}}</p>
    </header>
    {{if .Message}}<section class="section-card" aria-labelledby="page-status-heading"><h2 id="page-status-heading">{{t .PageLang "Status"}}</h2><p class="alert alert-info" role="status">{{.Message}}</p></section>{{end}}
    {{if .Form}}<section class="section-card" aria-labelledby="form-details-heading">
      <h2 id="form-details-heading">{{t .PageLang "Form details"}}</h2>
      <form class="stack" method="post" action="{{.Action}}">
        <input type="hidden" name="csrf_token" value="{{.CSRF}}">
        {{range .Fields}}<div class="form-group"><label class="form-group-label" for="{{.Name}}">{{.Label}}</label><input class="input" id="{{.Name}}" name="{{.Name}}" type="{{.Type}}" value="{{.Value}}" {{.Attrs}}></div>{{end}}
        <div class="form-actions"><button class="btn btn-primary" type="submit">{{.Submit}}</button></div>
      </form>
    </section>{{end}}
    {{if .Links}}<section class="section-card" aria-labelledby="related-actions-heading"><h2 id="related-actions-heading">{{t .PageLang "Related actions"}}</h2><nav aria-label="{{t .PageLang "Related actions"}}">{{range .Links}}<p><a href="{{.URL}}">{{.Label}}</a></p>{{end}}</nav></section>{{end}}
    {{if .Body}}{{if or .BodyHasCard .BodyHasHeading}}{{.Body}}{{else}}<section class="section-card" aria-labelledby="page-details-heading"><h2 id="page-details-heading">{{t .PageLang "Page details"}}</h2>{{.Body}}</section>{{end}}{{end}}
  </div>
</main>
<footer class="site-footer">
  {{.FooterHTML}}
  <nav aria-label="{{t .PageLang "Footer"}}">
    <a href="/server/about">{{t .PageLang "About"}}</a>
    <a href="/server/help">{{t .PageLang "Help"}}</a>
    <a href="/server/privacy">{{t .PageLang "Privacy"}}</a>
    <a href="/server/preferences">{{t .PageLang "common.preferences"}}</a>
  </nav>
  <span>usenexus · {{t .PageLang "Self-hosted Usenet and mailing-list bridge"}}</span>
</footer>
{{.TrackingNoscript}}
</body>
</html>`))

type userField struct {
	Name, Label, Type, Value string
	Attrs                    template.HTMLAttr
}
type userPageData struct {
	Title, Lead, Message, Action, CSRF, Submit string
	BreadcrumbURL, BreadcrumbLabel             string
	Theme, NextTheme, ThemeIcon, GuestCSRF     string
	HeaderHTML, FooterHTML                     template.HTML
	RuntimeCSSVersion                          string
	PageLang, PageDir                          string
	Form                                       bool
	BodyHasCard, BodyHasHeading, WideContent   bool
	ShowNotificationBell                       bool
	UnreadNotificationCount                    int
	ToastDuration, ToastWarningDuration        int
	Fields                                     []userField
	Links                                      []struct{ URL, Label string }
	Body                                       template.HTML
	Tracking, TrackingNoscript                 template.HTML
}

func (a *App) userAuthEnabled() bool {
	return a.configSnapshot().Users.Enabled
}

func (a *App) registrationMode() string {
	if a.configSnapshot().Users.RegistrationMode != "" {
		return a.configSnapshot().Users.RegistrationMode
	}
	return "open"
}

func (a *App) userForm(w http.ResponseWriter, r *http.Request, data userPageData, status int) {
	if a.isAdminPagePath(r.URL.Path) {
		a.writeAdminUserForm(w, r, data, status)
		return
	}
	data.Tracking = a.trackingScriptMarkup(r)
	data.TrackingNoscript = a.trackingNoscriptMarkup(r)
	data.Theme = preferenceTheme(r)
	notifications := a.configSnapshot().Server.Notifications.WebUI
	data.ToastDuration = notifications.Duration
	data.ToastWarningDuration = notifications.WarningDuration
	data.RuntimeCSSVersion = runtimeCSSVersion(a.configSnapshot())
	data.PageLang = requestLanguage(r)
	data.PageDir = i18n.Direction(data.PageLang)
	data.Title = translateServerPageText(data.PageLang, data.Title)
	data.Lead = translateServerPageText(data.PageLang, data.Lead)
	if data.Lead == "" {
		if data.Form {
			data.Lead = translateServerPageText(data.PageLang, "Use the form below to continue.")
		} else {
			data.Lead = translateServerPageText(data.PageLang, "Review the information and next steps below.")
		}
	}
	data.Message = translateServerPageText(data.PageLang, data.Message)
	data.Submit = translateServerPageText(data.PageLang, data.Submit)
	for index := range data.Fields {
		data.Fields[index].Label = translateServerPageText(data.PageLang, data.Fields[index].Label)
	}
	for index := range data.Links {
		data.Links[index].Label = translateServerPageText(data.PageLang, data.Links[index].Label)
	}
	data.Body = translateServerPageHTML(data.PageLang, string(data.Body))
	data.BodyHasCard = strings.Contains(string(data.Body), `class="section-card`)
	data.BodyHasHeading = strings.Contains(string(data.Body), "<h2")
	data.WideContent = strings.Contains(string(data.Body), "<table") || strings.Contains(string(data.Body), `class="table-wrapper`)
	data.NextTheme = nextPreferenceTheme(data.Theme)
	data.ThemeIcon = themeIcon(data.Theme)
	data.GuestCSRF = ensurePreferenceCSRF(w, r, a)
	data.HeaderHTML = infoOperatorHTML([]*App{a}, r, "header")
	data.FooterHTML = infoOperatorHTML([]*App{a}, r, "footer")
	if a.Store != nil {
		if session, user, ok := a.currentUser(r); ok && session.TokenHash != "" {
			data.ShowNotificationBell = true
			count, err := a.Store.UnreadUserNotificationCount(r.Context(), user.ID)
			if err != nil {
				a.Logger.Error("count unread user notifications for shared header", "error", err)
			} else {
				data.UnreadNotificationCount = count
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := userFormTemplate.Execute(w, data); err != nil {
		a.Logger.Error("render user page", "error", err)
	}
}

func (a *App) newUserForm(w http.ResponseWriter, r *http.Request, title, action string, fields []userField, message string, status int) {
	token, err := a.userFormCSRFToken(w, r)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.userForm(w, r, userPageData{Title: title, Action: action, Fields: fields, Message: message, CSRF: token, Form: true, Submit: "Continue"}, status)
}

func (a *App) userFormCSRFToken(w http.ResponseWriter, r *http.Request) (string, error) {
	token := ""
	if session, _, ok := a.currentUser(r); ok {
		if cookie, err := r.Cookie(userCSRFCookie); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) && a.validSignedCSRF(r.Context(), cookie.Value) {
			token = cookie.Value
		}
		if token == "" {
			for _, header := range w.Header().Values("Set-Cookie") {
				pair, _, _ := strings.Cut(header, ";")
				name, value, ok := strings.Cut(pair, "=")
				if ok && name == userCSRFCookie && a.validSignedCSRF(r.Context(), value) {
					if !service.CSRFMatches(value, session.CSRFHash) {
						if err := a.Store.UpdateUserSessionCSRF(r.Context(), session.TokenHash, service.HashToken(value), time.Now()); err != nil {
							return "", err
						}
					}
					token = value
					break
				}
			}
		}
	} else if cookie, err := r.Cookie(userCSRFCookie); err == nil && a.validSignedCSRF(r.Context(), cookie.Value) {
		token = cookie.Value
	}
	if token == "" {
		if r.Method != http.MethodGet {
			return "", nil
		}
		var err error
		token, err = a.newCSRFToken(r.Context())
		if err != nil {
			return "", err
		}
		if session, _, ok := a.currentUser(r); ok && session.TokenHash != "" {
			if err := a.Store.UpdateUserSessionCSRF(r.Context(), session.TokenHash, service.HashToken(token), time.Now()); err != nil {
				return "", err
			}
		}
		a.setUserCSRFCookie(w, r, token, time.Now().Add(30*time.Minute))
	}
	return token, nil
}

func (a *App) setUserCSRFCookie(w http.ResponseWriter, r *http.Request, value string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{Name: userCSRFCookie, Value: value, Path: "/", Expires: expires, MaxAge: int(time.Until(expires).Seconds()), Secure: a.csrfCookieSecure(r), SameSite: http.SameSiteStrictMode})
}

func (a *App) validUserCSRF(r *http.Request) bool {
	if !a.csrfRequired(r) {
		return true
	}
	return a.validateCSRFCookieRequest(r)
}

func (a *App) currentUser(r *http.Request) (store.UserSession, store.User, bool) {
	if principal, ok := r.Context().Value(organizationTokenContextKey{}).(organizationTokenPrincipal); ok {
		return store.UserSession{}, principal.User, true
	}
	if cookie, err := r.Cookie(a.userSessionCookieName()); err == nil && len(cookie.Value) <= 128 {
		hash := service.HashToken(cookie.Value)
		session, sessionErr := a.Store.UserSessionByToken(r.Context(), hash, time.Now())
		if sessionErr == nil && time.Since(session.LastActive) < a.userSessionIdleDuration() {
			session = a.refreshUserPasswordRequirement(r.Context(), session)
			user, userErr := a.Store.UserByID(r.Context(), session.UserID)
			if userErr == nil {
				if a.configSnapshot().Server.Session.ExtendOnActivity {
					_ = a.Store.TouchUserSession(r.Context(), hash, time.Now())
				}
				_ = a.Store.MarkUserActive(r.Context(), user.ID, time.Now())
				return session, user, true
			}
		} else if sessionErr == nil {
			_ = a.Store.DeleteUserSession(r.Context(), session.UserID, hash)
		}
	}
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(header, "Bearer ") {
		token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
		if len(token) >= len(userTokenPrefix) && strings.HasPrefix(token, userTokenPrefix) {
			hash := service.HashToken(token)
			apiToken, err := a.Store.UserAPITokenByHash(r.Context(), hash, time.Now())
			if err == nil {
				user, userErr := a.Store.UserByID(r.Context(), apiToken.UserID)
				if userErr == nil && !user.Suspended {
					_ = a.Store.TouchUserAPIToken(r.Context(), hash, time.Now())
					a.recordAuthentication("api_token", "success")
					a.recordAudit(r, audit.Entry{Event: "token.used", Category: "tokens", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "token", "id": apiToken.TokenPrefix}, Details: map[string]any{"endpoint": r.URL.Path}, Result: "success"})
					return store.UserSession{}, user, true
				}
			}
			a.recordAuthentication("api_token", "failed")
			a.recordAudit(r, audit.Entry{Event: "security.invalid_token", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "anonymous"}, Result: "failure", Details: map[string]any{"token_type": "user_api"}})
		}
		if len(token) <= 128 {
			hash := service.HashToken(token)
			session, err := a.Store.UserSessionByToken(r.Context(), hash, time.Now())
			if err == nil && time.Since(session.LastActive) < a.userSessionIdleDuration() {
				session = a.refreshUserPasswordRequirement(r.Context(), session)
				user, userErr := a.Store.UserByID(r.Context(), session.UserID)
				if userErr == nil && !user.Suspended {
					if a.configSnapshot().Server.Session.ExtendOnActivity {
						_ = a.Store.TouchUserSession(r.Context(), hash, time.Now())
					}
					return session, user, true
				}
			}
		}
	}
	return store.UserSession{}, store.User{}, false
}

func (a *App) refreshUserPasswordRequirement(ctx context.Context, session store.UserSession) store.UserSession {
	if !session.MustChangePassword {
		return session
	}
	required, err := a.Store.UserPasswordRequiresChange(ctx, session.UserID, a.configSnapshot().Server.Security.Password.MaxAgeDays, time.Now())
	if err == nil {
		session.MustChangePassword = required
	}
	return session
}

func (a *App) createUserSession(w http.ResponseWriter, r *http.Request, user store.User) error {
	raw, err := service.NewSecret(32)
	if err != nil {
		return err
	}
	csrf, err := a.newCSRFToken(r.Context())
	if err != nil {
		return err
	}
	age := a.userSessionMaxAge()
	now := time.Now()
	expires := now.Add(age)
	mustChange, err := a.Store.UserPasswordRequiresChange(r.Context(), user.ID, a.configSnapshot().Server.Security.Password.MaxAgeDays, now)
	if err != nil {
		return err
	}
	if err := a.Store.CreateUserSession(r.Context(), store.UserSession{TokenHash: service.HashToken(raw), UserID: user.ID, CSRFHash: service.HashToken(csrf), IPAddress: a.clientIP(r), UserAgent: r.UserAgent(), ExpiresAt: expires, MustChangePassword: mustChange}); err != nil {
		return err
	}
	a.setUserSessionCookies(w, r, raw, csrf, expires)
	return nil
}

func (a *App) setUserSessionCookies(w http.ResponseWriter, r *http.Request, token, csrf string, expires time.Time) {
	maxAge := int(time.Until(expires).Seconds())
	http.SetCookie(w, &http.Cookie{Name: a.userSessionCookieName(), Value: token, Path: "/", Expires: expires, MaxAge: maxAge, HttpOnly: a.configSnapshot().Server.Session.HTTPOnly, Secure: a.sessionCookieSecure(r), SameSite: a.sessionSameSite()})
	a.setUserCSRFCookie(w, r, csrf, expires)
}

func (a *App) clearUserCookies(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: a.userSessionCookieName(), Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true, Secure: a.sessionCookieSecure(r), SameSite: a.sessionSameSite()})
	http.SetCookie(w, &http.Cookie{Name: userCSRFCookie, Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(1, 0), Secure: a.csrfCookieSecure(r), SameSite: http.SameSiteStrictMode})
}

func (a *App) userSessionCookieName() string {
	if v := a.configSnapshot().Server.Session.User.CookieName; v != "" {
		return v
	}
	return userSessionCookie
}
func (a *App) userSessionMaxAge() time.Duration {
	if d, err := sessionDuration(a.configSnapshot().Server.Session.User.MaxAge, userSessionAge); err == nil {
		return d
	}
	return userSessionAge
}
func (a *App) userSessionIdleDuration() time.Duration {
	if d, err := sessionDuration(a.configSnapshot().Server.Session.User.IdleTimeout, userSessionIdle); err == nil {
		return d
	}
	return userSessionIdle
}

func loginFormFields(identifier string) []userField {
	return []userField{
		{"username", "Username, user ID, or email", "text", identifier, "autocomplete=username"},
		{"password", "Password", "password", "", "maxlength=1024 autocomplete=current-password"},
		{"server_token", "Operator token", "password", "", "maxlength=256 autocomplete=off"},
	}
}

func (a *App) userLogin(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("admin") == "1" {
		a.login(w, r)
		return
	}
	if !a.userAuthEnabled() {
		a.login(w, r)
		return
	}
	if r.Method == http.MethodGet {
		if _, _, ok := a.currentUser(r); ok {
			http.Redirect(w, r, "/users", http.StatusSeeOther)
			return
		}
		fields := loginFormFields("")
		apiVersion := template.HTMLEscapeString(a.configSnapshot().Server.APIVersion)
		body := template.HTML(`<button class="btn btn-secondary" id="passkey-login" type="button" data-challenge-url="/api/` + apiVersion + `/server/auth/passkey/challenge" data-verify-url="/server/auth/passkey/verify">Sign in with a passkey</button><p id="passkey-login-status" role="status" aria-live="polite"></p><noscript><p>Passkey sign-in requires JavaScript; password and authenticator sign-in remain available.</p></noscript><p><a href="/server/auth/passkey">Open passkey sign-in</a></p><p><a href="/server/auth/register">Create an account</a></p>`)
		csrf, err := a.userFormCSRFToken(w, r)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		a.userForm(w, r, userPageData{Title: "Sign in", Action: "/server/auth/login", Fields: fields, Form: true, Submit: "Sign in", CSRF: csrf, Body: body}, http.StatusOK)
		return
	}
	if err := parseLimitedForm(w, r, 8192, "password"); err != nil || !a.validUserCSRF(r) {
		a.recordAudit(r, audit.Entry{Event: "security.csrf_failure", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "anonymous"}, Result: "failure", Details: map[string]any{"endpoint": r.URL.Path}})
		a.newUserForm(w, r, "Sign in", "/server/auth/login", loginFormFields(""), "The sign-in form expired or could not be read.", http.StatusForbidden)
		return
	}
	operatorToken := r.FormValue("server_token")
	identifier := strings.TrimSpace(r.FormValue("username"))
	if operatorToken == "" {
		_, adminErr := a.Store.AdminByIdentifier(r.Context(), identifier)
		if adminErr == nil {
			a.login(w, r)
			return
		}
		if !errors.Is(adminErr, sql.ErrNoRows) {
			a.internalError(w, r, adminErr)
			return
		}
	}
	loginIdentity := strings.ToLower(identifier)
	if operatorToken != "" {
		loginIdentity = "operator-token"
	}
	loginKey := a.clientIP(r) + "\x00" + loginIdentity
	allowed, retry := a.allowLogin(loginKey)
	if !allowed {
		a.recordLoginFailureAndMaybeBlock(r, loginKey)
		a.recordAuthentication("password", "blocked")
		a.recordAudit(r, audit.Entry{Event: "security.rate_limit_exceeded", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "anonymous"}, Result: "failure", Details: map[string]any{"endpoint": r.URL.Path}})
		a.recordAudit(r, audit.Entry{Event: "user.login_failed", Category: "authentication", Severity: "warn", Actor: audit.Actor{Type: "anonymous"}, Result: "failure", Details: map[string]any{"reason": "rate_limited"}})
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		a.authFailure(w, r, "Too many sign-in attempts. Try again later.", false, http.StatusTooManyRequests)
		return
	}
	if operatorToken != "" {
		a.loginWithOperatorToken(w, r, operatorToken, loginKey)
		return
	}
	var user store.User
	var err error
	if strings.Contains(identifier, "@") {
		user, err = a.Store.UserByEmail(r.Context(), strings.ToLower(identifier))
	} else {
		user, err = a.Store.UserByUsername(r.Context(), strings.ToLower(identifier))
		if errors.Is(err, sql.ErrNoRows) {
			user, err = a.Store.UserByID(r.Context(), identifier)
		}
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	if err == nil {
		lock, locked, lockErr := a.accountLoginLock(r.Context(), r, "user", user.ID)
		if lockErr != nil {
			a.internalError(w, r, lockErr)
			return
		}
		if locked {
			w.Header().Set("Retry-After", strconv.Itoa(accountLockRetryAfter(lock)))
			a.newUserForm(w, r, "Sign in", "/server/auth/login", loginFormFields(identifier), "Too many attempts. Try again later or reset your password.", http.StatusTooManyRequests)
			return
		}
	}
	if err != nil || !user.Verified || user.Suspended || !service.VerifyPassword(user.PasswordHash, r.FormValue("password")) {
		failureMessage := "Invalid credentials. Forgot password? Use /server/auth/password/forgot."
		if err == nil && user.Suspended && service.VerifyPassword(user.PasswordHash, r.FormValue("password")) {
			failureMessage = i18n.Translate(requestLanguage(r), "server_pages.your_account_is_suspended_contact_a_server_administrator")
		}
		if err == nil {
			a.recordModerationUserActivity(r.Context(), user.ID, "login_failure", "failure")
		}
		if err == nil {
			if _, _, lockErr := a.recordAccountLoginFailure(r, "user", user.ID); lockErr != nil {
				a.Logger.Warn("record user login failure", "error", lockErr)
			}
		}
		a.recordAuthentication("password", "failed")
		a.recordAudit(r, audit.Entry{Event: "user.login_failed", Category: "authentication", Severity: "warn", Actor: audit.Actor{Type: "anonymous"}, Result: "failure", Details: map[string]any{"reason": "invalid_credentials"}})
		a.recordLoginFailureAndMaybeBlock(r, loginKey)
		_ = service.VerifyPassword(a.dummyPasswordHash, r.FormValue("password"))
		a.newUserForm(w, r, "Sign in", "/server/auth/login", loginFormFields(identifier), failureMessage, http.StatusUnauthorized)
		return
	}
	a.clearLoginFailure(loginKey)
	if err := a.Store.ClearAccountLoginFailures(r.Context(), "user", user.ID); err != nil {
		a.internalError(w, r, err)
		return
	}
	secret, enabled, factorErr := a.Store.UserTOTPSecret(r.Context(), user.ID)
	if factorErr != nil && !errors.Is(factorErr, sql.ErrNoRows) {
		a.internalError(w, r, factorErr)
		return
	}
	passkeys, factorErr := a.Store.UserPasskeys(r.Context(), user.ID)
	if factorErr != nil {
		a.internalError(w, r, factorErr)
		return
	}
	if enabled && len(secret) > 0 || len(passkeys) > 0 {
		if err := a.issuePartialSession(w, r, "user", user.ID); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAuthentication("password", "success")
		http.Redirect(w, r, "/server/auth/2fa", http.StatusSeeOther)
		return
	}
	a.notifyUserLoginIfNew(r.Context(), r, user)
	if err := a.createUserSession(w, r, user); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordModerationUserActivity(r.Context(), user.ID, "login_success", "success")
	a.recordAuthentication("password", "success")
	a.recordAudit(r, audit.Entry{Event: "user.login", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Result: "success", Details: map[string]any{"auth_method": "password"}})
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func (a *App) userRegister(w http.ResponseWriter, r *http.Request) {
	if !a.userAuthEnabled() || a.registrationMode() != "open" {
		http.NotFound(w, r)
		return
	}
	fields := []userField{{"username", "Username", "text", "", "required minlength=2 maxlength=39 autocomplete=username"}, {"email", "Email", "email", "", "required maxlength=254 autocomplete=email"}, {"password", "Password", "password", "", "required minlength=12 maxlength=1024 autocomplete=new-password"}, {"password_confirm", "Confirm password", "password", "", "required minlength=12 maxlength=1024 autocomplete=new-password"}}
	if r.Method == http.MethodGet {
		a.newUserForm(w, r, "Create account", "/server/auth/register", fields, "", http.StatusOK)
		return
	}
	if err := parseLimitedForm(w, r, 8192, "password", "password_confirm"); err != nil || !a.validUserCSRF(r) {
		a.recordAudit(r, audit.Entry{Event: "security.csrf_failure", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "anonymous"}, Result: "failure", Details: map[string]any{"endpoint": r.URL.Path}})
		a.newUserForm(w, r, "Create account", "/server/auth/register", fields, "The registration form expired. Reload and try again.", http.StatusForbidden)
		return
	}
	username := nameutil.Normalize(r.FormValue("username"))
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	password := r.FormValue("password")
	if !validRegularUsername(username) || !validUserEmail(email) || password != r.FormValue("password_confirm") {
		a.newUserForm(w, r, "Create account", "/server/auth/register", fields, "Please check the username, email, and matching passwords.", http.StatusBadRequest)
		return
	}
	if _, err := a.Store.UserByUsername(r.Context(), username); err == nil {
		a.newUserForm(w, r, "Create account", "/server/auth/register", fields, "Unable to complete registration.", http.StatusConflict)
		return
	} else if !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	if _, err := a.Store.UserByEmail(r.Context(), email); err == nil {
		a.newUserForm(w, r, "Create account", "/server/auth/register", fields, "Unable to complete registration.", http.StatusConflict)
		return
	} else if !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	hash, err := service.HashPassword(password)
	if err != nil {
		a.newUserForm(w, r, "Create account", "/server/auth/register", fields, err.Error(), http.StatusBadRequest)
		return
	}
	verifyEmail := a.configSnapshot().Users.RequireEmailVerification && a.emailConfigured()
	if verifyEmail {
		if _, ok := a.BuildAbsoluteURL(r, "/"); !ok {
			a.warnMissingPublicOrigin(r, "registration verification email")
			a.userForm(w, r, userPageData{Title: "Email delivery unavailable", Message: "A public server address is required to verify this account. Contact the administrator."}, http.StatusServiceUnavailable)
			return
		}
	}
	user := store.User{Username: username, Email: email, DisplayName: username, PasswordHash: hash, Verified: !verifyEmail, Timezone: "UTC", Role: "user"}
	if err := a.Store.CreateUser(r.Context(), user); err != nil {
		a.newUserForm(w, r, "Create account", "/server/auth/register", fields, "Unable to complete registration.", http.StatusConflict)
		return
	}
	user, err = a.Store.UserByUsername(r.Context(), username)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.registered", Category: "users", Severity: "info", Actor: audit.Actor{Type: "anonymous"}, Target: map[string]any{"type": "user", "id": user.ID}, Result: "success", Details: map[string]any{"registration_method": "form"}})
	if verifyEmail {
		raw, tokenErr := service.NewSecret(32)
		if tokenErr != nil {
			a.internalError(w, r, tokenErr)
			return
		}
		link, absolute := a.BuildAbsoluteURL(r, "/server/auth/verify/"+raw)
		fqdn := a.requestFQDN(r)
		if !absolute || fqdn == "" {
			a.warnMissingPublicOrigin(r, "registration verification email")
			a.userForm(w, r, userPageData{Title: "Email delivery unavailable", Message: "A public server address is required to verify this account. Contact the administrator."}, http.StatusServiceUnavailable)
			return
		}
		if tokenErr = a.Store.CreateUserEmailVerification(r.Context(), store.UserEmailVerification{TokenHash: service.HashToken(raw), UserID: user.ID, Email: user.Email, EmailType: "account", ExpiresAt: time.Now().Add(a.emailVerificationTTL())}); tokenErr != nil {
			a.internalError(w, r, tokenErr)
			return
		}
		appURL, _ := a.BuildAbsoluteURL(r, "/")
		message, templateErr := (emailTemplates{directory: a.EmailTemplateDir, logger: a.Logger}).message("email_verify", link, user.Email, user.Username, "usenexus", appURL, fqdn, emailExpiryLabel(a.configSnapshot().Users.Registration.EmailVerifyTTL), a.clientIP(r))
		if templateErr != nil {
			a.internalError(w, r, templateErr)
			return
		}
		message.To = user.Email
		if err := a.sendEmail(r.Context(), message); err != nil {
			a.Logger.Warn("verification email delivery failed", "error", err)
			a.userForm(w, r, userPageData{Title: "Email delivery unavailable", Message: "Your account was created, but the verification message could not be delivered. Contact the administrator."}, http.StatusServiceUnavailable)
			return
		}
		a.userForm(w, r, userPageData{Title: "Check your email", Message: "A verification link was sent to the account email."}, http.StatusCreated)
		return
	}
	if err := a.createUserSession(w, r, user); err != nil {
		a.internalError(w, r, err)
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func validRegularUsername(username string) bool {
	return nameutil.ValidSlug(username)
}

func validUserEmail(value string) bool {
	if len(value) > 254 {
		return false
	}
	parsed, err := mail.ParseAddress(value)
	return err == nil && parsed.Address == value && strings.Contains(value, ".")
}

func (a *App) userDashboard(w http.ResponseWriter, r *http.Request) {
	if !a.userAuthEnabled() {
		http.NotFound(w, r)
		return
	}
	_, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	html := fmt.Sprintf(`<p>Signed in as %s.</p><ul><li><a href="/users/%s">View public profile</a></li><li><a href="/users/search">Search users</a></li><li><a href="/users/profile">Profile settings</a></li><li><a href="/users/settings">Account settings</a></li><li><a href="/users/settings/privacy">Privacy settings</a></li><li><a href="/users/notifications">Notifications</a></li><li><a href="/users/settings/notifications">Notification settings</a></li><li><a href="/users/settings/appearance">Appearance settings</a></li><li><a href="/users/security/password">Change password</a></li><li><a href="/users/settings/email">Email settings</a></li><li><a href="/users/sessions">Sessions</a></li><li><a href="/users/tokens">API tokens</a></li></ul><form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="%s"><button>Sign out</button></form>`, template.HTMLEscapeString(user.Username), template.HTMLEscapeString(user.Username), userCSRF(r))
	a.userForm(w, r, userPageData{Title: "Your account", Body: template.HTML(html)}, http.StatusOK)
}

func userCSRF(r *http.Request) string {
	c, err := r.Cookie(userCSRFCookie)
	if err != nil {
		return ""
	}
	return template.HTMLEscapeString(c.Value)
}

func (a *App) userProfile(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	fields := []userField{{"display_name", "Display name", "text", user.DisplayName, "maxlength=100"}, {"notification_email", "Notification email", "email", user.NotificationEmail, "maxlength=254"}, {"timezone", "Timezone", "text", user.Timezone, "maxlength=100"}}
	if r.Method == http.MethodGet {
		a.newUserForm(w, r, "Profile settings", "/users/profile", fields, "", http.StatusOK)
		return
	}
	if err := parseLimitedForm(w, r, 8192); err != nil || !a.userPostCSRF(r) {
		a.newUserForm(w, r, "Profile settings", "/users/profile", fields, "The form expired. Reload and try again.", http.StatusForbidden)
		return
	}
	if !validEmailOptional(r.FormValue("notification_email")) {
		a.newUserForm(w, r, "Profile settings", "/users/profile", fields, "Enter a valid notification email.", http.StatusBadRequest)
		return
	}
	if err := a.Store.UpdateUserProfile(r.Context(), user.ID, r.FormValue("display_name"), r.FormValue("notification_email"), r.FormValue("timezone")); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.notifyUser(r.Context(), user, "profile_updated", "success", "Profile updated", "Your profile settings were saved.", "/users/profile", false)
	http.Redirect(w, r, "/users/profile", http.StatusSeeOther)
}

func (a *App) userAccountSettingsPage(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	settings, err := a.Store.UserAccountSettings(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.userPostCSRF(r) {
			a.renderUserAccountSettings(w, r, settings, "The form expired. Reload and try again.", http.StatusForbidden)
			return
		}
		timezone := strings.TrimSpace(r.FormValue("timezone"))
		if strings.EqualFold(timezone, "auto-detect") {
			timezone = ""
		}
		settings = store.UserAccountSettings{DisplayName: r.FormValue("display_name"), Bio: r.FormValue("bio"), Location: r.FormValue("location"), Website: r.FormValue("website"), Timezone: timezone}
		if err := a.Store.UpdateUserAccountSettings(r.Context(), user.ID, settings); err != nil {
			a.renderUserAccountSettings(w, r, settings, "Check the field lengths and try again.", http.StatusBadRequest)
			return
		}
		a.notifyUser(r.Context(), user, "profile_updated", "success", "Profile updated", "Your account settings were saved.", "/users/settings", false)
		http.Redirect(w, r, "/users/settings", http.StatusSeeOther)
		return
	}
	a.renderUserAccountSettings(w, r, settings, "", http.StatusOK)
}

func (a *App) renderUserAccountSettings(w http.ResponseWriter, r *http.Request, settings store.UserAccountSettings, message string, status int) {
	token, err := a.userFormCSRFToken(w, r)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body strings.Builder
	fmt.Fprintf(&body, `<form method="post" action="/users/settings"><input type="hidden" name="csrf_token" value="%s">`, template.HTMLEscapeString(token))
	for _, field := range []userField{{"display_name", "Display name", "text", settings.DisplayName, "maxlength=100"}, {"bio", "Bio", "text", settings.Bio, "maxlength=500"}, {"location", "Location", "text", settings.Location, "maxlength=200"}, {"website", "Website", "url", settings.Website, "maxlength=2048"}} {
		fmt.Fprintf(&body, `<div class="form-group"><label class="form-group-label" for="%s">%s</label><input class="input" id="%s" name="%s" type="%s" value="%s" %s></div>`, field.Name, field.Label, field.Name, field.Name, field.Type, template.HTMLEscapeString(field.Value), field.Attrs)
	}
	timezone := settings.Timezone
	if timezone == "" {
		timezone = "Auto-detect"
	}
	fmt.Fprintf(&body, `<div class="form-group"><label class="form-group-label" for="timezone">Timezone</label><input class="input" id="timezone" name="timezone" list="account-timezones" value="%s" maxlength="100"><datalist id="account-timezones"><option value="Auto-detect"></datalist></div>`, template.HTMLEscapeString(timezone))
	body.WriteString(`<button class="btn btn-primary" type="submit">Save account settings</button></form>`)
	a.userForm(w, r, userPageData{Title: "Account settings", Body: template.HTML(body.String()), Message: message}, status)
}

func (a *App) userNotificationSettingsPage(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
	if !ok || session.TokenHash == "" {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	preferences, err := a.Store.UserNotificationPreferences(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validUserSessionCSRF(r, session) {
			a.renderUserNotificationSettings(w, r, preferences, "The form expired. Reload and try again.", http.StatusForbidden)
			return
		}
		allowed := map[string]bool{"csrf_token": true, "notification_form": true}
		for _, event := range []string{"api_token_created", "api_token_revoked", "profile_updated"} {
			allowed["webui_"+event+"_present"] = true
			allowed["webui_"+event] = true
		}
		for key := range r.PostForm {
			if !allowed[key] {
				a.renderUserNotificationSettings(w, r, preferences, "The form contains an unsupported setting.", http.StatusBadRequest)
				return
			}
		}
		if r.PostForm.Get("notification_form") != "1" {
			a.renderUserNotificationSettings(w, r, preferences, "The form is invalid.", http.StatusBadRequest)
			return
		}
		for _, event := range []string{"api_token_created", "api_token_revoked", "profile_updated"} {
			if r.PostForm.Get("webui_"+event+"_present") != "1" {
				a.renderUserNotificationSettings(w, r, preferences, "The form is missing an event preference.", http.StatusBadRequest)
				return
			}
			preference := r.PostForm["webui_"+event]
			switch len(preference) {
			case 0:
				preferences.WebUI[event] = false
			case 1:
				if preference[0] != "true" {
					a.renderUserNotificationSettings(w, r, preferences, "An event preference is invalid.", http.StatusBadRequest)
					return
				}
				preferences.WebUI[event] = true
			default:
				a.renderUserNotificationSettings(w, r, preferences, "An event preference is invalid.", http.StatusBadRequest)
				return
			}
		}
		if err := a.Store.SaveUserNotificationPreferences(r.Context(), user.ID, preferences); err != nil {
			a.renderUserNotificationSettings(w, r, preferences, "Notification preferences could not be saved.", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, "/users/settings/notifications", http.StatusSeeOther)
		return
	}
	a.renderUserNotificationSettings(w, r, preferences, "", http.StatusOK)
}

func (a *App) renderUserNotificationSettings(w http.ResponseWriter, r *http.Request, preferences store.UserNotificationPreferences, message string, status int) {
	csrf := userCSRF(r)
	var body strings.Builder
	fmt.Fprintf(&body, `<form method="post" action="/users/settings/notifications"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="notification_form" value="1"><fieldset><legend>Security notifications</legend><p>Required security events are always enabled.</p><ul>`, template.HTMLEscapeString(csrf))
	for _, event := range []string{"password_changed", "two_factor_changed", "login_alert", "recovery_key_used", "recovery_keys_low"} {
		fmt.Fprintf(&body, `<li>%s — WebUI enabled; Email enabled</li>`, template.HTMLEscapeString(notificationEventLabel(event)))
	}
	body.WriteString(`</ul></fieldset><fieldset><legend>Other events</legend><div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">Event</th><th scope="col">WebUI</th><th scope="col">Email</th></tr></thead><tbody>`)
	for _, event := range []string{"api_token_created", "api_token_revoked", "profile_updated"} {
		fmt.Fprintf(&body, `<tr><th scope="row">%s</th><td><input type="hidden" name="webui_%s_present" value="1"><label><input type="checkbox" name="webui_%s" value="true" aria-label="%s WebUI"`, template.HTMLEscapeString(notificationEventLabel(event)), event, event, template.HTMLEscapeString(notificationEventLabel(event)))
		if preferences.WebUI[event] {
			body.WriteString(` checked`)
		}
		body.WriteString(`> WebUI</label></td><td>—</td></tr>`)
	}
	body.WriteString(`</tbody></table></div></fieldset><button type="submit">Save notification settings</button></form>`)
	a.userForm(w, r, userPageData{Title: "Notification settings", Message: message, CSRF: csrf, Body: template.HTML(body.String())}, status)
}

func notificationEventLabel(event string) string {
	labels := map[string]string{"password_changed": "Password changed", "two_factor_changed": "Two-factor authentication changed", "login_alert": "Login from a new device", "recovery_key_used": "Recovery key used", "recovery_keys_low": "Recovery keys running low", "api_token_created": "API token created", "api_token_revoked": "API token revoked", "profile_updated": "Profile updated"}
	return labels[event]
}

func (a *App) userAppearanceSettingsPage(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	_, settings, err := a.Store.UserNotificationAppearanceSettings(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.userPostCSRF(r) {
			a.renderUserAppearanceSettings(w, r, settings, "The form expired. Reload and try again.", http.StatusForbidden)
			return
		}
		settings.Theme, settings.FontSize = r.FormValue("theme"), r.FormValue("font_size")
		settings.ReduceMotion = r.FormValue("reduce_motion") == "on"
		settings.DateFormat, settings.TimeFormat = r.FormValue("date_format"), r.FormValue("time_format")
		if err := a.Store.UpdateUserAppearanceSettings(r.Context(), user.ID, settings); err != nil {
			a.renderUserAppearanceSettings(w, r, settings, "Choose supported appearance options.", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, "/users/settings/appearance", http.StatusSeeOther)
		return
	}
	a.renderUserAppearanceSettings(w, r, settings, "", http.StatusOK)
}

func (a *App) renderUserAppearanceSettings(w http.ResponseWriter, r *http.Request, settings store.UserAppearanceSettings, message string, status int) {
	csrf := userCSRF(r)
	selectField := func(name, label, current string, choices []string) string {
		var out strings.Builder
		fmt.Fprintf(&out, `<label for="%s">%s</label><select id="%s" name="%s">`, name, template.HTMLEscapeString(label), name, name)
		for _, choice := range choices {
			selected := ""
			if choice == current {
				selected = ` selected="selected"`
			}
			fmt.Fprintf(&out, `<option value="%s"%s>%s</option>`, choice, selected, choice)
		}
		out.WriteString(`</select>`)
		return out.String()
	}
	body := fmt.Sprintf(`<form method="post" action="/users/settings/appearance"><input type="hidden" name="csrf_token" value="%s">%s%s%s%s<label><input type="checkbox" name="reduce_motion" value="on"%s> Reduce motion</label><button type="submit">Save appearance settings</button></form>`, csrf, selectField("theme", "Theme", settings.Theme, []string{"dark", "light", "auto"}), selectField("font_size", "Font size", settings.FontSize, []string{"small", "medium", "large"}), selectField("date_format", "Date format", settings.DateFormat, []string{"auto", "YYYY-MM-DD", "MM/DD/YYYY", "DD/MM/YYYY"}), selectField("time_format", "Time format", settings.TimeFormat, []string{"auto", "12h", "24h"}), func() string {
		if settings.ReduceMotion {
			return ` checked="checked"`
		}
		return ""
	}())
	a.userForm(w, r, userPageData{Title: "Appearance settings", Message: message, CSRF: csrf, Body: template.HTML(body)}, status)
}

func (a *App) userPrivacySettingsPage(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	settings, err := a.Store.UserPrivacySettings(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.userPostCSRF(r) {
			a.renderUserPrivacySettings(w, r, settings, "The form expired. Reload and try again.", http.StatusForbidden)
			return
		}
		settings.Visibility = r.FormValue("visibility")
		settings.ShowEmail = r.FormValue("show_email") == "on"
		settings.ShowActivity = r.FormValue("show_activity") == "on"
		settings.ShowOrgs = r.FormValue("show_orgs") == "on"
		settings.Searchable = r.FormValue("searchable") == "on"
		settings.OrgVisibility = r.FormValue("org_visibility") == "on"
		if settings.Visibility != "public" && settings.Visibility != "private" {
			a.renderUserPrivacySettings(w, r, settings, "Choose public or private profile visibility.", http.StatusBadRequest)
			return
		}
		if err := a.Store.UpdateUserPrivacySettings(r.Context(), user.ID, settings); err != nil {
			a.internalError(w, r, err)
			return
		}
		http.Redirect(w, r, "/users/settings/privacy", http.StatusSeeOther)
		return
	}
	if !session.ExpiresAt.After(time.Now()) {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	a.renderUserPrivacySettings(w, r, settings, "", http.StatusOK)
}

func (a *App) renderUserPrivacySettings(w http.ResponseWriter, r *http.Request, settings store.UserPrivacySettings, message string, status int) {
	csrf := ""
	if cookie, err := r.Cookie(userCSRFCookie); err == nil {
		csrf = template.HTMLEscapeString(cookie.Value)
	}
	checked := func(value bool) string {
		if value {
			return ` checked="checked"`
		}
		return ""
	}
	var body strings.Builder
	fmt.Fprintf(&body, `<form method="post" action="/users/settings/privacy"><input type="hidden" name="csrf_token" value="%s"><fieldset><legend>Profile visibility</legend><label><input type="radio" name="visibility" value="public"%s> Public</label><label><input type="radio" name="visibility" value="private"%s> Private</label></fieldset>`, csrf, checked(settings.Visibility == "public"), checked(settings.Visibility == "private"))
	for _, field := range []struct {
		name, label string
		value       bool
	}{
		{"show_email", "Show email on public profile", settings.ShowEmail},
		{"show_activity", "Show activity on public profile", settings.ShowActivity},
		{"show_orgs", "Show organization memberships", settings.ShowOrgs},
		{"searchable", "Appear in user search results", settings.Searchable},
		{"org_visibility", "Show basic profile information inside organizations", settings.OrgVisibility},
	} {
		fmt.Fprintf(&body, `<label><input type="checkbox" name="%s" value="on"%s> %s</label>`, field.name, checked(field.value), template.HTMLEscapeString(field.label))
	}
	body.WriteString(`<button type="submit">Save privacy settings</button></form>`)
	body.WriteString(`<p><a href="/users/data/export">Request a copy of or delete your account data</a></p>`)
	a.userForm(w, r, userPageData{Title: "Privacy settings", Message: message, CSRF: csrf, Body: template.HTML(body.String())}, status)
}

func (a *App) userProfileAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	account, err := a.Store.UserAccountSettings(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	privacy, err := a.Store.UserPrivacySettings(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if r.Method == http.MethodPatch {
		var input struct {
			DisplayName *string `json:"display_name"`
			Bio         *string `json:"bio"`
			Location    *string `json:"location"`
			Website     *string `json:"website"`
			Visibility  *string `json:"visibility"`
			Timezone    *string `json:"timezone"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		decoder := newRequestJSONDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid profile object is required.")
			return
		}
		var extra any
		if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid profile request.")
			return
		}
		if input.DisplayName == nil && input.Bio == nil && input.Location == nil && input.Website == nil && input.Timezone == nil && input.Visibility == nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "At least one profile field is required.")
			return
		}
		if input.Visibility != nil && *input.Visibility != "public" && *input.Visibility != "private" {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Profile visibility must be public or private.")
			return
		}
		if input.DisplayName != nil {
			account.DisplayName = *input.DisplayName
		}
		if input.Bio != nil {
			account.Bio = *input.Bio
		}
		if input.Location != nil {
			account.Location = *input.Location
		}
		if input.Website != nil {
			account.Website = *input.Website
		}
		if input.Timezone != nil {
			account.Timezone = *input.Timezone
		}
		if input.DisplayName != nil || input.Bio != nil || input.Location != nil || input.Website != nil || input.Timezone != nil {
			if err := a.Store.UpdateUserAccountSettings(r.Context(), user.ID, account); err != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Profile fields are invalid.")
				return
			}
		}
		if input.Visibility != nil {
			privacy.Visibility = *input.Visibility
			if err := a.Store.UpdateUserPrivacySettings(r.Context(), user.ID, privacy); err != nil {
				a.internalError(w, r, err)
				return
			}
		}
		account, err = a.Store.UserAccountSettings(r.Context(), user.ID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		privacy, err = a.Store.UserPrivacySettings(r.Context(), user.ID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPatch {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	data := map[string]any{
		"id": user.ID, "username": user.Username, "email": user.Email,
		"display_name": account.DisplayName, "bio": account.Bio,
		"location": account.Location, "website": account.Website,
		"visibility": privacy.Visibility, "timezone": account.Timezone,
		"role":     user.Role,
		"verified": user.Verified, "created_at": user.CreatedAt,
	}
	if user.LastActiveAt != nil {
		data["last_login"] = user.LastActiveAt
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (a *App) userSettingsAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not allowed.")
		return
	}
	settings, err := a.Store.UserAccountSettings(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if r.Method == http.MethodPatch {
		var input struct {
			DisplayName *string         `json:"display_name"`
			Bio         *string         `json:"bio"`
			Location    *string         `json:"location"`
			Website     *string         `json:"website"`
			Timezone    json.RawMessage `json:"timezone"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		decoder := newRequestJSONDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid account settings object is required.")
			return
		}
		var extra any
		if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid settings request.")
			return
		}
		provided := false
		if input.DisplayName != nil {
			settings.DisplayName, provided = *input.DisplayName, true
		}
		if input.Bio != nil {
			settings.Bio, provided = *input.Bio, true
		}
		if input.Location != nil {
			settings.Location, provided = *input.Location, true
		}
		if input.Website != nil {
			settings.Website, provided = *input.Website, true
		}
		if input.Timezone != nil {
			provided = true
			if string(input.Timezone) == "null" {
				settings.Timezone = ""
			} else if err := json.Unmarshal(input.Timezone, &settings.Timezone); err != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Account settings are invalid.")
				return
			} else if settings.Timezone == "Auto-detect" {
				settings.Timezone = ""
			}
		}
		if !provided {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Provide at least one account setting to update.")
			return
		}
		if err := a.Store.UpdateUserAccountSettings(r.Context(), user.ID, settings); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Account settings are invalid.")
			return
		}
		settings, err = a.Store.UserAccountSettings(r.Context(), user.ID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
	}
	var timezone any
	if settings.Timezone != "" {
		timezone = settings.Timezone
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"display_name": settings.DisplayName, "bio": settings.Bio, "location": settings.Location,
		"website": settings.Website, "timezone": timezone,
	}})
}

func validEmailOptional(value string) bool {
	return strings.TrimSpace(value) == "" || validUserEmail(strings.ToLower(strings.TrimSpace(value)))
}
func (a *App) userPostCSRF(r *http.Request) bool {
	session, user, ok := a.currentUser(r)
	if !ok {
		a.recordAudit(r, audit.Entry{Event: "security.csrf_failure", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "anonymous"}, Result: "failure", Details: map[string]any{"endpoint": r.URL.Path}})
		return false
	}
	if !a.csrfRequired(r) {
		return true
	}
	valid := user.ID != "" && a.validUserSessionCSRF(r, session)
	if !valid {
		a.recordAudit(r, audit.Entry{Event: "security.csrf_failure", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "user", ID: user.ID}, Result: "failure", Details: map[string]any{"endpoint": r.URL.Path}})
	}
	return valid
}

func (a *App) userPassword(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	fields := []userField{{"current_password", "Current password", "password", "", "required autocomplete=current-password"}, {"password", "New password", "password", "", "required minlength=12 maxlength=1024 autocomplete=new-password"}, {"password_confirm", "Confirm new password", "password", "", "required minlength=12 maxlength=1024 autocomplete=new-password"}}
	if r.Method == http.MethodGet {
		a.newUserForm(w, r, "Change password", "/users/security/password", fields, "", http.StatusOK)
		return
	}
	if err := parseLimitedForm(w, r, 8192, "current_password", "password", "password_confirm"); err != nil || !a.userPostCSRF(r) {
		a.newUserForm(w, r, "Change password", "/users/security/password", fields, "The form expired. Reload and try again.", http.StatusForbidden)
		return
	}
	if !service.VerifyPassword(user.PasswordHash, r.FormValue("current_password")) || r.FormValue("password") != r.FormValue("password_confirm") {
		a.newUserForm(w, r, "Change password", "/users/security/password", fields, "Current password or confirmation is invalid.", http.StatusBadRequest)
		return
	}
	if err := a.validatePasswordCandidate(r.Context(), "user", user.ID, user.PasswordHash, r.FormValue("password")); err != nil {
		if !isPasswordChangeValidationError(err) {
			a.internalError(w, r, err)
			return
		}
		a.newUserForm(w, r, "Change password", "/users/security/password", fields, passwordChangeErrorMessage(err), http.StatusUnprocessableEntity)
		return
	}
	hash, err := service.HashPassword(r.FormValue("password"))
	if err != nil {
		a.newUserForm(w, r, "Change password", "/users/security/password", fields, err.Error(), http.StatusBadRequest)
		return
	}
	if err := a.Store.ChangeUserPasswordWithHistory(r.Context(), user.ID, user.PasswordHash, hash, a.configSnapshot().Server.Security.Password.HistoryCount, time.Now().UTC()); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.password_changed", Category: "users", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Result: "success", Details: map[string]any{"method": "direct"}})
	a.notifyUser(r.Context(), user, "password_changed", "security", "Password changed", "Your account password was changed.", "/users/security/password", true)
	a.clearUserCookies(w, r)
	http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
}

func (a *App) userSessions(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 2048); err != nil || !a.userPostCSRF(r) {
			http.Error(w, "The form expired.", http.StatusForbidden)
			return
		}
		target := strings.TrimSpace(r.FormValue("session"))
		if target == "all" {
			if err := a.Store.DeleteUserSessions(r.Context(), user.ID); err != nil {
				a.internalError(w, r, err)
				return
			}
			a.clearUserCookies(w, r)
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		if target != "current" {
			http.Error(w, "Select the current session or revoke all sessions.", http.StatusBadRequest)
			return
		}
		if err := a.Store.DeleteUserSession(r.Context(), user.ID, session.TokenHash); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.clearUserCookies(w, r)
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	sessions, err := a.Store.ListUserSessions(r.Context(), user.ID, time.Now())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var b strings.Builder
	b.WriteString("<ul>")
	for _, s := range sessions {
		label := "Active session"
		if s.TokenHash == session.TokenHash {
			label = "Current session"
		}
		fmt.Fprintf(&b, "<li>%s · %s · expires %s · %s</li>", template.HTMLEscapeString(s.IPAddress), template.HTMLEscapeString(s.UserAgent), template.HTMLEscapeString(s.ExpiresAt.Format(time.RFC3339)), label)
	}
	b.WriteString("</ul><form method=\"post\" action=\"/users/sessions\"><input type=\"hidden\" name=\"csrf_token\" value=\"" + userCSRF(r) + "\"><input type=\"hidden\" name=\"session\" value=\"current\"><button>Revoke this session</button></form><form method=\"post\" action=\"/users/sessions\"><input type=\"hidden\" name=\"csrf_token\" value=\"" + userCSRF(r) + "\"><input type=\"hidden\" name=\"session\" value=\"all\"><button>Revoke all sessions</button></form>")
	a.userForm(w, r, userPageData{Title: "Sessions", Body: template.HTML(b.String())}, http.StatusOK)
}

func (a *App) userTokens(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.userPostCSRF(r) {
			http.Error(w, "The form expired.", http.StatusForbidden)
			return
		}
		if id, e := strconv.ParseInt(r.FormValue("revoke"), 10, 64); e == nil && id > 0 {
			if err := a.Store.RevokeUserAPIToken(r.Context(), user.ID, id); err != nil {
				a.internalError(w, r, err)
				return
			}
			a.recordAudit(r, audit.Entry{Event: "token.revoked", Category: "tokens", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "token", "id": strconv.FormatInt(id, 10)}, Result: "success"})
			a.notifyUser(r.Context(), user, "api_token_revoked", "security", "API token revoked", "An API token was revoked from your account.", "/users/tokens", false)
			http.Redirect(w, r, "/users/tokens", http.StatusSeeOther)
			return
		}
		raw, err := service.NewSecret(32)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		raw = userTokenPrefix + raw
		name := strings.TrimSpace(r.FormValue("name"))
		scope := strings.TrimSpace(r.FormValue("scope"))
		if scope == "" {
			scope = "read"
		}
		if len(name) < 1 || len(name) > 100 {
			http.Error(w, "Token name must be 1 to 100 characters.", http.StatusBadRequest)
			return
		}
		if !validUserTokenScope(scope) {
			http.Error(w, "Choose a valid token scope.", http.StatusBadRequest)
			return
		}
		if err := a.Store.CreateUserAPIToken(r.Context(), store.UserAPIToken{UserID: user.ID, Name: name, TokenHash: service.HashToken(raw), TokenPrefix: raw[:8], TokenLast4: raw[len(raw)-4:], Scope: scope}); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "token.created", Category: "tokens", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "token", "id": raw[:8]}, Details: map[string]any{"scope": scope}, Result: "success"})
		a.notifyUser(r.Context(), user, "api_token_created", "security", "API token created", "A new API token was created for your account.", "/users/tokens", false)
		escaped := template.HTMLEscapeString(raw)
		a.userForm(w, r, userPageData{Title: "API token created", Body: template.HTML("<p>Copy this token now. It will not be shown again.</p><pre>" + escaped + "</pre><a href=\"/users/tokens\">Continue</a>")}, http.StatusCreated)
		return
	}
	tokens, err := a.Store.ListUserAPITokens(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var b strings.Builder
	if raw, exists := a.consumeAdminProfileTokenFlash(service.HashToken(session.TokenHash)); exists {
		b.WriteString("<section class=\"section-card\" aria-labelledby=\"token-rotated-heading\"><h2 id=\"token-rotated-heading\">API token rotated</h2><p>Copy this token now. It will not be shown again.</p><pre class=\"long-string\">" + template.HTMLEscapeString(raw) + "</pre></section>")
	}
	b.WriteString("<ul>")
	for _, t := range tokens {
		fmt.Fprintf(&b, "<li>%s · %s<form method=\"post\" action=\"/users/tokens/%d/rotate\"><input type=\"hidden\" name=\"csrf_token\" value=\"%s\"><button>Rotate</button></form><form method=\"post\" action=\"/users/tokens/%d/delete\"><input type=\"hidden\" name=\"csrf_token\" value=\"%s\"><button>Delete</button></form></li>", template.HTMLEscapeString(t.Name), template.HTMLEscapeString(maskedTokenDisplay(t.TokenPrefix, t.TokenLast4)), t.ID, userCSRF(r), t.ID, userCSRF(r))
	}
	b.WriteString("</ul><form method=\"post\" action=\"/users/tokens\"><input type=\"hidden\" name=\"csrf_token\" value=\"" + userCSRF(r) + "\"><label>Token name <input name=\"name\" required maxlength=\"100\"></label><label>Scope <select name=\"scope\"><option value=\"read\">Read</option><option value=\"read-write\">Read and write</option><option value=\"global\">Global</option></select></label><button>Create token</button></form>")
	a.userForm(w, r, userPageData{Title: "API tokens", Body: template.HTML(b.String())}, http.StatusOK)
}

func (a *App) userEmailSettings(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	csrf, err := a.userFormCSRFToken(w, r)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body strings.Builder
	fmt.Fprintf(&body, `<section class="section-card" aria-labelledby="account-email-heading"><h2 id="account-email-heading">Account email</h2><p>Current address: %s</p><form method="post" action="/users/settings/email/account"><input type="hidden" name="csrf_token" value="%s"><label for="account-email">New account email</label><input class="input" id="account-email" name="email" type="email" maxlength="254" required><label for="account-email-password">Current password</label><input class="input" id="account-email-password" name="current_password" type="password" autocomplete="current-password" required><button class="btn btn-primary" type="submit">Send verification link</button></form></section><section class="section-card" aria-labelledby="notification-email-heading"><h2 id="notification-email-heading">Notification email</h2><p>Current address: %s</p><form method="post" action="/users/settings/email/notification"><input type="hidden" name="csrf_token" value="%s"><label for="notification-email">Notification email</label><input class="input" id="notification-email" name="email" type="email" maxlength="254" required><button class="btn btn-primary" type="submit">Send verification link</button></form><form method="post" action="/users/settings/email/notification/remove"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">Remove notification email</button></form><form method="post" action="/users/settings/email/use-account"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="use_account_email" value="on"><button class="btn btn-secondary" type="submit">Use account email for notifications</button></form></section>`, template.HTMLEscapeString(user.Email), template.HTMLEscapeString(csrf), template.HTMLEscapeString(user.NotificationEmail), template.HTMLEscapeString(csrf), template.HTMLEscapeString(csrf), template.HTMLEscapeString(csrf))
	a.userForm(w, r, userPageData{Title: "Email settings", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) userEmailSettingsAction(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if parseLimitedForm(w, r, 8192, "current_password") != nil || !a.userPostCSRF(r) {
		http.Error(w, "The form expired.", http.StatusForbidden)
		return
	}
	switch strings.TrimPrefix(r.URL.Path, "/users/settings/email/") {
	case "account":
		email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
		if !validUserEmail(email) {
			http.Error(w, "Enter a valid account email address.", http.StatusUnprocessableEntity)
			return
		}
		if !service.VerifyPassword(user.PasswordHash, r.FormValue("current_password")) {
			http.Error(w, "Current password is invalid.", http.StatusUnauthorized)
			return
		}
		if email == user.Email {
			http.Redirect(w, r, "/users/settings/email", http.StatusSeeOther)
			return
		}
		if err := a.sendUserEmailChangeVerification(r, user, email, "account_change"); err != nil {
			http.Error(w, "Account email verification could not be sent.", http.StatusServiceUnavailable)
			return
		}
	case "notification":
		email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
		if !validUserEmail(email) {
			http.Error(w, "Enter a valid notification email address.", http.StatusUnprocessableEntity)
			return
		}
		if err := a.Store.UpdateUserProfile(r.Context(), user.ID, user.DisplayName, email, user.Timezone); err != nil {
			a.internalError(w, r, err)
			return
		}
		if err := a.sendUserEmailChangeVerification(r, user, email, "notification"); err != nil {
			_ = a.Store.UpdateUserProfile(r.Context(), user.ID, user.DisplayName, "", user.Timezone)
			http.Error(w, "Notification email verification could not be sent.", http.StatusServiceUnavailable)
			return
		}
	case "notification/remove":
		if err := a.Store.UpdateUserProfile(r.Context(), user.ID, user.DisplayName, "", user.Timezone); err != nil {
			a.internalError(w, r, err)
			return
		}
	case "use-account":
		if err := a.Store.UseAccountEmailForNotifications(r.Context(), user.ID); err != nil {
			a.internalError(w, r, err)
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.email_change_requested", Category: "users", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Result: "success"})
	http.Redirect(w, r, "/users/settings/email", http.StatusSeeOther)
}

func (a *App) sendUserEmailChangeVerification(r *http.Request, user store.User, email, emailType string) error {
	if !a.emailConfigured() {
		return errors.New("email delivery is not configured")
	}
	token, err := service.NewSecret(32)
	if err != nil {
		return err
	}
	tokenHash := service.HashToken(token)
	if err := a.Store.CreateUserEmailVerification(r.Context(), store.UserEmailVerification{TokenHash: tokenHash, UserID: user.ID, Email: email, EmailType: emailType, ExpiresAt: time.Now().Add(a.emailVerificationTTL())}); err != nil {
		return err
	}
	link, absolute := a.BuildAbsoluteURL(r, "/server/auth/verify/"+url.PathEscape(token))
	if !absolute {
		a.warnMissingPublicOrigin(r, "email verification")
		_ = a.Store.DeleteUserEmailVerification(r.Context(), tokenHash)
		return errors.New("email verification URL is unavailable")
	}
	message := service.EmailMessage{To: email, Subject: "Verify your email address", Text: "Confirm this email address for your usenexus account: " + link}
	if err := a.sendEmail(r.Context(), message); err != nil {
		_ = a.Store.DeleteUserEmailVerification(r.Context(), tokenHash)
		return fmt.Errorf("send email verification: %w", err)
	}
	return nil
}

func (a *App) sendAdminEmailChangeVerification(r *http.Request, admin store.Admin, email, emailType string) error {
	if !a.emailConfigured() {
		return errors.New("email delivery is not configured")
	}
	token, err := service.NewSecret(32)
	if err != nil {
		return err
	}
	tokenHash := service.HashToken(token)
	if err := a.Store.CreateUserEmailVerification(r.Context(), store.UserEmailVerification{TokenHash: tokenHash, UserID: admin.ID, UserType: "admin", Email: email, EmailType: emailType, ExpiresAt: time.Now().Add(a.emailVerificationTTL())}); err != nil {
		return err
	}
	link, absolute := a.BuildAbsoluteURL(r, "/server/auth/verify/"+url.PathEscape(token))
	if !absolute {
		a.warnMissingPublicOrigin(r, "administrator email verification")
		_ = a.Store.DeleteUserEmailVerification(r.Context(), tokenHash)
		return errors.New("email verification URL is unavailable")
	}
	message := service.EmailMessage{To: email, Subject: "Verify your administrator email address", Text: "Confirm this administrator email address for your usenexus account: " + link}
	if err := a.sendEmail(r.Context(), message); err != nil {
		_ = a.Store.DeleteUserEmailVerification(r.Context(), tokenHash)
		return fmt.Errorf("send administrator email verification: %w", err)
	}
	return nil
}

func (a *App) userPasswordForgot(w http.ResponseWriter, r *http.Request) {
	fields := []userField{{"identifier", "Username or email", "text", "", "required autocomplete=username"}}
	if r.Method == http.MethodGet {
		a.newUserForm(w, r, "Reset password", "/server/auth/password/forgot", fields, "", http.StatusOK)
		return
	}
	if err := parseLimitedForm(w, r, 8192); err != nil || !a.validUserCSRF(r) {
		a.recordAudit(r, audit.Entry{Event: "security.csrf_failure", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "anonymous"}, Result: "failure", Details: map[string]any{"endpoint": r.URL.Path}})
		a.newUserForm(w, r, "Reset password", "/server/auth/password/forgot", fields, "The form expired. Reload and try again.", http.StatusForbidden)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.password_reset_requested", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "anonymous"}, Result: "success"})
	identifier := strings.TrimSpace(r.FormValue("identifier"))
	user, err := a.Store.UserByUsername(r.Context(), identifier)
	if strings.Contains(identifier, "@") {
		user, err = a.Store.UserByEmail(r.Context(), identifier)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	if a.emailConfigured() && err == nil && user.Verified && !user.Suspended {
		link, absolute := a.BuildAbsoluteURL(r, "/server/auth/password/reset/")
		fqdn := a.requestFQDN(r)
		if !absolute || fqdn == "" {
			a.warnMissingPublicOrigin(r, "password reset email")
			a.userForm(w, r, userPageData{Title: "Check your email", Message: "If the account exists and email is configured, password reset instructions were sent."}, http.StatusOK)
			return
		}
		raw, e := service.NewSecret(32)
		if e != nil {
			a.internalError(w, r, e)
			return
		}
		resetTTL, ttlErr := time.ParseDuration(a.configSnapshot().Users.PasswordResetTTL)
		if ttlErr != nil || resetTTL <= 0 {
			a.internalError(w, r, errors.New("password reset expiration is invalid"))
			return
		}
		if e = a.Store.CreateUserPasswordReset(r.Context(), store.UserPasswordReset{TokenHash: service.HashToken(raw), UserID: user.ID, ExpiresAt: time.Now().Add(resetTTL)}); e != nil {
			a.internalError(w, r, e)
			return
		}
		link += url.PathEscape(raw)
		appURL, _ := a.BuildAbsoluteURL(r, "/")
		message, templateErr := (emailTemplates{directory: a.EmailTemplateDir, logger: a.Logger}).message("password_reset", link, user.Email, user.Username, "usenexus", appURL, fqdn, emailExpiryLabel(resetTTL.String()), a.clientIP(r))
		if templateErr != nil {
			a.internalError(w, r, templateErr)
			return
		}
		message.To = user.Email
		if e = a.sendEmail(r.Context(), message); e != nil {
			a.Logger.Warn("password reset email delivery failed", "error", e)
		}
	}
	message := "If the account exists and email is configured, password reset instructions were sent."
	if !a.emailConfigured() {
		message = "Email features require SMTP configuration. Contact the administrator."
	}
	a.userForm(w, r, userPageData{Title: "Check your email", Message: message}, http.StatusOK)
}

func (a *App) userUsernameForgot(w http.ResponseWriter, r *http.Request) {
	if !a.userAuthEnabled() {
		http.NotFound(w, r)
		return
	}
	fields := []userField{{"email", "Account email", "email", "", "required maxlength=254 autocomplete=email"}}
	if r.Method == http.MethodGet {
		a.newUserForm(w, r, "Forgot username", "/server/auth/username/forgot", fields, "", http.StatusOK)
		return
	}
	if err := parseLimitedForm(w, r, 8192); err != nil || !a.validUserCSRF(r) {
		a.newUserForm(w, r, "Forgot username", "/server/auth/username/forgot", fields, "The form expired. Reload and try again.", http.StatusForbidden)
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	if !validUserEmail(email) {
		a.newUserForm(w, r, "Forgot username", "/server/auth/username/forgot", fields, "Enter a valid account email.", http.StatusBadRequest)
		return
	}
	a.sendUsernameReminder(r, email)
	a.userForm(w, r, userPageData{Title: "Check your email", Message: "If a verified account matches this email, a username reminder will be sent."}, http.StatusAccepted)
}

func (a *App) userResetPassword(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	token := chi.URLParam(r, "token")
	if token == "" {
		http.NotFound(w, r)
		return
	}
	tokenHash := service.HashToken(token)
	var userID string
	if err := a.Store.Read(r.Context(), store.UsersOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, a.Store.Bind(`SELECT user_id FROM user_password_resets WHERE token_hash = ? AND expires_at > ? AND used_at IS NULL`), tokenHash, time.Now()).Scan(&userID)
	}); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
		} else {
			a.internalError(w, r, err)
		}
		return
	}
	user, err := a.Store.UserByID(r.Context(), userID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	resetPath := "/server/auth/password/reset/" + url.PathEscape(token)
	fields := []userField{{"password", "New password", "password", "", "required minlength=12 maxlength=1024 autocomplete=new-password"}, {"password_confirm", "Confirm password", "password", "", "required minlength=12 maxlength=1024 autocomplete=new-password"}}
	if r.Method == http.MethodGet {
		a.newUserForm(w, r, "Reset password", resetPath, fields, "", http.StatusOK)
		return
	}
	if err := parseLimitedForm(w, r, 8192, "password", "password_confirm"); err != nil || !a.validUserCSRF(r) {
		a.recordAudit(r, audit.Entry{Event: "security.csrf_failure", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "anonymous"}, Result: "failure", Details: map[string]any{"endpoint": redactedSensitivePath(r.URL.Path)}})
		http.Error(w, "The form expired.", http.StatusForbidden)
		return
	}
	if r.FormValue("password") != r.FormValue("password_confirm") {
		a.newUserForm(w, r, "Reset password", resetPath, fields, "Passwords do not match.", http.StatusBadRequest)
		return
	}
	if err := a.validatePasswordCandidate(r.Context(), "user", userID, user.PasswordHash, r.FormValue("password")); err != nil {
		if !isPasswordChangeValidationError(err) {
			a.internalError(w, r, err)
			return
		}
		a.newUserForm(w, r, "Reset password", resetPath, fields, passwordChangeErrorMessage(err), http.StatusUnprocessableEntity)
		return
	}
	hash, err := service.HashPassword(r.FormValue("password"))
	if err != nil {
		a.newUserForm(w, r, "Reset password", resetPath, fields, err.Error(), http.StatusBadRequest)
		return
	}
	if err = a.Store.CompleteUserPasswordResetWithHistory(r.Context(), tokenHash, user.PasswordHash, hash, a.configSnapshot().Server.Security.Password.HistoryCount, time.Now().UTC()); err != nil {
		http.NotFound(w, r)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.password_reset_completed", Category: "users", Severity: "info", Actor: audit.Actor{Type: "user", ID: userID}, Result: "success"})
	a.userForm(w, r, userPageData{Title: "Password changed", Message: "Sign in with your new password."}, http.StatusOK)
}
func (a *App) userVerifyEmail(w http.ResponseWriter, r *http.Request) {
	tokenHash := service.HashToken(chi.URLParam(r, "token"))
	ownerType, ownerTypeErr := a.Store.EmailVerificationUserType(r.Context(), tokenHash, time.Now())
	if ownerTypeErr != nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		if !a.Store.UserEmailVerificationValid(r.Context(), tokenHash, time.Now()) {
			http.NotFound(w, r)
			return
		}
		csrf, err := a.userFormCSRFToken(w, r)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		a.userForm(w, r, userPageData{Title: "Confirm email address", Message: "Confirm this email address to finish the change.", Action: r.URL.Path, CSRF: csrf, Form: true, Submit: "Confirm email"}, http.StatusOK)
		return
	}
	if err := parseLimitedForm(w, r, 8192); err != nil || !a.validUserCSRF(r) {
		http.Error(w, "invalid or expired form", http.StatusForbidden)
		return
	}
	for key := range r.PostForm {
		if key != "csrf_token" {
			http.Error(w, "unexpected form field", http.StatusBadRequest)
			return
		}
	}
	if ownerType == "admin" {
		admin, err := a.Store.VerifyAdminEmail(r.Context(), tokenHash, time.Now())
		if err != nil {
			http.NotFound(w, r)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "admin.email_verified", Category: "administrators", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "email"}, Result: "success"})
		a.userForm(w, r, userPageData{Title: "Email verified", Message: "The requested administrator email address is now verified."}, http.StatusOK)
		return
	}
	user, err := a.Store.VerifyUserEmail(r.Context(), tokenHash, time.Now())
	if err != nil {
		http.NotFound(w, r)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.email_verified", Category: "users", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "email", "id": user.Email}, Result: "success"})
	a.userForm(w, r, userPageData{Title: "Email verified", Message: "The requested email address is now verified."}, http.StatusOK)
}
func (a *App) userInvite(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	invite, err := a.Store.UserInviteByTokenHash(r.Context(), service.HashToken(token), time.Now())
	if err != nil {
		http.NotFound(w, r)
		return
	}
	fields := []userField{{"username", "Username (fixed)", "text", invite.Username, "readonly"}, {"email", "Email", "email", "", "required maxlength=254 autocomplete=email"}, {"password", "Password", "password", "", "required minlength=12 maxlength=1024 autocomplete=new-password"}, {"password_confirm", "Confirm password", "password", "", "required minlength=12 maxlength=1024 autocomplete=new-password"}}
	if r.Method == http.MethodGet {
		a.newUserForm(w, r, "Set your password", "/server/auth/invite/user/"+token, fields, "", http.StatusOK)
		return
	}
	if err := parseLimitedForm(w, r, 8192, "password", "password_confirm"); err != nil || !a.validUserCSRF(r) {
		a.newUserForm(w, r, "Set your password", "/server/auth/invite/user/"+token, fields, "The form expired.", http.StatusForbidden)
		return
	}
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	if !validUserEmail(email) {
		fields[1].Value = email
		a.newUserForm(w, r, "Set your password", "/server/auth/invite/user/"+token, fields, "Enter a valid email address.", http.StatusBadRequest)
		return
	}
	if r.FormValue("password") != r.FormValue("password_confirm") {
		fields[1].Value = email
		a.newUserForm(w, r, "Set your password", "/server/auth/invite/user/"+token, fields, "Passwords do not match.", http.StatusBadRequest)
		return
	}
	hash, err := service.HashPassword(r.FormValue("password"))
	if err != nil {
		fields[1].Value = email
		a.newUserForm(w, r, "Set your password", "/server/auth/invite/user/"+token, fields, err.Error(), http.StatusBadRequest)
		return
	}
	verifyEmail := a.configSnapshot().Users.RequireEmailVerification && a.emailConfigured()
	if verifyEmail {
		if _, ok := a.BuildAbsoluteURL(r, "/"); !ok {
			a.warnMissingPublicOrigin(r, "invited-user verification email")
			a.userForm(w, r, userPageData{Title: "Email delivery unavailable", Message: "A public server address is required to verify this account. Contact the administrator."}, http.StatusServiceUnavailable)
			return
		}
	}
	user, err := a.Store.CompleteUserInvite(r.Context(), service.HashToken(token), email, hash, !verifyEmail, time.Now())
	if errors.Is(err, store.ErrUserInviteEmailUnavailable) {
		fields[1].Value = email
		a.newUserForm(w, r, "Set your password", "/server/auth/invite/user/"+token, fields, "This email address cannot be used. Choose another address.", http.StatusConflict)
		return
	}
	if err != nil {
		http.NotFound(w, r)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "user.registered", Category: "users", Severity: "info", Actor: audit.Actor{Type: "anonymous"}, Target: map[string]any{"type": "user", "id": user.ID}, Result: "success", Details: map[string]any{"registration_method": "invite"}})
	if verifyEmail {
		raw, tokenErr := service.NewSecret(32)
		if tokenErr != nil {
			a.internalError(w, r, tokenErr)
			return
		}
		link, absolute := a.BuildAbsoluteURL(r, "/server/auth/verify/"+raw)
		fqdn := a.requestFQDN(r)
		if !absolute || fqdn == "" {
			a.warnMissingPublicOrigin(r, "invited-user verification email")
			a.userForm(w, r, userPageData{Title: "Email delivery unavailable", Message: "Your account was created, but a public server address is required to verify it. Contact the administrator."}, http.StatusServiceUnavailable)
			return
		}
		if tokenErr = a.Store.CreateUserEmailVerification(r.Context(), store.UserEmailVerification{TokenHash: service.HashToken(raw), UserID: user.ID, Email: user.Email, EmailType: "account", ExpiresAt: time.Now().Add(a.emailVerificationTTL())}); tokenErr != nil {
			a.internalError(w, r, tokenErr)
			return
		}
		appURL, _ := a.BuildAbsoluteURL(r, "/")
		message, templateErr := (emailTemplates{directory: a.EmailTemplateDir, logger: a.Logger}).message("email_verify", link, user.Email, user.Username, "usenexus", appURL, fqdn, emailExpiryLabel(a.configSnapshot().Users.Registration.EmailVerifyTTL), a.clientIP(r))
		if templateErr != nil {
			a.internalError(w, r, templateErr)
			return
		}
		message.To = user.Email
		if err := a.sendEmail(r.Context(), message); err != nil {
			a.Logger.Warn("invited user verification email delivery failed", "error", err)
			a.userForm(w, r, userPageData{Title: "Email delivery unavailable", Message: "Your account was created, but the verification message could not be delivered. Contact the administrator."}, http.StatusServiceUnavailable)
			return
		}
		a.userForm(w, r, userPageData{Title: "Check your email", Message: "A verification link was sent to the account email."}, http.StatusCreated)
		return
	}
	if err := a.createUserSession(w, r, user); err != nil {
		a.internalError(w, r, err)
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func (a *App) adminOrUser(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.currentUser(r); ok {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}
	a.admin(w, r)
}

func (a *App) userAPIAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		if !strings.HasPrefix(header, "Bearer ") {
			writeBearerUnauthorized(w, r, "Bearer authentication is required.")
			return
		}
		token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
		if strings.HasPrefix(token, "org_") {
			if a.Store == nil || len(token) > 128 {
				writeBearerUnauthorized(w, r, "Authentication is required.")
				return
			}
			apiToken, err := a.Store.OrganizationAPITokenByHash(r.Context(), service.HashToken(token), time.Now())
			if err != nil {
				writeBearerUnauthorized(w, r, "Authentication is required.")
				return
			}
			if !orgTokenPathMatches(r.URL.Path, a.configSnapshot().Server.APIVersion, apiToken.OrgSlug) || !orgTokenScopeAllows(apiToken.Scope, r.Method, r.URL.Path, a.configSnapshot().Server.APIVersion) {
				setBearerInsufficientScopeChallenge(w)
				writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This organization token cannot access this route.")
				return
			}
			ownerID, err := a.Store.OrganizationOwnerID(r.Context(), apiToken.OrgID)
			if err != nil {
				writeBearerUnauthorized(w, r, "Authentication is required.")
				return
			}
			user, err := a.Store.UserByID(r.Context(), ownerID)
			if err != nil {
				writeBearerUnauthorized(w, r, "Authentication is required.")
				return
			}
			if err := a.Store.TouchOrganizationAPIToken(r.Context(), apiToken.TokenHash, time.Now()); err != nil {
				writeBearerUnauthorized(w, r, "Authentication is required.")
				return
			}
			ctx := context.WithValue(r.Context(), organizationTokenContextKey{}, organizationTokenPrincipal{User: user, Token: apiToken})
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		if strings.HasPrefix(token, userTokenPrefix) {
			apiToken, err := a.Store.UserAPITokenByHash(r.Context(), service.HashToken(token), time.Now())
			if err != nil {
				writeBearerUnauthorized(w, r, "Authentication is required.")
				return
			}
			if r.Method != http.MethodGet && apiToken.Scope == "read" {
				setBearerInsufficientScopeChallenge(w)
				writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
				return
			}
		}
		_, user, ok := a.currentUser(r)
		if !ok {
			writeBearerUnauthorized(w, r, "Authentication is required.")
			return
		}
		a.recordModerationUserActivity(r.Context(), user.ID, "api_request", "success")
		next.ServeHTTP(w, r)
	})
}

func orgTokenPathMatches(path, version, slug string) bool {
	prefix := "/api/" + version + "/orgs/"
	if slug == "" || !strings.HasPrefix(path, prefix) {
		return false
	}
	remaining := strings.TrimPrefix(path, prefix)
	parts := strings.SplitN(remaining, "/", 2)
	return len(parts) >= 1 && parts[0] == slug
}

func orgTokenScopeAllows(scope, method, path, version string) bool {
	if scope == "agent" {
		return strings.Contains(path, "/agents/") || strings.HasSuffix(path, "/agents")
	}
	if scope == "read" {
		return method == http.MethodGet
	}
	if scope == "read-write" {
		if method == http.MethodDelete {
			return false
		}
		base := "/api/" + version + "/orgs/"
		relative := strings.TrimPrefix(path, base)
		parts := strings.SplitN(relative, "/", 2)
		rest := ""
		if len(parts) == 2 {
			rest = parts[1]
		}
		if method != http.MethodGet && (rest == "" || rest == "settings" || rest == "email" || rest == "transfer" || rest == "members" || strings.HasPrefix(rest, "members/") || rest == "tokens" || strings.HasPrefix(rest, "tokens/") || rest == "invites" || strings.HasPrefix(rest, "invites/") || rest == "domains" || strings.HasPrefix(rest, "domains/")) {
			return false
		}
		return true
	}
	return scope == "global"
}

func (a *App) organizationTokenBoundary(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fields := strings.Fields(r.Header.Get("Authorization"))
		if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") || !strings.HasPrefix(fields[1], "org_") {
			next.ServeHTTP(w, r)
			return
		}
		if a.Store == nil || len(fields[1]) > 128 {
			writeBearerUnauthorized(w, r, "Authentication is required.")
			return
		}
		token, err := a.Store.OrganizationAPITokenByHash(r.Context(), service.HashToken(fields[1]), time.Now())
		if err != nil {
			writeBearerUnauthorized(w, r, "Authentication is required.")
			return
		}
		if !orgTokenPathMatches(r.URL.Path, a.configSnapshot().Server.APIVersion, token.OrgSlug) || !orgTokenScopeAllows(token.Scope, r.Method, r.URL.Path, a.configSnapshot().Server.APIVersion) {
			setBearerInsufficientScopeChallenge(w)
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This organization token cannot access this route.")
			return
		}
		ownerID, err := a.Store.OrganizationOwnerID(r.Context(), token.OrgID)
		if err != nil {
			writeBearerUnauthorized(w, r, "Authentication is required.")
			return
		}
		user, err := a.Store.UserByID(r.Context(), ownerID)
		if err != nil || a.Store.TouchOrganizationAPIToken(r.Context(), token.TokenHash, time.Now()) != nil {
			writeBearerUnauthorized(w, r, "Authentication is required.")
			return
		}
		ctx := context.WithValue(r.Context(), organizationTokenContextKey{}, organizationTokenPrincipal{User: user, Token: token})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func rejectOrganizationToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fields := strings.Fields(r.Header.Get("Authorization"))
		if len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") && strings.HasPrefix(fields[1], "org_") {
			setBearerInsufficientScopeChallenge(w)
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Organization tokens cannot access the organization collection.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func validUserTokenScope(scope string) bool {
	return scope == "read" || scope == "read-write" || scope == "global"
}

func (a *App) allowedUserEmailDomain(email string) bool {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(email)), "@")
	if len(parts) != 2 {
		return false
	}
	domain := parts[1]
	registration := a.configSnapshot().Users.Registration
	if len(registration.AllowedDomains) > 0 {
		allowed := false
		for _, candidate := range registration.AllowedDomains {
			candidate = strings.ToLower(strings.TrimSpace(candidate))
			if domain == candidate || strings.HasSuffix(domain, "."+candidate) {
				allowed = true
				break
			}
		}
		if !allowed {
			return false
		}
	}
	for _, candidate := range registration.BlockedDomains {
		candidate = strings.ToLower(strings.TrimSpace(candidate))
		if domain == candidate || strings.HasSuffix(domain, "."+candidate) {
			return false
		}
	}
	return true
}

func (a *App) adminUsers(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	csrfCookie, _ := r.Cookie(csrfCookieName)
	csrf := ""
	if csrfCookie != nil && service.CSRFMatches(csrfCookie.Value, session.CSRFHash) {
		csrf = csrfCookie.Value
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "The form expired.", http.StatusForbidden)
			return
		}
		if action := r.FormValue("action"); action == "suspend" || action == "unsuspend" {
			userID := strings.TrimSpace(r.FormValue("user_id"))
			if userID == "" {
				http.Error(w, "A user ID is required.", http.StatusBadRequest)
				return
			}
			if err := a.Store.SetUserSuspended(r.Context(), userID, action == "suspend"); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					http.NotFound(w, r)
					return
				}
				a.internalError(w, r, err)
				return
			}
			http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/users", http.StatusSeeOther)
			return
		}
		username := nameutil.Normalize(r.FormValue("username"))
		email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
		if !validRegularUsername(username) || !validUserEmail(email) || !a.allowedUserEmailDomain(email) {
			http.Error(w, "Enter a permitted username and email address.", http.StatusBadRequest)
			return
		}
		if _, err := a.Store.UserByUsername(r.Context(), username); err == nil {
			http.Error(w, "Unable to create invite.", http.StatusConflict)
			return
		} else if !errors.Is(err, sql.ErrNoRows) {
			a.internalError(w, r, err)
			return
		}
		if _, err := a.Store.UserByEmail(r.Context(), email); err == nil {
			http.Error(w, "Unable to create invite.", http.StatusConflict)
			return
		} else if !errors.Is(err, sql.ErrNoRows) {
			a.internalError(w, r, err)
			return
		}
		raw, err := service.NewSecret(32)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		days := a.configSnapshot().Users.Registration.InviteExpirationDays
		if days < 1 {
			days = 7
		}
		if err := a.Store.CreateUserInvite(r.Context(), store.UserInvite{TokenHash: service.HashToken(raw), Username: username, Email: email, CreatedBy: admin.ID, MaxUses: 1, ExpiresAt: time.Now().Add(time.Duration(days) * 24 * time.Hour)}); err != nil {
			a.internalError(w, r, err)
			return
		}
		link := "/server/auth/invite/user/" + raw
		a.userForm(w, r, userPageData{Title: "User invite created", Body: template.HTML("<p>Copy and deliver this single-use link to the user. It will not be shown again.</p><p><code>" + template.HTMLEscapeString(link) + "</code></p>")}, http.StatusCreated)
		return
	}
	users, err := a.Store.ListUsers(r.Context(), 100, 0)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body strings.Builder
	body.WriteString("<form method=\"post\"><input type=\"hidden\" name=\"csrf_token\" value=\"" + template.HTMLEscapeString(csrf) + "\"><label>Username <input name=\"username\" required minlength=\"2\" maxlength=\"39\"></label><label>Email <input name=\"email\" type=\"email\" required maxlength=\"254\"></label><button>Create invite</button></form><h2>Users</h2><ul>")
	for _, user := range users {
		action, label := "suspend", "Suspend"
		if user.Suspended {
			action, label = "unsuspend", "Unsuspend"
		}
		fmt.Fprintf(&body, "<li>%s · %s · %s<form method=\"post\"><input type=\"hidden\" name=\"csrf_token\" value=\"%s\"><input type=\"hidden\" name=\"user_id\" value=\"%s\"><input type=\"hidden\" name=\"action\" value=\"%s\"><button>%s</button></form></li>", template.HTMLEscapeString(user.Username), template.HTMLEscapeString(user.Email), map[bool]string{true: "suspended", false: "active"}[user.Suspended], template.HTMLEscapeString(csrf), template.HTMLEscapeString(user.ID), action, label)
	}
	body.WriteString("</ul>")
	a.userForm(w, r, userPageData{Title: "Regular users", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) userAPILogin(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Identifier string `json:"identifier"`
		Password   string `json:"password" secret:"true"`
	}
	decoder := newRequestJSONDecoder(http.MaxBytesReader(w, r.Body, 8192))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid login request.")
		return
	}
	key := a.clientIP(r) + "\x00" + strings.ToLower(strings.TrimSpace(input.Identifier))
	allowed, retry := a.allowLogin(key)
	if !allowed {
		a.recordLoginFailureAndMaybeBlock(r, key)
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeAPIError(w, http.StatusTooManyRequests, "RATE_LIMITED", "Too many sign-in attempts.")
		return
	}
	identifier := strings.TrimSpace(input.Identifier)
	var user store.User
	var err error
	err = sql.ErrNoRows
	if a.userAuthEnabled() {
		if strings.Contains(identifier, "@") {
			user, err = a.Store.UserByEmail(r.Context(), strings.ToLower(identifier))
		} else {
			user, err = a.Store.UserByUsername(r.Context(), strings.ToLower(identifier))
			if errors.Is(err, sql.ErrNoRows) {
				user, err = a.Store.UserByID(r.Context(), identifier)
			}
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		a.adminAPILogin(w, r, identifier, input.Password, key)
		return
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	if err == nil {
		lock, locked, lockErr := a.accountLoginLock(r.Context(), r, "user", user.ID)
		if lockErr != nil {
			a.internalError(w, r, lockErr)
			return
		}
		if locked {
			w.Header().Set("Retry-After", strconv.Itoa(accountLockRetryAfter(lock)))
			writeAPIError(w, http.StatusTooManyRequests, "ACCOUNT_LOCKED", "Too many attempts. Try again later or reset your password.")
			return
		}
	}
	if err != nil || !user.Verified || user.Suspended || !service.VerifyPassword(user.PasswordHash, input.Password) {
		if err == nil {
			a.recordModerationUserActivity(r.Context(), user.ID, "login_failure", "failure")
			if _, _, lockErr := a.recordAccountLoginFailure(r, "user", user.ID); lockErr != nil {
				a.Logger.Warn("record user login failure", "error", lockErr)
			}
		}
		a.recordLoginFailureAndMaybeBlock(r, key)
		_ = service.VerifyPassword(a.dummyPasswordHash, input.Password)
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid credentials.")
		return
	}
	a.clearLoginFailure(key)
	if err := a.Store.ClearAccountLoginFailures(r.Context(), "user", user.ID); err != nil {
		a.internalError(w, r, err)
		return
	}
	secret, enabled, factorErr := a.Store.UserTOTPSecret(r.Context(), user.ID)
	if factorErr != nil && !errors.Is(factorErr, sql.ErrNoRows) {
		a.internalError(w, r, factorErr)
		return
	}
	passkeys, factorErr := a.Store.UserPasskeys(r.Context(), user.ID)
	if factorErr != nil {
		a.internalError(w, r, factorErr)
		return
	}
	if enabled && len(secret) > 0 || len(passkeys) > 0 {
		if err := a.issuePartialSession(w, r, "user", user.ID); err != nil {
			a.internalError(w, r, err)
		}
		return
	}
	a.recordModerationUserActivity(r.Context(), user.ID, "login_success", "success")
	a.notifyUserLoginIfNew(r.Context(), r, user)
	a.writeAuthenticatedLoginToken(w, r, "user", user.ID)
}

func (a *App) userTokensAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	if r.Method == http.MethodGet {
		tokens, err := a.Store.ListUserAPITokens(r.Context(), user.ID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": tokens, "count": len(tokens)})
		return
	}
	var input struct {
		Name  string `json:"name"`
		Scope string `json:"scope"`
	}
	decoder := newRequestJSONDecoder(http.MaxBytesReader(w, r.Body, 8192))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid token request.")
		return
	}
	if len(strings.TrimSpace(input.Name)) < 1 || len(input.Name) > 100 {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Token name must be 1 to 100 characters.")
		return
	}
	if input.Scope == "" {
		input.Scope = "read"
	}
	if !validUserTokenScope(input.Scope) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Token scope is invalid.")
		return
	}
	secret, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	secret = userTokenPrefix + secret
	token := store.UserAPIToken{UserID: user.ID, Name: strings.TrimSpace(input.Name), TokenHash: service.HashToken(secret), TokenPrefix: secret[:8], TokenLast4: secret[len(secret)-4:], Scope: input.Scope}
	token.ID, err = a.Store.CreateUserAPITokenWithID(r.Context(), token)
	if err != nil {
		writeAPIError(w, http.StatusConflict, "CONFLICT", "A token with this name already exists.")
		return
	}
	a.recordAudit(r, audit.Entry{Event: "token.created", Category: "tokens", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "token", "id": secret[:12]}, Details: map[string]any{"scope": input.Scope}, Result: "success", Source: "api"})
	a.notifyUser(r.Context(), user, "api_token_created", "security", "API token created", "A new API token was created for your account.", "/users/tokens", false)
	token.TokenHash = ""
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"token": secret, "details": token}})
}

func (a *App) revokeUserTokenAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Token ID is invalid.")
		return
	}
	if err := a.Store.RevokeUserAPIToken(r.Context(), user.ID, id); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "token.revoked", Category: "tokens", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "token", "id": strconv.FormatInt(id, 10)}, Result: "success", Source: "api"})
	a.notifyUser(r.Context(), user, "api_token_revoked", "security", "API token revoked", "An API token was revoked from your account.", "/users/tokens", false)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"message": "Token revoked successfully."}})
}

func (a *App) userTokenDetailsAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Token ID is invalid.")
		return
	}
	token, err := a.Store.UserAPITokenByID(r.Context(), user.ID, id)
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Token not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": token})
}

func (a *App) rotateUserTokenAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Token ID is invalid.")
		return
	}
	if _, err := a.Store.UserAPITokenByID(r.Context(), user.ID, id); errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Token not found.")
		return
	} else if err != nil {
		a.internalError(w, r, err)
		return
	}
	secret, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	secret = userTokenPrefix + secret
	if err := a.Store.RotateUserAPIToken(r.Context(), user.ID, id, service.HashToken(secret), secret[:8], secret[len(secret)-4:]); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "token.rotated", Category: "tokens", Severity: "warn", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "token", "id": secret[:12]}, Result: "success", Source: "api"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": id, "token": secret}})
}

func (a *App) rotateUserTokenPage(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if parseLimitedForm(w, r, 8192) != nil || !a.userPostCSRF(r) {
		http.Error(w, "The form expired.", http.StatusForbidden)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	if _, err := a.Store.UserAPITokenByID(r.Context(), user.ID, id); err != nil {
		http.NotFound(w, r)
		return
	}
	secret, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	secret = userTokenPrefix + secret
	if err := a.Store.RotateUserAPIToken(r.Context(), user.ID, id, service.HashToken(secret), secret[:8], secret[len(secret)-4:]); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.putAdminProfileTokenFlash(service.HashToken(session.TokenHash), secret)
	a.recordAudit(r, audit.Entry{Event: "token.rotated", Category: "tokens", Severity: "warn", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "token", "id": secret[:12]}, Result: "success"})
	http.Redirect(w, r, "/users/tokens", http.StatusSeeOther)
}

func (a *App) deleteUserTokenPage(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if parseLimitedForm(w, r, 8192) != nil || !a.userPostCSRF(r) {
		http.Error(w, "The form expired.", http.StatusForbidden)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	if _, err := a.Store.UserAPITokenByID(r.Context(), user.ID, id); errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	} else if err != nil {
		a.internalError(w, r, err)
		return
	}
	if err := a.Store.RevokeUserAPIToken(r.Context(), user.ID, id); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "token.revoked", Category: "tokens", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "token", "id": strconv.FormatInt(id, 10)}, Result: "success"})
	a.notifyUser(r.Context(), user, "api_token_revoked", "security", "API token revoked", "An API token was revoked from your account.", "/users/tokens", false)
	http.Redirect(w, r, "/users/tokens", http.StatusSeeOther)
}
