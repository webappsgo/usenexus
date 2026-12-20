package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"html/template"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-ldap/ldap/v3"
	"github.com/webappsgo/usenexus/src/common/adminroute"
	"github.com/webappsgo/usenexus/src/config"
	nameutil "github.com/webappsgo/usenexus/src/name"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type externalAuthPending struct {
	Provider, ExternalID, Username, Email, DisplayName, AccountType string
	EmailVerified                                                   bool
	Groups                                                          []string
	CSRF                                                            string
	Expires                                                         time.Time
}

var (
	errExternalLoginRedirected   = errors.New("external login completed with a redirect")
	errExternalAdminGroupRevoked = errors.New("external administrator group membership was revoked")
)

func hasEnabledOIDCProvider(settings config.OIDCConfig) bool {
	if !settings.Enabled {
		return false
	}
	for _, provider := range settings.Providers {
		if provider.Enabled {
			return true
		}
	}
	return false
}

func hasEnabledLDAPProvider(settings config.LDAPConfig) bool {
	if !settings.Enabled {
		return false
	}
	for _, provider := range settings.Providers {
		if provider.Enabled {
			return true
		}
	}
	return false
}

func hasEnabledSAMLProvider(settings config.SAMLConfig) bool {
	if !settings.Enabled {
		return false
	}
	for _, provider := range settings.Providers {
		if provider.Enabled {
			return true
		}
	}
	return false
}

func externalAdminGroupAllowed(groups, adminGroups []string) bool {
	if len(adminGroups) == 0 {
		return true
	}
	for _, group := range groups {
		for _, allowed := range adminGroups {
			if group == allowed {
				return true
			}
		}
	}
	return false
}

func (a *App) startExternalAccountSession(w http.ResponseWriter, r *http.Request, accountType, accountID string) (bool, error) {
	if accountType == "admin" {
		admin, err := a.Store.AdminByID(r.Context(), accountID)
		if err != nil {
			return false, err
		}
		passkeys, err := a.Store.AdminPasskeys(r.Context(), accountID)
		if err != nil {
			return false, err
		}
		if len(admin.TOTPSecret) > 0 || len(passkeys) > 0 {
			return true, a.issuePartialSession(w, r, "admin", accountID)
		}
		return false, a.startSession(w, r, admin)
	}
	if accountType != "user" {
		return false, errors.New("unsupported external account type")
	}
	user, err := a.Store.UserByID(r.Context(), accountID)
	if err != nil {
		return false, err
	}
	if !user.Verified || user.Suspended {
		return false, errors.New("external user account is not active")
	}
	_, totpEnabled, err := a.Store.UserTOTPSecret(r.Context(), accountID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	passkeys, err := a.Store.UserPasskeys(r.Context(), accountID)
	if err != nil {
		return false, err
	}
	if totpEnabled || len(passkeys) > 0 {
		return true, a.issuePartialSession(w, r, "user", accountID)
	}
	a.notifyUserLoginIfNew(r.Context(), r, user)
	return false, a.createUserSession(w, r, user)
}

func (a *App) completeLinkedExternalLogin(w http.ResponseWriter, r *http.Request, linked store.ExternalIdentity, identity ldapIdentity, adminGroups []string) error {
	if linked.AccountType == "admin" && !externalAdminGroupAllowed(identity.Groups, adminGroups) {
		a.recordAuthentication(linked.Provider, "admin_group_revoked")
		return errExternalAdminGroupRevoked
	}
	if err := a.Store.SyncExternalIdentity(r.Context(), linked.Provider, linked.ExternalID, identity.Groups, time.Now()); err != nil {
		return fmt.Errorf("update external identity groups: %w", err)
	}
	requiresMFA, err := a.startExternalAccountSession(w, r, linked.AccountType, linked.AccountID)
	if err != nil {
		return err
	}
	if requiresMFA {
		http.Redirect(w, r, "/server/auth/2fa", http.StatusSeeOther)
		return errExternalLoginRedirected
	}
	if linked.AccountType == "admin" {
		admin, err := a.Store.AdminByID(r.Context(), linked.AccountID)
		if err == nil {
			a.notifyOtherAdminsOfLogin(r.Context(), admin)
		} else {
			a.Logger.Warn("load administrator for external login notification", "admin_id", linked.AccountID, "error", err)
		}
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath, http.StatusSeeOther)
	} else {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
	}
	return errExternalLoginRedirected
}

func (a *App) renderExternalUsernamePage(w http.ResponseWriter, r *http.Request, pending externalAuthPending, message string, status int) {
	a.userForm(w, r, userPageData{
		Title:   "Choose your username",
		Lead:    "Your identity provider authenticated you. Confirm the local username for your new account.",
		Message: message,
		Action:  "/server/auth/external/username",
		CSRF:    cookieValue(r, "usenexus_external_csrf"),
		Submit:  "Create account",
		Fields:  []userField{{Name: "username", Label: "Username", Type: "text", Value: pending.Username, Attrs: template.HTMLAttr(`required minlength="3" maxlength="64" autocomplete="username"`)}},
		Form:    true,
	}, status)
}

func (a *App) externalLDAPChooser(w http.ResponseWriter, r *http.Request) {
	cfg := a.configSnapshot().Server.Auth.LDAP
	if !cfg.Enabled {
		http.NotFound(w, r)
		return
	}
	var body strings.Builder
	body.WriteString(`<section class="section-card" aria-labelledby="organization-sign-in-heading"><h2 id="organization-sign-in-heading">Sign in with your organization</h2><ul>`)
	for _, provider := range cfg.Providers {
		if provider.Enabled {
			body.WriteString(`<li><a href="/server/auth/ldap/` + template.HTMLEscapeString(url.PathEscape(provider.Name)) + `">` + template.HTMLEscapeString(provider.DisplayName) + `</a></li>`)
		}
	}
	body.WriteString(`</ul></section>`)
	a.userForm(w, r, userPageData{Title: "Sign in with your organization", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) externalLDAPLogin(w http.ResponseWriter, r *http.Request) {
	cfg := a.configSnapshot().Server.Auth.LDAP
	provider, ok := findLDAP(cfg.Providers, chi.URLParam(r, "provider"))
	if !cfg.Enabled || !ok || !provider.Enabled {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		csrf, err := service.NewSecret(32)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		a.setExternalCookie(w, r, "usenexus_external_csrf", csrf, time.Now().Add(10*time.Minute))
		a.userForm(w, r, userPageData{
			Title:  "Sign in with " + provider.DisplayName,
			Action: r.URL.Path,
			CSRF:   csrf,
			Submit: "Sign in",
			Fields: []userField{
				{Name: "username", Label: "Username", Type: "text", Attrs: template.HTMLAttr(`autocomplete="username" required`)},
				{Name: "password", Label: "Password", Type: "password", Attrs: template.HTMLAttr(`autocomplete="current-password" required`)},
			},
			Form: true,
		}, http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if parseLimitedForm(w, r, 8192, "password") != nil || !a.validExternalCSRF(r) {
		http.Error(w, "The sign-in form expired.", http.StatusForbidden)
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	identity, err := authenticateLDAP(r.Context(), provider, username, password)
	if err != nil {
		a.recordAuthentication("ldap", "failed")
		http.Error(w, "Invalid credentials.", http.StatusUnauthorized)
		return
	}
	a.recordAuthentication("ldap", "success")
	linked, err := a.Store.ExternalIdentityByKey(r.Context(), "ldap:"+provider.Name, identity.ExternalID)
	if err == nil {
		if loginErr := a.completeLinkedExternalLogin(w, r, linked, identity, provider.AdminGroups); loginErr != nil && !errors.Is(loginErr, errExternalLoginRedirected) {
			if errors.Is(loginErr, errExternalAdminGroupRevoked) {
				http.Error(w, "This account is not authorized.", http.StatusForbidden)
				return
			}
			a.internalError(w, r, loginErr)
		}
		return
	}
	if !provider.AutoRegister {
		http.Error(w, "This account needs to be provisioned by an administrator.", http.StatusForbidden)
		return
	}
	accountType := "user"
	admin := false
	for _, group := range identity.Groups {
		for _, allowed := range provider.AdminGroups {
			if group == allowed {
				admin = true
			}
		}
	}
	if admin {
		accountType = "admin"
	}
	token, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	csrf, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	name := normalizeExternalCandidate(identity.Username, identity.Email, identity.ExternalID)
	available, err := a.externalUsernameAvailable(r.Context(), name, accountType)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !available {
		name, err = suggestExternalUsername(name, accountType, func(candidate string) (bool, error) {
			return a.externalUsernameAvailable(r.Context(), candidate, accountType)
		})
		if err != nil {
			a.internalError(w, r, err)
			return
		}
	}
	a.externalAuthMu.Lock()
	a.externalAuthPending[service.HashToken(token)] = externalAuthPending{Provider: "ldap:" + provider.Name, ExternalID: identity.ExternalID, Username: name, Email: identity.Email, EmailVerified: identity.EmailVerified, DisplayName: identity.DisplayName, AccountType: accountType, Groups: identity.Groups, CSRF: service.HashToken(csrf), Expires: time.Now().Add(10 * time.Minute)}
	a.externalAuthMu.Unlock()
	a.setExternalCookie(w, r, "usenexus_external_auth", token, time.Now().Add(10*time.Minute))
	a.setExternalCookie(w, r, "usenexus_external_csrf", csrf, time.Now().Add(10*time.Minute))
	http.Redirect(w, r, "/server/auth/external/username", http.StatusSeeOther)
}

type ldapIdentity struct {
	ExternalID, Username, Email, DisplayName string
	EmailVerified                            bool
	Groups                                   []string
}

func authenticateLDAP(ctx context.Context, p config.LDAPProvider, username, password string) (identity ldapIdentity, resultErr error) {
	if username == "" || password == "" || len(username) > 256 || len(password) > 1024 {
		return ldapIdentity{}, errors.New("invalid credentials")
	}
	u, err := url.Parse(p.Server)
	if err != nil {
		return ldapIdentity{}, err
	}
	timeout := 5 * time.Second
	if p.ConnectTimeout != "" {
		if d, e := time.ParseDuration(p.ConnectTimeout); e == nil {
			timeout = d
		}
	}
	conn, err := ldap.DialURL(p.Server, ldap.DialWithDialer(&net.Dialer{Timeout: timeout}), ldap.DialWithTLSConfig(&tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}))
	if err != nil {
		return ldapIdentity{}, err
	}
	defer func() {
		if err := conn.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close LDAP connection: %w", err))
		}
	}()
	if p.TLSMode == "starttls" {
		if err := conn.StartTLS(&tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}); err != nil {
			return ldapIdentity{}, err
		}
	}
	if p.BindDN == "" || p.BindPassword == "" {
		return ldapIdentity{}, errors.New("service bind is not configured")
	}
	if err := conn.Bind(p.BindDN, p.BindPassword); err != nil {
		return ldapIdentity{}, err
	}
	filter := strings.ReplaceAll(p.UserFilter, "{username}", ldap.EscapeFilter(username))
	if _, err := ldap.CompileFilter(filter); err != nil {
		return ldapIdentity{}, err
	}
	attrs := []string{}
	for _, key := range []string{"username", "email", "email_verified", "name", "groups", "external_id"} {
		if v := p.Attributes[key]; v != "" {
			attrs = append(attrs, v)
		}
	}
	res, err := conn.Search(ldap.NewSearchRequest(p.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false, filter, attrs, nil))
	if err != nil || len(res.Entries) != 1 {
		return ldapIdentity{}, errors.New("invalid credentials")
	}
	entry := res.Entries[0]
	if err := conn.Bind(entry.DN, password); err != nil {
		return ldapIdentity{}, errors.New("invalid credentials")
	}
	get := func(key string) string { return entry.GetAttributeValue(p.Attributes[key]) }
	external := get("external_id")
	if external == "" {
		external = get("username")
	}
	if external == "" {
		external = entry.DN
	}
	return ldapIdentity{ExternalID: external, Username: get("username"), Email: get("email"), EmailVerified: parseExternalBool(get("email_verified")), DisplayName: get("name"), Groups: entry.GetAttributeValues(p.Attributes["groups"])}, nil
}

func parseExternalBool(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "1", "yes":
		return true
	}
	return false
}

func (a *App) externalUsername(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("usenexus_external_auth")
	if err != nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	key := service.HashToken(cookie.Value)
	a.externalAuthMu.Lock()
	pending, ok := a.externalAuthPending[key]
	if !ok || time.Now().After(pending.Expires) {
		delete(a.externalAuthPending, key)
		a.externalAuthMu.Unlock()
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	a.externalAuthMu.Unlock()
	if r.Method == http.MethodGet {
		a.renderExternalUsernamePage(w, r, pending, "", http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if parseLimitedForm(w, r, 4096) != nil || !a.validateCSRFSource(r) || !service.CSRFMatches(r.PostFormValue("csrf_token"), pending.CSRF) {
		http.Error(w, "The form expired.", http.StatusForbidden)
		return
	}
	username := nameutil.Normalize(strings.TrimPrefix(strings.TrimSpace(r.FormValue("username")), "@"))
	if !validExternalUsername(username, pending.AccountType) {
		a.renderExternalUsernameError(w, r, pending, "Choose a valid username.")
		return
	}
	available, err := a.externalUsernameAvailable(r.Context(), username, pending.AccountType)
	if err != nil || !available {
		a.renderExternalUsernameError(w, r, pending, "That username is unavailable. Choose another.")
		return
	}
	secret, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	hash, err := service.HashPassword(secret)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if pending.AccountType == "user" {
		requireVerification := a.configSnapshot().Users.RequireEmailVerification && a.emailConfigured()
		user := store.User{Username: username, Email: pending.Email, DisplayName: pending.DisplayName, PasswordHash: hash, Verified: !requireVerification || pending.EmailVerified, Role: "user"}
		if user.Email == "" {
			user.Email = username + "@external.invalid"
		}
		if err := a.Store.CreateUser(r.Context(), user); err != nil {
			a.renderExternalUsernameError(w, r, pending, "The account could not be created.")
			return
		}
		user, err = a.Store.UserByUsername(r.Context(), username)
		if err == nil {
			err = a.Store.LinkExternalIdentity(r.Context(), store.ExternalIdentity{Provider: pending.Provider, ExternalID: pending.ExternalID, AccountType: "user", AccountID: user.ID, Groups: pending.Groups})
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if !user.Verified {
			a.finishExternalPending(w, r, key)
			http.Error(w, "Verify your account email before signing in. Contact the administrator to request a verification message.", http.StatusForbidden)
			return
		}
		if err := a.createUserSession(w, r, user); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.finishExternalPending(w, r, key)
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}
	if a.configSnapshot().Users.RequireEmailVerification && a.emailConfigured() && !pending.EmailVerified {
		a.renderExternalUsernameError(w, r, pending, "The identity provider has not verified this email address.")
		return
	}
	admin := store.Admin{Username: username, Email: pending.Email, PasswordHash: hash}
	if err := a.Store.CreateAdmin(r.Context(), admin); err != nil {
		a.renderExternalUsernameError(w, r, pending, "The account could not be created.")
		return
	}
	admin, err = a.Store.AdminByUsername(r.Context(), username)
	if err == nil {
		err = a.Store.LinkExternalIdentity(r.Context(), store.ExternalIdentity{Provider: pending.Provider, ExternalID: pending.ExternalID, AccountType: "admin", AccountID: admin.ID, Groups: pending.Groups})
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if err := a.startSession(w, r, admin); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.finishExternalPending(w, r, key)
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath, http.StatusSeeOther)
}

func (a *App) renderExternalUsernameError(w http.ResponseWriter, r *http.Request, p externalAuthPending, message string) {
	a.renderExternalUsernamePage(w, r, p, message, http.StatusBadRequest)
}
func (a *App) finishExternalPending(w http.ResponseWriter, r *http.Request, key string) {
	a.externalAuthMu.Lock()
	delete(a.externalAuthPending, key)
	a.externalAuthMu.Unlock()
	for _, name := range []string{"usenexus_external_auth", "usenexus_external_csrf"} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/server/auth", MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true, Secure: a.sessionCookieSecure(r), SameSite: http.SameSiteLaxMode})
	}
}
func (a *App) externalUsernameAvailable(ctx context.Context, name, accountType string) (bool, error) {
	if accountType == "admin" {
		if !nameutil.ValidSlugSyntax(name) || adminroute.IsReservedUsername(name) {
			return false, nil
		}
		_, err := a.Store.AdminByUsername(ctx, name)
		if err == nil {
			return false, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
		if adminroute.IsReservedUsername(name) {
			return false, nil
		}
		return a.Store.ExternalUsernameAvailable(ctx, name)
	}
	if accountType != "user" || !nameutil.ValidSlug(name) {
		return false, nil
	}
	return a.Store.ExternalUsernameAvailable(ctx, name)
}
func validExternalUsername(username, accountType string) bool {
	switch accountType {
	case "user":
		return nameutil.ValidSlug(username)
	case "admin":
		return nameutil.ValidSlugSyntax(username) && !adminroute.IsReservedUsername(username)
	default:
		return false
	}
}
func normalizeExternalCandidate(username, email, stable string) string {
	candidate := strings.TrimSpace(username)
	if candidate == "" {
		candidate = email
	}
	if candidate == "" {
		candidate = stable
	}
	candidate = strings.TrimPrefix(candidate, "@")
	if strings.Contains(candidate, "@") {
		candidate = strings.SplitN(candidate, "@", 2)[0]
	}
	candidate = nameutil.Normalize(candidate)
	if !nameutil.ValidSlugSyntax(candidate) {
		candidate = "user"
	}
	return candidate
}
func suggestExternalUsername(base, accountType string, available func(string) (bool, error)) (string, error) {
	base = nameutil.Normalize(base)
	if len(base) > 32 {
		base = base[:32]
	}
	base = strings.TrimRight(base, "-")
	if len(base) < 2 {
		base = "user"
	}
	for attempt := 0; attempt < 64; attempt++ {
		number, err := rand.Int(rand.Reader, big.NewInt(900000))
		if err != nil {
			return "", fmt.Errorf("generate external username suggestion: %w", err)
		}
		suffix := fmt.Sprintf("%06d", 100000+number.Int64())
		candidate := base + suffix
		if !validExternalUsername(candidate, accountType) {
			candidate = base + "-" + suffix
		}
		if !validExternalUsername(candidate, accountType) {
			continue
		}
		isAvailable, err := available(candidate)
		if err != nil {
			return "", fmt.Errorf("check external username suggestion: %w", err)
		}
		if isAvailable {
			return candidate, nil
		}
	}
	return "", errors.New("could not find an available external username suggestion")
}
func (a *App) setExternalCookie(w http.ResponseWriter, r *http.Request, name, value string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/server/auth", Expires: expires, MaxAge: int(time.Until(expires).Seconds()), HttpOnly: true, Secure: a.sessionCookieSecure(r), SameSite: http.SameSiteLaxMode})
}
func (a *App) validExternalCSRF(r *http.Request) bool {
	cookie, err := r.Cookie("usenexus_external_csrf")
	return err == nil && a.validateCSRFSource(r) && service.CSRFMatches(r.PostFormValue("csrf_token"), service.HashToken(cookie.Value))
}
