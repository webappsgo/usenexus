package server

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"golang.org/x/oauth2"
)

type oidcAuthTransaction struct {
	Provider               string
	State, Nonce, Verifier string
	Expires                time.Time
}

const oidcStateCookiePrefix = "usenexus_oidc_state_"

func oidcStateCookieName(state string) string {
	digest := service.HashToken(state)
	return oidcStateCookiePrefix + digest[:16]
}

func oidcStateCookiePath(basePath, provider string) string {
	return strings.TrimRight(basePath, "/") + "/server/auth/oidc/" + provider + "/callback"
}

func oidcStateCookieMatches(r *http.Request, state string) bool {
	cookie, err := r.Cookie(oidcStateCookieName(state))
	if err != nil {
		return false
	}
	expected := service.HashToken(state)
	return subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(expected)) == 1
}

func (a *App) clearOIDCStateCookie(w http.ResponseWriter, r *http.Request, provider, state string) {
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName(state),
		Value:    "",
		Path:     oidcStateCookiePath(a.requestBaseURLPrefix(r), provider),
		MaxAge:   -1,
		Expires:  time.Unix(1, 0),
		HttpOnly: true,
		Secure:   a.sessionCookieSecure(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func (a *App) oidcLogin(w http.ResponseWriter, r *http.Request) {
	cfg := a.configSnapshot().Server.Auth.OIDC
	name := chi.URLParam(r, "provider")
	provider, ok := findOIDC(cfg.Providers, name)
	if !cfg.Enabled || !ok || !provider.Enabled {
		http.NotFound(w, r)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/callback") {
		a.oidcCallback(w, r, provider)
		return
	}
	callback, ok := a.BuildAbsoluteURL(r, "/server/auth/oidc/"+provider.Name+"/callback")
	if !ok {
		a.warnMissingPublicOrigin(r, "OIDC sign-in for provider "+provider.Name)
		http.Error(w, "This sign-in provider is temporarily unavailable. Contact the administrator.", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	issuer, err := oidc.NewProvider(ctx, provider.Issuer)
	if err != nil {
		http.Error(w, "The identity provider is unavailable.", http.StatusBadGateway)
		return
	}
	state, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	nonce, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	verifier, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	scopes := append([]string{}, provider.Scopes...)
	if !containsString(scopes, "openid") {
		scopes = append(scopes, "openid")
	}
	if len(scopes) == 1 {
		scopes = append(scopes, "profile", "email")
	}
	config := oauth2.Config{ClientID: provider.ClientID, ClientSecret: provider.ClientSecret, Endpoint: issuer.Endpoint(), RedirectURL: callback, Scopes: scopes}
	a.externalAuthMu.Lock()
	for key, transaction := range a.oidcAuthPending {
		if time.Now().After(transaction.Expires) {
			delete(a.oidcAuthPending, key)
		}
	}
	a.oidcAuthPending[service.HashToken(state)] = oidcAuthTransaction{Provider: provider.Name, State: state, Nonce: nonce, Verifier: verifier, Expires: time.Now().Add(5 * time.Minute)}
	a.externalAuthMu.Unlock()
	stateCookie := &http.Cookie{
		Name:     oidcStateCookieName(state),
		Value:    service.HashToken(state),
		Path:     oidcStateCookiePath(a.requestBaseURLPrefix(r), provider.Name),
		Expires:  time.Now().Add(5 * time.Minute),
		MaxAge:   300,
		HttpOnly: true,
		Secure:   a.sessionCookieSecure(r),
		SameSite: http.SameSiteLaxMode,
	}
	http.SetCookie(w, stateCookie)
	options := []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("nonce", nonce)}
	if provider.PKCE {
		options = append(options, oauth2.S256ChallengeOption(verifier))
	}
	http.Redirect(w, r, config.AuthCodeURL(state, options...), http.StatusFound)
}

func (a *App) oidcCallback(w http.ResponseWriter, r *http.Request, provider config.OIDCProvider) {
	state := r.URL.Query().Get("state")
	if state == "" {
		http.Error(w, "The sign-in request is invalid or expired.", http.StatusBadRequest)
		return
	}
	if !oidcStateCookieMatches(r, state) {
		a.recordAuthentication("oidc", "failed")
		http.Error(w, "The sign-in request is invalid or expired.", http.StatusBadRequest)
		return
	}
	a.clearOIDCStateCookie(w, r, provider.Name, state)
	key := service.HashToken(state)
	a.externalAuthMu.Lock()
	transaction, ok := a.oidcAuthPending[key]
	if ok {
		delete(a.oidcAuthPending, key)
	}
	a.externalAuthMu.Unlock()
	if !ok || transaction.Provider != provider.Name || time.Now().After(transaction.Expires) || subtle.ConstantTimeCompare([]byte(state), []byte(transaction.State)) != 1 || r.URL.Query().Get("error") != "" {
		a.recordAuthentication("oidc", "failed")
		http.Error(w, "The sign-in request is invalid or expired.", http.StatusBadRequest)
		return
	}
	callback, absolute := a.BuildAbsoluteURL(r, "/server/auth/oidc/"+provider.Name+"/callback")
	if !absolute {
		a.warnMissingPublicOrigin(r, "OIDC sign-in for provider "+provider.Name)
		http.Error(w, "This sign-in provider is temporarily unavailable. Contact the administrator.", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	issuer, err := oidc.NewProvider(ctx, provider.Issuer)
	if err != nil {
		http.Error(w, "The identity provider is unavailable.", http.StatusBadGateway)
		return
	}
	scopes := append([]string{}, provider.Scopes...)
	if !containsString(scopes, "openid") {
		scopes = append(scopes, "openid")
	}
	if len(scopes) == 1 {
		scopes = append(scopes, "profile", "email")
	}
	oauthConfig := oauth2.Config{ClientID: provider.ClientID, ClientSecret: provider.ClientSecret, Endpoint: issuer.Endpoint(), RedirectURL: callback, Scopes: scopes}
	token, err := oauthConfig.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(transaction.Verifier))
	if err != nil {
		a.recordAuthentication("oidc", "failed")
		http.Error(w, "The identity provider rejected the sign-in.", http.StatusUnauthorized)
		return
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		http.Error(w, "The identity provider returned an invalid response.", http.StatusUnauthorized)
		return
	}
	verifier := issuer.Verifier(&oidc.Config{ClientID: provider.ClientID})
	idToken, err := verifier.Verify(ctx, rawIDToken)
	if err != nil {
		http.Error(w, "The identity provider returned an invalid response.", http.StatusUnauthorized)
		return
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(transaction.Nonce)) != 1 {
		http.Error(w, "The identity provider returned an invalid response.", http.StatusUnauthorized)
		return
	}
	claims := map[string]any{}
	if err := idToken.Claims(&claims); err != nil {
		http.Error(w, "The identity provider returned an invalid response.", http.StatusUnauthorized)
		return
	}
	identity := mapOIDCIdentity(provider, idToken.Subject, claims)
	if identity.ExternalID == "" {
		http.Error(w, "The identity provider returned an invalid response.", http.StatusUnauthorized)
		return
	}
	a.recordAuthentication("oidc", "success")
	a.completeExternalLogin(w, r, "oidc:"+provider.Name, identity, provider.AutoRegister, provider.AdminGroups)
}

func mapOIDCIdentity(provider config.OIDCProvider, subject string, claims map[string]any) ldapIdentity {
	read := func(field, fallback string) string {
		name := provider.ClaimsMapping[field]
		if name == "" {
			name = fallback
		}
		value, _ := claims[name].(string)
		return strings.TrimSpace(value)
	}
	groups := claimStringValues(claims[func() string {
		if provider.ClaimsMapping["groups"] != "" {
			return provider.ClaimsMapping["groups"]
		}
		return "groups"
	}()])
	verifiedClaim := provider.ClaimsMapping["email_verified"]
	if verifiedClaim == "" {
		verifiedClaim = "email_verified"
	}
	verified, _ := claims[verifiedClaim].(bool)
	return ldapIdentity{ExternalID: subject, Username: read("username", "preferred_username"), Email: read("email", "email"), EmailVerified: verified, DisplayName: read("name", "name"), Groups: groups}
}

func claimStringValues(value any) []string {
	switch value := value.(type) {
	case []any:
		out := make([]string, 0, len(value))
		for _, item := range value {
			if text, ok := item.(string); ok && text != "" {
				out = append(out, text)
			}
		}
		return out
	case []string:
		return value
	case string:
		if value != "" {
			return []string{value}
		}
	}
	return []string{}
}

func (a *App) completeExternalLogin(w http.ResponseWriter, r *http.Request, source string, identity ldapIdentity, autoRegister bool, adminGroups []string) {
	linked, err := a.Store.ExternalIdentityByKey(r.Context(), source, identity.ExternalID)
	if err == nil {
		loginErr := a.completeLinkedExternalLogin(w, r, linked, identity, adminGroups)
		if errors.Is(loginErr, errExternalAdminGroupRevoked) {
			http.Error(w, "This account is not authorized.", http.StatusForbidden)
		} else if loginErr != nil && !errors.Is(loginErr, errExternalLoginRedirected) {
			a.internalError(w, r, loginErr)
		}
		return
	}
	if !errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "The identity account could not be loaded.", http.StatusServiceUnavailable)
		return
	}
	if !autoRegister {
		http.Error(w, "This account needs to be provisioned by an administrator.", http.StatusForbidden)
		return
	}
	accountType := "user"
	for _, group := range identity.Groups {
		for _, allowed := range adminGroups {
			if group == allowed {
				accountType = "admin"
			}
		}
	}
	if accountType == "user" && !a.configSnapshot().Users.Enabled {
		http.Error(w, "Regular user accounts are disabled.", http.StatusForbidden)
		return
	}
	username := normalizeExternalCandidate(identity.Username, identity.Email, identity.ExternalID)
	available, err := a.externalUsernameAvailable(r.Context(), username, accountType)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !available {
		username, err = suggestExternalUsername(username, accountType, func(candidate string) (bool, error) {
			return a.externalUsernameAvailable(r.Context(), candidate, accountType)
		})
		if err != nil {
			a.internalError(w, r, err)
			return
		}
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
	a.externalAuthMu.Lock()
	a.externalAuthPending[service.HashToken(token)] = externalAuthPending{Provider: source, ExternalID: identity.ExternalID, Username: username, Email: identity.Email, EmailVerified: identity.EmailVerified, DisplayName: identity.DisplayName, AccountType: accountType, Groups: identity.Groups, CSRF: service.HashToken(csrf), Expires: time.Now().Add(10 * time.Minute)}
	a.externalAuthMu.Unlock()
	a.setExternalCookie(w, r, "usenexus_external_auth", token, time.Now().Add(10*time.Minute))
	a.setExternalCookie(w, r, "usenexus_external_csrf", csrf, time.Now().Add(10*time.Minute))
	http.Redirect(w, r, "/server/auth/external/username", http.StatusSeeOther)
}
