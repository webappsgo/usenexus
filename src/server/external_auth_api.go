package server

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

func (a *App) externalLDAPAPI(w http.ResponseWriter, r *http.Request) {
	settings := a.configSnapshot().Server.Auth.LDAP
	if !hasEnabledLDAPProvider(settings) {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		providers := make([]map[string]string, 0, len(settings.Providers))
		for _, provider := range settings.Providers {
			if provider.Enabled {
				providers = append(providers, map[string]string{"id": provider.Name, "display_name": provider.DisplayName})
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"providers": providers}})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not supported for LDAP authentication.")
		return
	}
	provider, ok := findLDAP(settings.Providers, chi.URLParam(r, "provider"))
	if !ok || !provider.Enabled {
		a.invalidLDAPAPICredentials(w, r)
		return
	}
	var input struct {
		Username string `json:"username"`
		Password string `json:"password" secret:"true"`
	}
	if decodeJSONBody(w, r, &input) != nil || strings.TrimSpace(input.Username) == "" || input.Password == "" {
		a.invalidLDAPAPICredentials(w, r)
		return
	}
	identity, err := authenticateLDAP(r.Context(), provider, strings.TrimSpace(input.Username), input.Password)
	if err != nil {
		a.invalidLDAPAPICredentials(w, r)
		return
	}
	a.recordAuthentication("ldap", "success")
	linked, err := a.Store.ExternalIdentityByKey(r.Context(), "ldap:"+provider.Name, identity.ExternalID)
	if errors.Is(err, sql.ErrNoRows) {
		if provider.AutoRegister {
			writeAPIError(w, http.StatusConflict, "USERNAME_CONFIRMATION_REQUIRED", "Continue in a browser to confirm the username for this new account.")
			return
		}
		a.invalidLDAPAPICredentials(w, r)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if linked.AccountType == "admin" && !externalAdminGroupAllowed(identity.Groups, provider.AdminGroups) {
		a.recordAuthentication("ldap", "admin_group_revoked")
		a.invalidLDAPAPICredentials(w, r)
		return
	}
	if err := a.Store.SyncExternalIdentity(r.Context(), linked.Provider, linked.ExternalID, identity.Groups, time.Now().UTC()); err != nil {
		a.internalError(w, r, err)
		return
	}
	if linked.AccountType == "admin" {
		admin, err := a.Store.AdminByID(r.Context(), linked.AccountID)
		if err != nil || admin.Disabled {
			a.invalidLDAPAPICredentials(w, r)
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
			}
			return
		}
		a.notifyOtherAdminsOfLogin(r.Context(), admin)
		a.writeAuthenticatedLoginToken(w, r, "admin", admin.ID)
		return
	}
	if linked.AccountType != "user" {
		a.invalidLDAPAPICredentials(w, r)
		return
	}
	user, err := a.Store.UserByID(r.Context(), linked.AccountID)
	if err != nil || !user.Verified || user.Suspended {
		a.invalidLDAPAPICredentials(w, r)
		return
	}
	if role := mappedExternalRole(provider.RoleMapping, identity.Groups); role != "" {
		if err := a.Store.SetUserServerRole(r.Context(), user.ID, role); err != nil {
			a.internalError(w, r, err)
			return
		}
	}
	_, totpEnabled, err := a.Store.UserTOTPSecret(r.Context(), user.ID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	passkeys, err := a.Store.UserPasskeys(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if totpEnabled || len(passkeys) > 0 {
		if err := a.issuePartialSession(w, r, "user", user.ID); err != nil {
			a.internalError(w, r, err)
		}
		return
	}
	a.notifyUserLoginIfNew(r.Context(), r, user)
	a.writeAuthenticatedLoginToken(w, r, "user", user.ID)
}

func (a *App) invalidLDAPAPICredentials(w http.ResponseWriter, r *http.Request) {
	a.recordAuthentication("ldap", "failed")
	writeAPIError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid credentials.")
}

func mappedExternalRole(mapping map[string][]string, groups []string) string {
	for _, group := range groups {
		roles := mapping[group]
		if len(roles) > 0 {
			return strings.TrimSpace(roles[0])
		}
	}
	return ""
}
