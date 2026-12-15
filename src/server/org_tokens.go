package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

const organizationTokenPrefix = "org_"

func validOrganizationTokenScope(scope string) bool {
	return scope == "global" || scope == "read-write" || scope == "read"
}

func organizationTokenExpiry(value string, now time.Time) (*time.Time, error) {
	var duration time.Duration
	switch value {
	case "", "never":
		return nil, nil
	case "7days":
		duration = 7 * 24 * time.Hour
	case "1month":
		duration = 30 * 24 * time.Hour
	case "6months":
		duration = 180 * 24 * time.Hour
	case "1year":
		duration = 365 * 24 * time.Hour
	default:
		parsed, err := time.Parse("2006-01-02", value)
		if err != nil || !parsed.After(now) || parsed.After(now.AddDate(1, 0, 0)) {
			return nil, errors.New("token expiration is invalid")
		}
		return &parsed, nil
	}
	expires := now.Add(duration)
	return &expires, nil
}

func (a *App) organizationTokenContext(w http.ResponseWriter, r *http.Request) (store.Organization, store.User, bool) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return store.Organization{}, store.User{}, false
	}
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), user.ID, false)
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Organization was not found.")
		return store.Organization{}, store.User{}, false
	}
	if err != nil {
		a.internalError(w, r, err)
		return store.Organization{}, store.User{}, false
	}
	if org.YourRole != "owner" && org.YourRole != "admin" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Organization owner or admin access is required.")
		return store.Organization{}, store.User{}, false
	}
	return org, user, true
}

func (a *App) organizationTokensAPI(w http.ResponseWriter, r *http.Request) {
	org, user, ok := a.organizationTokenContext(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		tokens, err := a.Store.ListOrganizationAPITokens(r.Context(), org.ID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		for index := range tokens {
			tokens[index].TokenHash = ""
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": tokens, "count": len(tokens)})
		return
	}
	var input struct {
		Name       string `json:"name"`
		Scope      string `json:"scope"`
		Expiration string `json:"expiration"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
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
		input.Scope = "global"
	}
	if !validOrganizationTokenScope(input.Scope) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Token scope is invalid.")
		return
	}
	expiresAt, err := organizationTokenExpiry(input.Expiration, time.Now())
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Token expiration is invalid.")
		return
	}
	secret, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	secret = organizationTokenPrefix + secret
	token := store.OrganizationAPIToken{OrgID: org.ID, Name: strings.TrimSpace(input.Name), TokenHash: service.HashToken(secret), TokenPrefix: secret[:8], TokenLast4: secret[len(secret)-4:], Scope: input.Scope, ExpiresAt: expiresAt}
	token.ID, err = a.Store.CreateOrganizationAPIToken(r.Context(), token)
	if err != nil {
		writeAPIError(w, http.StatusConflict, "CONFLICT", "A token with this name already exists.")
		return
	}
	a.recordAudit(r, audit.Entry{Event: "org.token_created", Category: "organizations", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "token", "id": secret[:8], "org_id": org.ID}, Details: map[string]any{"scope": input.Scope}, Result: "success", Source: "api"})
	token.TokenHash = ""
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"token": secret, "details": token}})
}

func (a *App) organizationTokenAPI(w http.ResponseWriter, r *http.Request) {
	org, user, ok := a.organizationTokenContext(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "tokenID"), 10, 64)
	if err != nil || id < 1 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Token ID is invalid.")
		return
	}
	if r.Method == http.MethodDelete {
		if err := a.Store.RevokeOrganizationAPIToken(r.Context(), org.ID, id); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "org.token_revoked", Category: "organizations", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "token", "id": strconv.FormatInt(id, 10), "org_id": org.ID}, Result: "success", Source: "api"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"message": "Token revoked successfully."}})
		return
	}
	token, err := a.Store.OrganizationAPITokenByID(r.Context(), org.ID, id)
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Token was not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	token.TokenHash = ""
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": token})
}

func (a *App) rotateOrganizationTokenAPI(w http.ResponseWriter, r *http.Request) {
	org, user, ok := a.organizationTokenContext(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "tokenID"), 10, 64)
	if err != nil || id < 1 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Token ID is invalid.")
		return
	}
	token, err := a.Store.OrganizationAPITokenByID(r.Context(), org.ID, id)
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Token was not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	secret, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	secret = organizationTokenPrefix + secret
	if err := a.Store.RotateOrganizationAPIToken(r.Context(), org.ID, id, service.HashToken(secret), secret[:8], secret[len(secret)-4:]); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "token.rotated", Category: "tokens", Severity: "warn", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "token", "id": secret[:8], "org_id": org.ID}, Result: "success", Source: "api"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": token.ID, "token": secret}})
}

func (a *App) organizationTokensPage(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), user.ID, false)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if org.YourRole != "owner" && org.YourRole != "admin" {
		http.Error(w, "Organization owner or admin access is required.", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.userPostCSRF(r) {
			http.Error(w, "The form expired.", http.StatusForbidden)
			return
		}
		if id, e := strconv.ParseInt(r.FormValue("revoke"), 10, 64); e == nil && id > 0 {
			if err := a.Store.RevokeOrganizationAPIToken(r.Context(), org.ID, id); err != nil {
				a.internalError(w, r, err)
				return
			}
			a.recordAudit(r, audit.Entry{Event: "org.token_revoked", Category: "organizations", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "token", "id": strconv.FormatInt(id, 10), "org_id": org.ID}, Result: "success"})
			http.Redirect(w, r, "/orgs/"+org.Slug+"/tokens", http.StatusSeeOther)
			return
		}
		name := strings.TrimSpace(r.FormValue("name"))
		scope := strings.TrimSpace(r.FormValue("scope"))
		if scope == "" {
			scope = "global"
		}
		if len(name) < 1 || len(name) > 100 || !validOrganizationTokenScope(scope) {
			http.Error(w, "Token details are invalid.", http.StatusBadRequest)
			return
		}
		expiresAt, err := organizationTokenExpiry(r.FormValue("expiration"), time.Now())
		if err != nil {
			http.Error(w, "Token expiration is invalid.", http.StatusBadRequest)
			return
		}
		secret, err := service.NewSecret(32)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		secret = organizationTokenPrefix + secret
		if _, err := a.Store.CreateOrganizationAPIToken(r.Context(), store.OrganizationAPIToken{OrgID: org.ID, Name: name, TokenHash: service.HashToken(secret), TokenPrefix: secret[:8], TokenLast4: secret[len(secret)-4:], Scope: scope, ExpiresAt: expiresAt}); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "org.token_created", Category: "organizations", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "token", "id": secret[:8], "org_id": org.ID}, Details: map[string]any{"scope": scope}, Result: "success"})
		escaped := template.HTMLEscapeString(secret)
		a.userForm(w, r, userPageData{Title: "Organization API token created", Body: template.HTML("<p>Copy this token now. It will not be shown again.</p><pre>" + escaped + "</pre><a href=\"/orgs/" + template.HTMLEscapeString(org.Slug) + "/tokens\">Continue</a>")}, http.StatusCreated)
		return
	}
	tokens, err := a.Store.ListOrganizationAPITokens(r.Context(), org.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body strings.Builder
	if raw, exists := a.consumeAdminProfileTokenFlash(service.HashToken(session.TokenHash)); exists {
		body.WriteString("<section class=\"section-card\" aria-labelledby=\"org-token-rotated-heading\"><h2 id=\"org-token-rotated-heading\">Organization API token rotated</h2><p>Copy this token now. It will not be shown again.</p><pre class=\"long-string\">" + template.HTMLEscapeString(raw) + "</pre></section>")
	}
	body.WriteString("<ul>")
	for _, token := range tokens {
		fmt.Fprintf(&body, "<li>%s · %s · %s<form method=\"post\" action=\"/orgs/%s/tokens/%d/rotate\"><input type=\"hidden\" name=\"csrf_token\" value=\"%s\"><button>Rotate</button></form><form method=\"post\" action=\"/orgs/%s/tokens\"><input type=\"hidden\" name=\"csrf_token\" value=\"%s\"><input type=\"hidden\" name=\"revoke\" value=\"%d\"><button>Revoke</button></form></li>", template.HTMLEscapeString(token.Name), template.HTMLEscapeString(maskedTokenDisplay(token.TokenPrefix, token.TokenLast4)), template.HTMLEscapeString(token.Scope), template.HTMLEscapeString(org.Slug), token.ID, userCSRF(r), template.HTMLEscapeString(org.Slug), userCSRF(r), token.ID)
	}
	body.WriteString("</ul><form method=\"post\" action=\"/orgs/" + template.HTMLEscapeString(org.Slug) + "/tokens\"><input type=\"hidden\" name=\"csrf_token\" value=\"" + userCSRF(r) + "\"><label>Token name <input name=\"name\" required maxlength=\"100\"></label><label>Scope <select name=\"scope\"><option value=\"global\">Global</option><option value=\"read-write\">Read and write</option><option value=\"read\">Read</option></select></label><label>Expiration <select name=\"expiration\"><option value=\"never\">Never</option><option value=\"7days\">7 days</option><option value=\"1month\">1 month</option><option value=\"6months\">6 months</option><option value=\"1year\">1 year</option></select></label><button>Create token</button></form>")
	a.userForm(w, r, userPageData{Title: "Organization API tokens", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) rotateOrganizationTokenPage(w http.ResponseWriter, r *http.Request) {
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
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), user.ID, false)
	if err != nil || org.YourRole != "owner" && org.YourRole != "admin" {
		http.NotFound(w, r)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "tokenID"), 10, 64)
	if err != nil || id < 1 {
		http.NotFound(w, r)
		return
	}
	if _, err := a.Store.OrganizationAPITokenByID(r.Context(), org.ID, id); err != nil {
		http.NotFound(w, r)
		return
	}
	secret, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	secret = organizationTokenPrefix + secret
	if err := a.Store.RotateOrganizationAPIToken(r.Context(), org.ID, id, service.HashToken(secret), secret[:8], secret[len(secret)-4:]); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.putAdminProfileTokenFlash(service.HashToken(session.TokenHash), secret)
	a.recordAudit(r, audit.Entry{Event: "token.rotated", Category: "tokens", Severity: "warn", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "token", "id": secret[:8], "org_id": org.ID}, Result: "success"})
	http.Redirect(w, r, "/orgs/"+org.Slug+"/tokens", http.StatusSeeOther)
}
