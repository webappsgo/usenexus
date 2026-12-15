package server

import (
	"database/sql"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type adminTokenPageData struct {
	Tokens                                                                  []store.AdminAPIToken
	Expiries                                                                []adminTokenExpiryOption
	CSRF, Action, Message, Revealed, Lang, DefaultExpiry, DefaultExpiryDate string
	MaxExpiryDays                                                           int
	ReminderBefore                                                          time.Time
	ReminderDays                                                            int
}

type adminTokenExpiryOption struct{ Value, Label string }

func maskedTokenDisplay(prefix, last4 string) string {
	if len(prefix) > 8 {
		prefix = prefix[:8]
	}
	if last4 == "" {
		return prefix
	}
	return prefix + "••••••••••••" + last4
}

var adminTokenPageTemplate = template.Must(template.New("admin-tokens").Funcs(serverPageTemplateFuncs()).Funcs(template.FuncMap{"maskedToken": maskedTokenDisplay}).Parse(`
<section class="section-card">
  <h2>{{tr .Lang "Administrator API tokens"}}</h2>
  {{if .Message}}<p role="status" class="alert alert-info">{{tr .Lang .Message}}</p>{{end}}
  {{if .Revealed}}<p>{{tr .Lang "Copy this token now. It will not be shown again."}}</p><pre>{{.Revealed}}</pre>{{end}}
  <p>{{tr .Lang "Token prefixes and the last four characters are stored for masked display. The operator token in secrets.yml is managed separately."}}</p>
  <div class="table-wrapper"><table class="data-table"><thead><tr><th>{{tr .Lang "Name"}}</th><th>{{tr .Lang "Prefix"}}</th><th>{{tr .Lang "Scope"}}</th><th>{{tr .Lang "Expires"}}</th><th>{{tr .Lang "Last used"}}</th><th>{{tr .Lang "Actions"}}</th></tr></thead>
    <tbody>{{range .Tokens}}<tr><td>{{.Name}}{{if .CreatedAt.Before $.ReminderBefore}}<p class="alert alert-warning" role="status">{{tf $.Lang "This token is due for rotation ({days} days old)." "days" $.ReminderDays}}</p>{{end}}</td><td><code>{{maskedToken .TokenPrefix .TokenLast4}}</code></td><td>{{if eq .Scope "global"}}{{tr $.Lang "Global"}}{{else if eq .Scope "read-write"}}{{tr $.Lang "Read and write"}}{{else}}{{tr $.Lang "Read only"}}{{end}}</td><td>{{if .ExpiresAt}}{{formatDateTime .ExpiresAt $.Lang}}{{else}}{{tr $.Lang "Never"}}{{end}}</td><td>{{if .LastUsedAt}}{{formatDateTime .LastUsedAt $.Lang}}{{else}}{{tr $.Lang "Never"}}{{end}}</td>
      <td><form method="post" action="{{$.Action}}/{{.ID}}/rotate"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-secondary" type="submit">{{tr $.Lang "Rotate"}}</button></form> <form method="post" action="{{$.Action}}/{{.ID}}/revoke"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-danger" type="submit">{{tr $.Lang "Revoke"}}</button></form></td></tr>
    {{else}}<tr><td colspan="6">{{tr $.Lang "No administrator API tokens have been created."}}</td></tr>{{end}}</tbody>
  </table></div>
</section>
<section class="section-card"><h2>{{tr .Lang "Create token"}}</h2><form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}">
  <label>{{tr .Lang "Name"}} <input class="input" name="name" maxlength="100" required></label>
  <label>{{tr .Lang "Scope"}} <select class="input" name="scope"><option value="global">{{tr .Lang "Global"}}</option><option value="read-write">{{tr .Lang "Read and write"}}</option><option value="read">{{tr .Lang "Read only"}}</option></select></label>
  <label>{{tr .Lang "Expires"}} <select class="input" name="expiry">{{range .Expiries}}<option value="{{.Value}}"{{if eq $.DefaultExpiry .Value}} selected{{end}}>{{tr $.Lang .Label}}</option>{{end}}</select></label>
  <label>{{tr .Lang "Custom expiration date (optional)"}} <input class="input" type="date" name="expiry_date" value="{{.DefaultExpiryDate}}"></label><p>{{tf .Lang "Custom expiration limit: {days}." "days" .MaxExpiryDays}}</p>
  <button class="btn btn-primary" name="action" value="create">{{tr .Lang "Create token"}}</button>
</form></section>`))

func (a *App) adminTokensPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	message, revealed := r.URL.Query().Get("status"), ""
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
			a.renderAdminTokensPage(w, r, nil, "The form expired or could not be read.", "", http.StatusForbidden)
			return
		}
		action := r.FormValue("action")
		if action == "" {
			if routeAction := chi.URLParam(r, "action"); routeAction != "" {
				action = routeAction
			} else {
				parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
				if len(parts) >= 2 {
					action = parts[len(parts)-1]
					r.Form.Set("token_id", parts[len(parts)-2])
				}
			}
		}
		if action == "create" {
			name := strings.TrimSpace(r.FormValue("name"))
			scope := strings.TrimSpace(r.FormValue("scope"))
			if len(name) < 1 || len(name) > 100 || (scope != "global" && scope != "read-write" && scope != "read") {
				a.renderAdminTokensPage(w, r, nil, "Choose a name up to 100 characters and a valid scope.", "", http.StatusUnprocessableEntity)
				return
			}
			raw, err := service.NewSecret(32)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			raw = "adm_" + raw
			var expires *time.Time
			maxExpiry := a.configSnapshot().Server.Security.Tokens.MaxExpiryDuration()
			maxDays := int(maxExpiry / (24 * time.Hour))
			switch r.FormValue("expiry") {
			case "never":
			case "7days":
				t := time.Now().Add(7 * 24 * time.Hour)
				expires = &t
			case "1month":
				t := time.Now().Add(30 * 24 * time.Hour)
				expires = &t
			case "6months":
				t := time.Now().Add(180 * 24 * time.Hour)
				expires = &t
			case "1year":
				t := time.Now().Add(365 * 24 * time.Hour)
				expires = &t
			case "custom":
				t, err := time.ParseInLocation("2006-01-02", r.FormValue("expiry_date"), time.Local)
				if err != nil || !t.After(time.Now()) || t.After(time.Now().Add(maxExpiry)) {
					a.renderAdminTokensPage(w, r, nil, fmt.Sprintf("Choose a future expiration date within %d days.", maxDays), "", http.StatusUnprocessableEntity)
					return
				}
				t = t.Add(23*time.Hour + 59*time.Minute + 59*time.Second)
				expires = &t
			default:
				a.renderAdminTokensPage(w, r, nil, "Choose a valid expiration.", "", http.StatusUnprocessableEntity)
				return
			}
			if expires != nil && expires.After(time.Now().Add(maxExpiry)) {
				a.renderAdminTokensPage(w, r, nil, fmt.Sprintf("Choose a future expiration date within %d days.", maxDays), "", http.StatusUnprocessableEntity)
				return
			}
			if err := a.Store.CreateAdminAPIToken(r.Context(), store.AdminAPIToken{AdminID: admin.ID, Name: name, TokenHash: service.HashToken(raw), TokenPrefix: raw[:8], TokenLast4: raw[len(raw)-4:], Scope: scope, ExpiresAt: expires}); err != nil {
				if strings.Contains(strings.ToLower(err.Error()), "unique") {
					a.renderAdminTokensPage(w, r, nil, "A token with this name already exists for this administrator.", "", http.StatusConflict)
					return
				}
				a.internalError(w, r, err)
				return
			}
			a.recordAudit(r, audit.Entry{Event: "token.created", Category: "tokens", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "token", "id": raw[:8]}, Details: map[string]any{"scope": scope}, Result: "success"})
			a.renderAdminTokensPage(w, r, nil, "Token created.", raw, http.StatusCreated)
			return
		}
		id, err := strconv.ParseInt(r.FormValue("token_id"), 10, 64)
		if err != nil || id < 1 {
			a.renderAdminTokensPage(w, r, nil, "Token ID is invalid.", "", http.StatusBadRequest)
			return
		}
		if action == "revoke" {
			token, err := a.Store.AdminAPITokenByID(r.Context(), id)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			if err := a.Store.RevokeAdminAPIToken(r.Context(), id); err != nil {
				a.internalError(w, r, err)
				return
			}
			a.recordAudit(r, audit.Entry{Event: "token.revoked", Category: "tokens", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "token", "id": token.TokenPrefix}, Result: "success"})
			http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/security/tokens?status=Token+revoked.", http.StatusSeeOther)
			return
		}
		if action == "rotate" {
			token, err := a.Store.AdminAPITokenByID(r.Context(), id)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			raw, err := service.NewSecret(32)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			raw = "adm_" + raw
			if err := a.Store.RotateAdminAPIToken(r.Context(), id, service.HashToken(raw), raw[:8], raw[len(raw)-4:]); err != nil {
				a.internalError(w, r, err)
				return
			}
			a.recordAudit(r, audit.Entry{Event: "token.rotated", Category: "tokens", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "token", "id": token.TokenPrefix}, Result: "success"})
			a.notifyAdmin(r.Context(), admin.ID, "token_regenerated", "security", "Administrator API token rotated", "An administrator API token was rotated for your account.", "/server/"+a.configSnapshot().Server.AdminPath+"/security/tokens", true)
			a.renderAdminTokensPage(w, r, nil, "Token rotated.", raw, http.StatusOK)
			return
		}
		a.renderAdminTokensPage(w, r, nil, "Choose a valid token action.", "", http.StatusBadRequest)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.renderAdminTokensPage(w, r, nil, message, revealed, http.StatusOK)
}

func (a *App) renderAdminTokensPage(w http.ResponseWriter, r *http.Request, tokens []store.AdminAPIToken, message, revealed string, status int) {
	if tokens == nil {
		_, admin, ok := a.currentAdmin(r)
		if !ok {
			http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
			return
		}
		var err error
		tokens, err = a.Store.ListAdminAPITokensForAdmin(r.Context(), admin.ID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
	}
	for i := range tokens {
		tokens[i].TokenHash = ""
	}
	csrf := ""
	if session, _, ok := a.currentAdmin(r); ok {
		if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
			csrf = cookie.Value
		}
	}
	tokenSettings := a.configSnapshot().Server.Security.Tokens
	maxDays := int(tokenSettings.MaxExpiryDuration() / (24 * time.Hour))
	if maxDays < 1 {
		maxDays = 365
	}
	maxExpiry := tokenSettings.MaxExpiryDuration()
	if maxExpiry <= 0 {
		maxExpiry = 365 * 24 * time.Hour
	}
	expiries := []adminTokenExpiryOption{{"never", "Never"}}
	for _, option := range []struct {
		value, label string
		duration     time.Duration
	}{{"7days", "7 days", 7 * 24 * time.Hour}, {"1month", "1 month", 30 * 24 * time.Hour}, {"6months", "6 months", 180 * 24 * time.Hour}, {"1year", "1 year", 365 * 24 * time.Hour}} {
		if option.duration <= maxExpiry {
			expiries = append(expiries, adminTokenExpiryOption{option.value, option.label})
		}
	}
	expiries = append(expiries, adminTokenExpiryOption{"custom", "Custom date below"})
	defaultExpiry, defaultExpiryDate := "never", ""
	if tokenSettings.DefaultExpiry != "0" && tokenSettings.DefaultExpiry != "" {
		if duration, err := config.ParseTokenDuration(tokenSettings.DefaultExpiry, true); err == nil {
			for _, option := range []struct {
				value    string
				duration time.Duration
			}{{"7days", 7 * 24 * time.Hour}, {"1month", 30 * 24 * time.Hour}, {"6months", 180 * 24 * time.Hour}, {"1year", 365 * 24 * time.Hour}} {
				if duration == option.duration {
					defaultExpiry = option.value
				}
			}
			if defaultExpiry == "never" {
				defaultExpiry = "custom"
				defaultExpiryDate = time.Now().Add(duration).Format("2006-01-02")
			}
		}
	}
	reminder := tokenSettings.RotationReminderDuration()
	reminderDays := int(reminder / (24 * time.Hour))
	if reminderDays < 1 {
		reminderDays = 90
		reminder = 90 * 24 * time.Hour
	}
	var body strings.Builder
	data := adminTokenPageData{Tokens: tokens, Expiries: expiries, CSRF: csrf, Action: "/server/" + a.configSnapshot().Server.AdminPath + "/security/tokens", Message: message, Revealed: revealed, Lang: requestLanguage(r), DefaultExpiry: defaultExpiry, DefaultExpiryDate: defaultExpiryDate, MaxExpiryDays: maxDays, ReminderBefore: time.Now().Add(-reminder), ReminderDays: reminderDays}
	if err := adminTokenPageTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: translateServerPageText(requestLanguage(r), "API tokens"), Body: template.HTML(body.String())}, status)
}

func (a *App) adminTokensAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	if r.Method == http.MethodGet {
		tokens, err := a.Store.ListAdminAPITokensForAdmin(r.Context(), admin.ID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		safe := make([]map[string]any, 0, len(tokens))
		for _, t := range tokens {
			safe = append(safe, map[string]any{"id": t.ID, "admin_id": t.AdminID, "name": t.Name, "token_prefix": t.TokenPrefix, "token_last4": t.TokenLast4, "scope": t.Scope, "expires_at": t.ExpiresAt, "last_used_at": t.LastUsedAt, "created_at": t.CreatedAt})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": safe, "count": len(safe)})
		return
	}
	if token.Scope == "read" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Token ID is invalid.")
		return
	}
	target, err := a.Store.AdminAPITokenByID(r.Context(), id)
	if err != nil {
		if err == sql.ErrNoRows {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Token not found.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	if target.AdminID != admin.ID {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Token not found.")
		return
	}
	if r.Method == http.MethodDelete {
		if err := a.Store.RevokeAdminAPIToken(r.Context(), id); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "token.revoked", Category: "tokens", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "token", "id": target.TokenPrefix}, Result: "success", Source: "api"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"revoked": true}})
		return
	}
	if r.Method == http.MethodPost && strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/rotate") {
		raw, err := service.NewSecret(32)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		raw = "adm_" + raw
		if err := a.Store.RotateAdminAPIToken(r.Context(), id, service.HashToken(raw), raw[:8], raw[len(raw)-4:]); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "token.rotated", Category: "tokens", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "token", "id": target.TokenPrefix}, Result: "success", Source: "api"})
		a.notifyAdmin(r.Context(), admin.ID, "token_regenerated", "security", "Administrator API token rotated", "An administrator API token was rotated for your account.", "/server/"+a.configSnapshot().Server.AdminPath+"/security/tokens", true)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"token": raw, "token_prefix": raw[:8]}})
		return
	}
	w.Header().Set("Allow", "GET, DELETE, POST")
	writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET, DELETE, or POST with action rotate.")
}
