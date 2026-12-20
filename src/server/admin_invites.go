package server

import (
	"bytes"
	"database/sql"
	"errors"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/common/adminroute"
	nameutil "github.com/webappsgo/usenexus/src/name"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type adminInviteCreateInput struct {
	ExpiresAt *time.Time `json:"expires_at"`
	MaxUses   *int       `json:"max_uses"`
}

var errAdminInviteURLUnavailable = errors.New("admin invite URL is unavailable")

type adminInviteListItem struct {
	ID        string     `json:"id"`
	Status    string     `json:"status"`
	UseCount  int        `json:"use_count"`
	MaxUses   int        `json:"max_uses"`
	ExpiresAt *time.Time `json:"expires_at"`
	CreatedAt time.Time  `json:"created_at"`
}

var adminInviteListTemplate = template.Must(template.New("admin-invite-list").Parse(`<section class="section-card"><h2>Administrator invitations</h2>{{if .Invites}}<div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">Status</th><th scope="col">Uses</th><th scope="col">Expires</th><th scope="col">Created</th><th scope="col">Action</th></tr></thead><tbody>{{range .Invites}}<tr><td>{{.Status}}</td><td>{{.UseCount}} / {{if eq .MaxUses 0}}Unlimited{{else}}{{.MaxUses}}{{end}}</td><td>{{if .ExpiresAt}}{{.ExpiresAt.Format "2006-01-02 15:04:05Z07:00"}}{{else}}Never{{end}}</td><td>{{.CreatedAt.Format "2006-01-02 15:04:05Z07:00"}}</td><td>{{if ne .Status "revoked"}}<form method="post" action="{{$.RevokeBase}}/{{.ID}}/revoke"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-secondary" type="submit">Revoke</button></form>{{else}}Revoked{{end}}</td></tr>{{end}}</tbody></table></div>{{else}}<p>No administrator invitations have been created.</p>{{end}}</section>`))

func (a *App) createAdminInvite(r *http.Request, admin store.Admin, input adminInviteCreateInput) (store.AdminInvite, string, string, error) {
	uses := 1
	if input.MaxUses != nil {
		uses = *input.MaxUses
	}
	if uses < 0 || uses > 100 {
		return store.AdminInvite{}, "", "", errors.New("invalid invite parameters")
	}
	var expires time.Time
	if input.ExpiresAt != nil {
		expires = input.ExpiresAt.UTC()
		if expires.Before(time.Now().UTC().Add(time.Minute)) || expires.After(time.Now().UTC().Add(366*24*time.Hour)) {
			return store.AdminInvite{}, "", "", errors.New("invalid expiration")
		}
	}
	path := "/server/auth/invite/server/"
	publicURL, absolute := a.BuildAbsoluteURL(r, path)
	if !absolute {
		a.warnMissingPublicOrigin(r, "administrator invitation")
		return store.AdminInvite{}, "", "", errAdminInviteURLUnavailable
	}
	raw, err := service.NewSecret(32)
	if err != nil {
		return store.AdminInvite{}, "", "", err
	}
	invite := store.AdminInvite{ID: uuid.NewString(), TokenHash: service.HashToken(raw), CreatedBy: admin.ID, MaxUses: uses}
	if input.ExpiresAt != nil {
		invite.ExpiresAt = &expires
	}
	if err := a.Store.CreateAdminInvite(r.Context(), invite); err != nil {
		return store.AdminInvite{}, "", "", err
	}
	return invite, publicURL + raw, raw, nil
}

func (a *App) adminInviteCreateAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	var input adminInviteCreateInput
	if err := decodeUserAuthJSON(w, r, &input, 4096); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid administrator invite request.")
		return
	}
	invite, link, _, err := a.createAdminInvite(r, admin, input)
	if err != nil {
		switch {
		case errors.Is(err, errAdminInviteURLUnavailable):
			writeAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "A public server URL is required to create an administrator invite.")
		case strings.Contains(err.Error(), "invalid"):
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid administrator invite request.")
		default:
			a.internalError(w, r, err)
		}
		return
	}
	a.recordAudit(r, audit.Entry{Event: "admin.invite_created", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "admin_invite", "id": invite.ID}, Result: "success"})
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"id": invite.ID, "url": link, "expires_at": invite.ExpiresAt, "max_uses": invite.MaxUses}})
}

func (a *App) adminInvitesListAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, false)
	if !ok {
		return
	}
	invites, err := a.Store.AdminInvitesByCreator(r.Context(), admin.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	now := time.Now().UTC()
	items := make([]adminInviteListItem, 0, len(invites))
	for _, invite := range invites {
		items = append(items, adminInviteListItem{ID: invite.ID, Status: adminInviteStatus(invite, now), UseCount: invite.UseCount, MaxUses: invite.MaxUses, ExpiresAt: invite.ExpiresAt, CreatedAt: invite.CreatedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": items})
}

func (a *App) adminInviteRevokeAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	id := chi.URLParam(r, "id")
	if id == "" || len(id) > 64 {
		http.NotFound(w, r)
		return
	}
	if err := a.Store.RevokeAdminInvite(r.Context(), id, admin.ID, time.Now().UTC()); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "admin.invite_revoked", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "admin_invite", "id": id}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"id": id, "status": "revoked"}})
}

func adminInviteStatus(invite store.AdminInvite, now time.Time) string {
	switch {
	case invite.RevokedAt != nil:
		return "revoked"
	case invite.MaxUses > 0 && invite.UseCount >= invite.MaxUses:
		return "used"
	case invite.ExpiresAt != nil && !invite.ExpiresAt.After(now):
		return "expired"
	default:
		return "active"
	}
}

func (a *App) adminInviteTokenAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	token := chi.URLParam(r, "token")
	if token == "" || len(token) > 256 {
		writeAPIError(w, http.StatusNotFound, "INVALID_INVITE", "The invitation is invalid or unavailable.")
		return
	}
	if r.Method == http.MethodGet {
		invite, err := a.Store.AdminInviteByTokenHash(r.Context(), service.HashToken(token), time.Now().UTC())
		if err != nil {
			writeAPIError(w, http.StatusNotFound, "INVALID_INVITE", "The invitation is invalid or unavailable.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"valid": true, "expires_at": invite.ExpiresAt}})
		return
	}
	var input struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password" secret:"true"`
	}
	if err := decodeUserAuthJSON(w, r, &input, 8192); err != nil || strings.TrimSpace(input.Username) == "" || !validUserEmail(strings.ToLower(strings.TrimSpace(input.Email))) || len(input.Password) < 12 || len(input.Password) > 1024 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid administrator account details.")
		return
	}
	hash, err := service.HashPassword(input.Password)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid administrator account details.")
		return
	}
	admin, err := a.Store.AcceptAdminInvite(r.Context(), service.HashToken(token), input.Username, input.Email, hash, time.Now().UTC())
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "INVALID_INVITE", "The invitation is invalid or unavailable.")
		return
	}
	if err != nil {
		if strings.Contains(err.Error(), "unique") || strings.Contains(err.Error(), "unavailable") || strings.Contains(err.Error(), "constraint") {
			writeAPIError(w, http.StatusConflict, "CONFLICT", "The administrator username or email is unavailable.")
		} else {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid administrator account details.")
		}
		return
	}
	a.recordAudit(r, audit.Entry{Event: "admin.invite_accepted", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "admin"}, Result: "success"})
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"admin": map[string]string{"username": admin.Username, "email": maskModerationEmail(admin.Email)}, "status": "active"}})
}

func (a *App) adminInvitePage(w http.ResponseWriter, r *http.Request) {
	adminPath := a.configSnapshot().Server.AdminPath
	adminBase := "/server/" + adminPath + "/admins/invite"
	adminInvitesPath := "/server/" + adminPath + "/admins/invites"
	_, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	fields := []userField{{"expiration", "Invite expires in (1h, 6h, 24h, 48h, 7d)", "text", "24h", "required"}, {"max_uses", "Maximum uses (0 for unlimited; default 1)", "number", "1", "min=0 max=100"}}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validUserCSRF(r) {
			http.Error(w, "The form expired.", http.StatusForbidden)
			return
		}
		if id := chi.URLParam(r, "id"); id != "" {
			if err := a.Store.RevokeAdminInvite(r.Context(), id, admin.ID, time.Now().UTC()); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					http.NotFound(w, r)
				} else {
					a.internalError(w, r, err)
				}
				return
			}
			a.recordAudit(r, audit.Entry{Event: "admin.invite_revoked", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "admin_invite", "id": id}, Result: "success"})
			http.Redirect(w, r, adminBase, http.StatusSeeOther)
			return
		}
		duration, valid := userInviteDuration(r.FormValue("expiration"))
		uses := 1
		if value := strings.TrimSpace(r.FormValue("max_uses")); value != "" {
			parsed, err := strconv.Atoi(value)
			if err != nil {
				valid = false
			} else {
				uses = parsed
			}
		}
		if !valid || uses < 0 || uses > 100 {
			a.newUserForm(w, r, "Invite a server administrator", adminBase, fields, "Choose a valid expiry and use count.", http.StatusBadRequest)
			return
		}
		expires := time.Now().UTC().Add(duration)
		invite, link, _, err := a.createAdminInvite(r, admin, adminInviteCreateInput{ExpiresAt: &expires, MaxUses: &uses})
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "admin.invite_created", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "admin_invite", "id": invite.ID}, Result: "success"})
		a.newUserForm(w, r, "Administrator invite created", adminBase, []userField{{"invite_url", "Copy this invitation link now; it will not be shown again", "text", link, "readonly"}}, "", http.StatusCreated)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	invites, err := a.Store.AdminInvitesByCreator(r.Context(), admin.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	now := time.Now().UTC()
	items := make([]adminInviteListItem, 0, len(invites))
	for _, invite := range invites {
		items = append(items, adminInviteListItem{ID: invite.ID, Status: adminInviteStatus(invite, now), UseCount: invite.UseCount, MaxUses: invite.MaxUses, ExpiresAt: invite.ExpiresAt, CreatedAt: invite.CreatedAt})
	}
	csrf, err := a.userFormCSRFToken(w, r)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body bytes.Buffer
	if err := adminInviteListTemplate.Execute(&body, struct {
		Invites    []adminInviteListItem
		RevokeBase string
		CSRF       string
	}{Invites: items, RevokeBase: adminInvitesPath, CSRF: csrf}); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Invite a server administrator", Action: adminBase, Fields: fields, Submit: "Create invitation", CSRF: csrf, Form: true, Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) adminInviteAcceptancePage(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	if len(token) > 256 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	if _, err := a.Store.AdminInviteByTokenHash(r.Context(), service.HashToken(token), time.Now().UTC()); err != nil {
		http.NotFound(w, r)
		return
	}
	action := "/server/auth/invite/server/" + token
	fields := []userField{{"username", "Username", "text", "", "required minlength=2 maxlength=39 autocomplete=username"}, {"email", "Email", "email", "", "required maxlength=254 autocomplete=email"}, {"password", "Password", "password", "", "required minlength=12 maxlength=1024 autocomplete=new-password"}, {"password_confirm", "Confirm password", "password", "", "required minlength=12 maxlength=1024 autocomplete=new-password"}}
	if r.Method == http.MethodGet {
		a.newUserForm(w, r, "Accept administrator invitation", action, fields, "", http.StatusOK)
		return
	}
	if err := parseLimitedForm(w, r, 8192, "password", "password_confirm"); err != nil || !a.validUserCSRF(r) {
		a.newUserForm(w, r, "Accept administrator invitation", action, fields, "The form expired.", http.StatusForbidden)
		return
	}
	if r.FormValue("password") != r.FormValue("password_confirm") {
		a.newUserForm(w, r, "Accept administrator invitation", action, fields, "Passwords do not match.", http.StatusBadRequest)
		return
	}
	if !nameutil.ValidSlugSyntax(nameutil.Normalize(r.FormValue("username"))) || adminroute.IsReservedUsername(nameutil.Normalize(r.FormValue("username"))) || !validUserEmail(strings.ToLower(strings.TrimSpace(r.FormValue("email")))) {
		a.newUserForm(w, r, "Accept administrator invitation", action, fields, "Enter a valid username and email address.", http.StatusBadRequest)
		return
	}
	hash, err := service.HashPassword(r.FormValue("password"))
	if err != nil {
		a.newUserForm(w, r, "Accept administrator invitation", action, fields, err.Error(), http.StatusBadRequest)
		return
	}
	created, err := a.Store.AcceptAdminInvite(r.Context(), service.HashToken(token), r.FormValue("username"), r.FormValue("email"), hash, time.Now().UTC())
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		a.newUserForm(w, r, "Accept administrator invitation", action, fields, "The username or email address is unavailable.", http.StatusConflict)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "admin.invite_accepted", Category: "authentication", Severity: "info", Actor: audit.Actor{Type: "admin", ID: created.ID}, Target: map[string]any{"type": "admin"}, Result: "success"})
	http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
}
