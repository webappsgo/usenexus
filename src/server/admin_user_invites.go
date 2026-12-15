package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/webappsgo/usenexus/src/audit"
	nameutil "github.com/webappsgo/usenexus/src/name"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type adminUserInviteRow struct {
	ID, Username, Status, ExpiresAt string
	CanRevoke                       bool
}

type adminUserInvitesPageData struct {
	Action, CSRF, Error, CreatedLink string
	DefaultExpiration                string
	Invites                          []adminUserInviteRow
}

var adminUserInvitesPageTemplate = template.Must(template.New("admin-user-invites").Parse(`<section class="section-card" aria-labelledby="generate-user-invite-heading">
  <h2 id="generate-user-invite-heading">Generate invite</h2>
  {{if .Error}}<p class="message error" role="alert">{{.Error}}</p>{{end}}
  {{if .CreatedLink}}<div class="status-banner status-ok" role="status"><p>Invite created. Copy this one-time link now; it will not be shown again.</p><p><code class="long-string">{{.CreatedLink}}</code></p><p>The link expires according to the selected duration.</p></div>{{end}}
  <form method="post" action="{{.Action}}">
    <input type="hidden" name="csrf_token" value="{{.CSRF}}">
    <input type="hidden" name="action" value="create">
    <label for="invite-username">Username</label>
    <input id="invite-username" name="username" required minlength="2" maxlength="39" autocomplete="off">
    <label for="invite-expiration">Invite expires in</label>
    <select id="invite-expiration" name="expiration" required>
      <option value="1h"{{if eq .DefaultExpiration "1h"}} selected{{end}}>1 hour</option>
      <option value="6h"{{if eq .DefaultExpiration "6h"}} selected{{end}}>6 hours</option>
      <option value="24h"{{if eq .DefaultExpiration "24h"}} selected{{end}}>24 hours</option>
      <option value="48h"{{if eq .DefaultExpiration "48h"}} selected{{end}}>48 hours</option>
      <option value="7d"{{if eq .DefaultExpiration "7d"}} selected{{end}}>7 days</option>
    </select>
    <button class="btn btn-primary" type="submit">Generate invite</button>
  </form>
</section>
<section class="section-card" aria-labelledby="user-invites-heading">
  <h2 id="user-invites-heading">User invites</h2>
  {{if .Invites}}<div class="table-wrapper"><table class="data-table"><caption class="visually-hidden">User invitation codes</caption><thead><tr><th scope="col">Username</th><th scope="col">Status</th><th scope="col">Expires</th><th scope="col">Actions</th></tr></thead><tbody>{{range .Invites}}<tr><th scope="row">{{.Username}}</th><td>{{.Status}}</td><td><time>{{.ExpiresAt}}</time></td><td>{{if .CanRevoke}}<form method="post" action="{{$.Action}}/{{.ID}}/revoke"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-secondary" type="submit">Revoke</button></form>{{else}}—{{end}}</td></tr>{{end}}</tbody></table></div>{{else}}<p>No user invites have been created.</p>{{end}}
</section>`))

func (a *App) adminUserInvitesPage(w http.ResponseWriter, r *http.Request) {
	if !a.configSnapshot().Users.Enabled {
		http.NotFound(w, r)
		return
	}
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	pageURL := "/server/" + a.configSnapshot().Server.AdminPath + "/users/invites"
	csrf := ""
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = cookie.Value
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "The form expired.", http.StatusForbidden)
			return
		}
		switch r.FormValue("action") {
		case "create":
			createdLink, err := a.createAdminUserInvite(r, admin)
			if err != nil {
				if errors.Is(err, errInvalidUserInviteInput) {
					a.renderAdminUserInvitesPage(w, r, pageURL, csrf, "Enter a valid unused username and invite expiration.", "", http.StatusUnprocessableEntity)
					return
				}
				if errors.Is(err, errUserInviteConflict) {
					a.renderAdminUserInvitesPage(w, r, pageURL, csrf, "An account or invite already uses that username.", "", http.StatusConflict)
					return
				}
				a.internalError(w, r, err)
				return
			}
			a.recordAudit(r, audit.Entry{Event: "user.invite_created", Category: "users", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "user_invite"}, Result: "success"})
			a.renderAdminUserInvitesPage(w, r, pageURL, csrf, "", createdLink, http.StatusCreated)
			return
		case "revoke":
			inviteID := strings.TrimSpace(chi.URLParam(r, "id"))
			if inviteID == "" {
				inviteID = strings.TrimSpace(r.FormValue("invite_id"))
			}
			if inviteID == "" {
				http.Error(w, "An invite ID is required.", http.StatusBadRequest)
				return
			}
			if err := a.Store.RevokeUserInvite(r.Context(), inviteID, time.Now()); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					a.renderAdminUserInvitesPage(w, r, pageURL, csrf, "That invite is no longer active.", "", http.StatusConflict)
					return
				}
				a.internalError(w, r, err)
				return
			}
			a.recordAudit(r, audit.Entry{Event: "user.invite_revoked", Category: "users", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "user_invite", "id": inviteID}, Result: "success"})
			http.Redirect(w, r, pageURL, http.StatusSeeOther)
			return
		default:
			http.Error(w, "Invalid invite action.", http.StatusBadRequest)
			return
		}
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	a.renderAdminUserInvitesPage(w, r, pageURL, csrf, "", "", http.StatusOK)
}

var (
	errInvalidUserInviteInput = errors.New("invalid user invite input")
	errUserInviteConflict     = errors.New("user invite conflicts with an existing account or invite")
)

func (a *App) createAdminUserInvite(r *http.Request, admin store.Admin) (string, error) {
	username := nameutil.Normalize(strings.TrimSpace(r.FormValue("username")))
	duration, ok := userInviteDuration(r.FormValue("expiration"))
	if !validRegularUsername(username) || !ok {
		return "", errInvalidUserInviteInput
	}
	_, raw, err := a.createUserInviteRecord(r.Context(), admin, username, time.Now().Add(duration))
	if err != nil {
		return "", err
	}
	return "/server/auth/invite/user/" + raw, nil
}

func (a *App) createUserInviteRecord(ctx context.Context, admin store.Admin, username string, expiresAt time.Time) (store.UserInvite, string, error) {
	if _, err := a.Store.UserByUsername(ctx, username); err == nil {
		return store.UserInvite{}, "", errUserInviteConflict
	} else if !errors.Is(err, sql.ErrNoRows) {
		return store.UserInvite{}, "", err
	}
	invites, err := a.Store.ListUserInvites(ctx)
	if err != nil {
		return store.UserInvite{}, "", err
	}
	now := time.Now()
	for _, invite := range invites {
		if strings.EqualFold(invite.Username, username) && invite.RevokedAt == nil && invite.ExpiresAt.After(now) && (invite.MaxUses == 0 || invite.UseCount < invite.MaxUses) {
			return store.UserInvite{}, "", errUserInviteConflict
		}
	}
	raw, err := service.NewSecret(32)
	if err != nil {
		return store.UserInvite{}, "", err
	}
	invite := store.UserInvite{ID: uuid.NewString(), TokenHash: service.HashToken(raw), Username: username, CreatedBy: admin.ID, MaxUses: 1, ExpiresAt: expiresAt.UTC()}
	if err := a.Store.CreateUserInvite(ctx, invite); err != nil {
		return store.UserInvite{}, "", err
	}
	return invite, raw, nil
}

func userInviteDuration(value string) (time.Duration, bool) {
	switch value {
	case "1h":
		return time.Hour, true
	case "6h":
		return 6 * time.Hour, true
	case "24h":
		return 24 * time.Hour, true
	case "48h":
		return 48 * time.Hour, true
	case "7d":
		return 7 * 24 * time.Hour, true
	default:
		return 0, false
	}
}

func (a *App) adminUserInvitesAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	now := time.Now().UTC()
	if chi.URLParam(r, "id") != "" {
		inviteID := chi.URLParam(r, "id")
		switch r.Method {
		case http.MethodGet:
			invite, err := a.userInviteByID(r.Context(), inviteID)
			if errors.Is(err, sql.ErrNoRows) {
				writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "User invite was not found.")
				return
			}
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": adminUserInviteSummary(invite, now)})
		case http.MethodDelete:
			if token.Scope == "read" {
				writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
				return
			}
			if err := a.Store.RevokeUserInvite(r.Context(), inviteID, now); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "An active user invite with that ID was not found.")
					return
				}
				a.internalError(w, r, err)
				return
			}
			a.recordAudit(r, audit.Entry{Event: "user.invite_revoked", Category: "users", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "user_invite", "id": inviteID}, Result: "success"})
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"id": inviteID, "status": "revoked"}})
		default:
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		}
		return
	}
	switch r.Method {
	case http.MethodGet:
		invites, err := a.Store.ListUserInvites(r.Context())
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		data := make([]map[string]any, 0, len(invites))
		for _, invite := range invites {
			data = append(data, adminUserInviteSummary(invite, now))
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data, "count": len(data)})
	case http.MethodPost:
		if token.Scope == "read" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
			return
		}
		var input struct {
			Username  string     `json:"username"`
			ExpiresAt *time.Time `json:"expires_at"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid user invite request.")
			return
		}
		if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid user invite request.")
			return
		}
		username := nameutil.Normalize(strings.TrimSpace(input.Username))
		if !validRegularUsername(username) {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Enter a valid username.")
			return
		}
		expiresAt := now.Add(userInviteDefaultDuration(a.configSnapshot().Users.Registration.InviteExpirationDays))
		if input.ExpiresAt != nil {
			expiresAt = input.ExpiresAt.UTC()
		}
		if !expiresAt.After(now) {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Invite expiration must be in the future.")
			return
		}
		invite, raw, err := a.createUserInviteRecord(r.Context(), admin, username, expiresAt)
		if errors.Is(err, errUserInviteConflict) {
			writeAPIError(w, http.StatusConflict, "CONFLICT", "An account or active invite already uses that username.")
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "user.invite_created", Category: "users", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "user_invite", "id": invite.ID}, Result: "success"})
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"id": invite.ID, "code": raw, "username": invite.Username, "expires_at": invite.ExpiresAt, "max_uses": 1}})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func userInviteDefaultDuration(days int) time.Duration {
	switch days {
	case 1:
		return 24 * time.Hour
	case 2:
		return 48 * time.Hour
	case 7:
		return 7 * 24 * time.Hour
	default:
		return 7 * 24 * time.Hour
	}
}

func (a *App) userInviteByID(ctx context.Context, id string) (store.UserInvite, error) {
	invites, err := a.Store.ListUserInvites(ctx)
	if err != nil {
		return store.UserInvite{}, err
	}
	for _, invite := range invites {
		if invite.ID == id {
			return invite, nil
		}
	}
	return store.UserInvite{}, sql.ErrNoRows
}

func adminUserInviteSummary(invite store.UserInvite, now time.Time) map[string]any {
	state := "active"
	switch {
	case invite.RevokedAt != nil:
		state = "revoked"
	case !invite.ExpiresAt.After(now):
		state = "expired"
	case invite.MaxUses > 0 && invite.UseCount >= invite.MaxUses:
		state = "used"
	}
	return map[string]any{"id": invite.ID, "username": invite.Username, "status": state, "expires_at": invite.ExpiresAt, "max_uses": invite.MaxUses, "use_count": invite.UseCount}
}

func (a *App) renderAdminUserInvitesPage(w http.ResponseWriter, r *http.Request, pageURL, csrf, message, createdLink string, status int) {
	invites, err := a.Store.ListUserInvites(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	now := time.Now()
	defaultExpiration := "7d"
	switch a.configSnapshot().Users.Registration.InviteExpirationDays {
	case 1:
		defaultExpiration = "24h"
	case 2:
		defaultExpiration = "48h"
	}
	data := adminUserInvitesPageData{Action: pageURL, CSRF: csrf, Error: message, CreatedLink: createdLink, DefaultExpiration: defaultExpiration, Invites: make([]adminUserInviteRow, 0, len(invites))}
	for _, invite := range invites {
		state := "active"
		canRevoke := invite.RevokedAt == nil && invite.ExpiresAt.After(now) && (invite.MaxUses == 0 || invite.UseCount < invite.MaxUses)
		switch {
		case invite.RevokedAt != nil:
			state = "revoked"
		case !invite.ExpiresAt.After(now):
			state = "expired"
		case invite.MaxUses > 0 && invite.UseCount >= invite.MaxUses:
			state = "used"
		}
		data.Invites = append(data.Invites, adminUserInviteRow{ID: invite.ID, Username: invite.Username, Status: state, ExpiresAt: invite.ExpiresAt.UTC().Format(time.RFC3339), CanRevoke: canRevoke})
	}
	var body bytes.Buffer
	if err := adminUserInvitesPageTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, fmt.Errorf("render user invites page: %w", err))
		return
	}
	a.userForm(w, r, userPageData{Title: "User invitation codes", Body: template.HTML(body.String())}, status)
}
