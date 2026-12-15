package server

import (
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

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) organizationInvitesAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), user.ID, false)
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Organization was not found.")
		return
	}
	if !a.organizationsEnabled() || !a.configSnapshot().Server.Orgs.Members.AllowInvites {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Organization invitations are unavailable.")
		return
	}
	if org.YourRole != "owner" && org.YourRole != "admin" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Organization owner or admin access is required.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		invites, err := a.Store.OrganizationInvites(r.Context(), org.ID, time.Now())
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": invites})
	case http.MethodPost:
		if !a.userBearerRequest(r) && !a.userPostCSRF(r) {
			writeAPIError(w, http.StatusForbidden, "CSRF_INVALID", "A valid user CSRF token is required.")
			return
		}
		var input struct {
			Email     string  `json:"email"`
			Role      string  `json:"role"`
			ExpiresAt *string `json:"expires_at"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid organization invite request.")
			return
		}
		var extra any
		if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid organization invite request.")
			return
		}
		input.Email = strings.ToLower(strings.TrimSpace(input.Email))
		parsed, parseErr := mail.ParseAddress(input.Email)
		if parseErr != nil || parsed.Address != input.Email {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid email address is required.")
			return
		}
		if input.Role == "" {
			input.Role = "member"
		}
		if input.Role != "member" && input.Role != "admin" || org.YourRole == "admin" && input.Role != "member" {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The requested invite role is not allowed.")
			return
		}
		now := time.Now().UTC()
		expiresAt := now.Add(7 * 24 * time.Hour)
		if input.ExpiresAt != nil && strings.TrimSpace(*input.ExpiresAt) != "" {
			parsedExpiry, err := time.Parse(time.RFC3339, *input.ExpiresAt)
			if err != nil || !validOrganizationInviteExpiry(parsedExpiry, now) {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invite expiry must be a valid future RFC3339 timestamp for 1, 7, 14, or 30 days.")
				return
			}
			expiresAt = parsedExpiry.UTC()
		}
		token, err := service.NewSecret(32)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		hash := service.HashToken(token)
		invite, err := a.Store.CreateOrganizationInvite(r.Context(), org.ID, user.ID, input.Email, input.Role, hash, expiresAt)
		if err != nil {
			if strings.Contains(err.Error(), "duplicate pending") {
				writeAPIError(w, http.StatusConflict, "INVITE_EXISTS", "A pending invitation already exists for this email.")
				return
			}
			a.internalError(w, r, err)
			return
		}
		acceptURL := a.BuildURL(r, "/orgs/invite/accept/"+url.PathEscape(token))
		message := service.EmailMessage{To: input.Email, Subject: "Invitation to join " + org.Name, Text: fmt.Sprintf("You were invited to join %s as an organization %s.\n\nReview and accept the invitation: %s\n\nThis invitation expires %s.\n", org.Name, input.Role, acceptURL, expiresAt.Format(time.RFC3339))}
		if err := a.sendEmail(r.Context(), message); err != nil {
			_ = a.Store.DeleteOrganizationInviteByTokenHash(r.Context(), hash)
			writeAPIError(w, http.StatusServiceUnavailable, "INVITE_DELIVERY_UNAVAILABLE", "The invitation could not be delivered.")
			return
		}
		a.recordOrganizationInviteEvent(r, org.ID, user.ID, "org.invite_created", map[string]string{"invite_id": invite.ID, "role": invite.Role})
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"id": invite.ID, "email": invite.Email, "role": invite.Role, "expires_at": invite.ExpiresAt, "status": "pending", "delivery": "sent"}})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func validOrganizationInviteExpiry(expiry, now time.Time) bool {
	duration := expiry.Sub(now)
	if duration <= 0 || duration > 30*24*time.Hour {
		return false
	}
	for _, days := range []int{1, 7, 14, 30} {
		if delta := duration - time.Duration(days)*24*time.Hour; delta >= -time.Minute && delta <= time.Minute {
			return true
		}
	}
	return false
}

func (a *App) organizationInviteAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), user.ID, false)
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Organization was not found.")
		return
	}
	if org.YourRole != "owner" && org.YourRole != "admin" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Organization owner or admin access is required.")
		return
	}
	if r.Method != http.MethodDelete {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	if !a.userBearerRequest(r) && !a.userPostCSRF(r) {
		writeAPIError(w, http.StatusForbidden, "CSRF_INVALID", "A valid user CSRF token is required.")
		return
	}
	if err := a.Store.RevokeOrganizationInvite(r.Context(), org.ID, chi.URLParam(r, "inviteID")); err != nil {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Invitation was not found.")
		return
	}
	a.recordOrganizationInviteEvent(r, org.ID, user.ID, "org.invite_revoked", map[string]string{"invite_id": chi.URLParam(r, "inviteID")})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "revoked"}})
}

func (a *App) organizationSessionsAPI(w http.ResponseWriter, r *http.Request) {
	if !a.organizationsEnabled() {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Organization sessions are unavailable.")
		return
	}
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), user.ID, false)
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Organization was not found.")
		return
	}
	if org.YourRole != "owner" && org.YourRole != "admin" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Organization owner or admin access is required.")
		return
	}
	if r.Method == http.MethodDelete {
		sessionID := chi.URLParam(r, "session_id")
		err := a.Store.EndOrganizationSession(r.Context(), org.ID, sessionID, org.YourRole, time.Now())
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Session was not found.")
			return
		}
		if err != nil {
			if strings.Contains(err.Error(), "cannot end this session") {
				writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This organization role cannot end the selected session.")
				return
			}
			if strings.Contains(err.Error(), "ambiguous") {
				writeAPIError(w, http.StatusConflict, "CONFLICT", "Session identifier is ambiguous.")
				return
			}
			a.internalError(w, r, err)
			return
		}
		a.recordOrganizationInviteEvent(r, org.ID, user.ID, "org.session_ended", map[string]string{"session_id": sessionID})
		w.WriteHeader(http.StatusNoContent)
		return
	}
	page, perPage := 1, 25
	if value := strings.TrimSpace(r.URL.Query().Get("page")); value != "" {
		parsed, parseErr := strconv.Atoi(value)
		if parseErr != nil || parsed < 1 {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "page must be a positive integer.")
			return
		}
		page = parsed
	}
	if value := strings.TrimSpace(r.URL.Query().Get("per_page")); value != "" {
		parsed, parseErr := strconv.Atoi(value)
		if parseErr != nil || parsed < 1 || parsed > 100 {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "per_page must be between 1 and 100.")
			return
		}
		perPage = parsed
	}
	sessions, err := a.Store.OrganizationSessionsPage(r.Context(), org.ID, time.Now(), perPage+1, (page-1)*perPage)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	hasMore := len(sessions) > perPage
	if hasMore {
		sessions = sessions[:perPage]
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": sessions, "count": len(sessions), "page": page, "per_page": perPage, "has_more": hasMore})
}

func (a *App) organizationSessionsPage(w http.ResponseWriter, r *http.Request) {
	if !a.organizationsEnabled() {
		http.NotFound(w, r)
		return
	}
	_, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), user.ID, false)
	if err != nil || org.YourRole != "owner" && org.YourRole != "admin" {
		http.NotFound(w, r)
		return
	}
	sessions, err := a.Store.OrganizationSessions(r.Context(), org.ID, time.Now())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body strings.Builder
	body.WriteString(`<div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">Member</th><th scope="col">Created</th><th scope="col">Last active</th><th scope="col">Expires</th><th scope="col">IP address</th><th scope="col">User agent</th></tr></thead><tbody>`)
	for _, session := range sessions {
		fmt.Fprintf(&body, `<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>`, template.HTMLEscapeString(session.Username), template.HTMLEscapeString(session.CreatedAt.UTC().Format(time.RFC3339)), template.HTMLEscapeString(session.LastActive.UTC().Format(time.RFC3339)), template.HTMLEscapeString(session.ExpiresAt.UTC().Format(time.RFC3339)), template.HTMLEscapeString(session.IPAddress), template.HTMLEscapeString(session.UserAgent))
	}
	if len(sessions) == 0 {
		body.WriteString(`<tr><td colspan="6">No active organization member sessions.</td></tr>`)
	}
	body.WriteString(`</tbody></table></div>`)
	a.userForm(w, r, userPageData{Title: org.Name + " active sessions", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) organizationInviteAcceptPage(w http.ResponseWriter, r *http.Request) {
	if !a.organizationsEnabled() {
		http.NotFound(w, r)
		return
	}
	token := chi.URLParam(r, "token")
	invite, orgName, err := a.Store.OrganizationInviteByTokenHash(r.Context(), service.HashToken(token), time.Now())
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		session, _, ok := a.currentUser(r)
		if !ok || session.TokenHash == "" {
			http.Redirect(w, r, "/server/auth/login?return="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return
		}
		csrf := ""
		if cookie, err := r.Cookie(userCSRFCookie); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
			csrf = cookie.Value
		}
		if csrf == "" {
			csrf, err = service.NewSecret(32)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			a.setUserCSRFCookie(w, r, csrf, time.Now().Add(30*time.Minute))
		}
		body := `<p>Accept the invitation to join ` + template.HTMLEscapeString(orgName) + ` as ` + template.HTMLEscapeString(invite.Role) + `?</p><form method="post"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrf) + `"><button type="submit">Accept invitation</button></form>`
		a.userForm(w, r, userPageData{Title: "Organization invitation", Body: template.HTML(body)}, http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	apiRequest := strings.HasPrefix(r.URL.Path, "/api/")
	if apiRequest {
		if r.ContentLength > 0 {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invitation acceptance does not accept a request body.")
			return
		}
	} else if err := parseLimitedForm(w, r, 2048); err != nil || !a.userPostCSRF(r) {
		http.Error(w, "The form expired.", http.StatusForbidden)
		return
	}
	_, user, ok := a.currentUser(r)
	if !ok || !user.Verified {
		if apiRequest {
			writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "A verified signed-in account is required.")
			return
		}
		http.Error(w, "A verified signed-in account is required.", http.StatusUnauthorized)
		return
	}
	if err := a.Store.AcceptOrganizationInvite(r.Context(), service.HashToken(token), user.ID, user.Email, time.Now()); err != nil {
		if strings.Contains(err.Error(), "email does not match") {
			if apiRequest {
				writeAPIError(w, http.StatusForbidden, "INVITE_EMAIL_MISMATCH", "This invitation is not available to this account.")
				return
			}
			http.Error(w, "This invitation is not available to this account.", http.StatusForbidden)
			return
		}
		if apiRequest {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Invitation was not found.")
			return
		}
		http.NotFound(w, r)
		return
	}
	if apiRequest {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "accepted"}})
		return
	}
	http.Redirect(w, r, "/orgs", http.StatusSeeOther)
}

func (a *App) recordOrganizationInviteEvent(r *http.Request, orgID, actorID, event string, details map[string]string) {
	encoded, err := json.Marshal(details)
	if err != nil {
		return
	}
	id, err := service.NewSecret(18)
	if err != nil {
		return
	}
	if err := a.Store.AppendOrganizationAudit(r.Context(), orgID, store.OrganizationAuditEvent{ID: id, Event: event, Category: "members", Severity: "info", ActorType: "user", Actor: actorID, Details: encoded, Result: "success", CreatedAt: time.Now().UTC()}); err != nil && a.Logger != nil {
		a.Logger.Error("append organization invite audit event", "error", err)
	}
}

func (a *App) userBearerRequest(r *http.Request) bool {
	return strings.HasPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer usr_")
}
