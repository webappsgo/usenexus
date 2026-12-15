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
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) organizationsEnabled() bool {
	return a.configSnapshot().Server.Orgs.Enabled
}

func (a *App) organizationsPage(w http.ResponseWriter, r *http.Request) {
	if !a.organizationsEnabled() {
		http.NotFound(w, r)
		return
	}
	_, user, userOK := a.currentUser(r)
	_, _, adminOK := a.currentAdmin(r)
	userID := ""
	if userOK {
		userID = user.ID
	}
	orgs, err := a.Store.ListOrganizations(r.Context(), userID, adminOK)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body strings.Builder
	if (userOK && (a.configSnapshot().Server.Orgs.Creation.Mode == "open" || a.configSnapshot().Server.Orgs.Creation.Mode == "invite")) || (adminOK && a.configSnapshot().Server.Orgs.Creation.Mode == "admin_only") {
		body.WriteString(`<p><a href="/orgs/create">Create an organization</a></p>`)
	}
	body.WriteString(`<ul>`)
	for _, org := range orgs {
		fmt.Fprintf(&body, `<li><a href="/orgs/%s">%s</a> — %s (%d members)</li>`, template.HTMLEscapeString(org.Slug), template.HTMLEscapeString(org.Name), template.HTMLEscapeString(org.Description), org.MemberCount)
	}
	body.WriteString(`</ul>`)
	a.userForm(w, r, userPageData{Title: "Organizations", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) organizationCreatePage(w http.ResponseWriter, r *http.Request) {
	if !a.organizationsEnabled() {
		http.NotFound(w, r)
		return
	}
	mode := a.configSnapshot().Server.Orgs.Creation.Mode
	if mode == "disabled" || mode == "" {
		http.Error(w, "Organization creation is disabled.", http.StatusForbidden)
		return
	}
	_, _, adminOK := a.currentAdmin(r)
	_, user, userOK := a.currentUser(r)
	if (mode == "admin_only" && !adminOK) || (mode != "admin_only" && !userOK) {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	fields := []userField{{"slug", "Slug", "text", "", "required minlength=2 maxlength=39 pattern=[a-z0-9-]+"}, {"name", "Organization name", "text", "", "required maxlength=100"}, {"description", "Description", "text", "", "maxlength=500"}}
	if mode == "invite" {
		fields = append(fields, userField{"creation_invite", "Organization creation invite", "text", "", "required autocomplete=off"})
	}
	if mode == "admin_only" {
		fields = append(fields, userField{"owner_username", "Initial owner username", "text", "", "required"})
	}
	csrf := ""
	if mode == "admin_only" {
		csrf = ensurePreferenceCSRF(w, r)
	}
	if r.Method == http.MethodGet {
		if mode == "admin_only" {
			a.userForm(w, r, userPageData{Title: "Create an organization", Action: "/orgs/create", Fields: fields, CSRF: csrf, Form: true, Submit: "Create organization"}, http.StatusOK)
		} else {
			a.newUserForm(w, r, "Create an organization", "/orgs/create", fields, "", http.StatusOK)
		}
		return
	}
	if err := parseLimitedForm(w, r, 8192); err != nil {
		a.newUserForm(w, r, "Create an organization", "/orgs/create", fields, "The form expired. Reload and try again.", http.StatusForbidden)
		return
	}
	csrfValid := false
	if mode == "admin_only" {
		csrfValid = a.validLoginCSRF(r)
	} else {
		csrfValid = a.userPostCSRF(r)
	}
	if !csrfValid {
		if mode == "admin_only" {
			a.userForm(w, r, userPageData{Title: "Create an organization", Message: "The form expired. Reload and try again.", Action: "/orgs/create", Fields: fields, CSRF: csrf, Form: true, Submit: "Create organization"}, http.StatusForbidden)
		} else {
			a.newUserForm(w, r, "Create an organization", "/orgs/create", fields, "The form expired. Reload and try again.", http.StatusForbidden)
		}
		return
	}
	ownerID := ""
	if mode == "admin_only" {
		if _, _, adminOK = a.currentAdmin(r); !adminOK {
			http.Error(w, "Server administrator access is required.", http.StatusForbidden)
			return
		}
		owner, err := a.Store.UserByUsername(r.Context(), r.FormValue("owner_username"))
		if err != nil {
			http.Error(w, "The initial owner account is unavailable.", http.StatusBadRequest)
			return
		}
		ownerID = owner.ID
	} else {
		ownerID = user.ID
	}
	input := store.Organization{Slug: r.FormValue("slug"), Name: r.FormValue("name"), Description: r.FormValue("description"), Visibility: a.configSnapshot().Server.Orgs.Profile.DefaultVisibility, DefaultMemberRole: a.configSnapshot().Server.Orgs.Members.DefaultRole, Require2FA: a.configSnapshot().Server.Orgs.Members.Require2FA}
	var org store.Organization
	var err error
	if mode == "invite" {
		org, err = a.Store.CreateOrganizationWithInvite(r.Context(), input, ownerID, service.HashToken(r.FormValue("creation_invite")))
	} else {
		org, err = a.Store.CreateOrganization(r.Context(), input, ownerID)
	}
	if err != nil {
		if mode == "admin_only" {
			a.userForm(w, r, userPageData{Title: "Create an organization", Message: "Organization details are invalid or the slug is unavailable.", Action: "/orgs/create", Fields: fields, CSRF: csrf, Form: true, Submit: "Create organization"}, http.StatusBadRequest)
		} else {
			a.newUserForm(w, r, "Create an organization", "/orgs/create", fields, "Organization details are invalid or the slug is unavailable.", http.StatusBadRequest)
		}
		return
	}
	http.Redirect(w, r, "/orgs/"+org.Slug, http.StatusSeeOther)
}

func (a *App) organizationPage(w http.ResponseWriter, r *http.Request) {
	if !a.organizationsEnabled() {
		http.NotFound(w, r)
		return
	}
	_, user, userOK := a.currentUser(r)
	_, _, adminOK := a.currentAdmin(r)
	viewerID := ""
	if userOK {
		viewerID = user.ID
	}
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), viewerID, adminOK)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	publicOnly := org.YourRole == "" && !adminOK
	prefs, err := a.Store.OrganizationPreferences(r.Context(), org.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	members, err := a.Store.OrganizationMembers(r.Context(), org.ID, publicOnly)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body strings.Builder
	fmt.Fprintf(&body, `<p>%s</p>`, template.HTMLEscapeString(org.Description))
	if org.Website != "" {
		fmt.Fprintf(&body, `<p><a href="%s" rel="nofollow noopener">Website</a></p>`, template.HTMLEscapeString(org.Website))
	}
	if org.YourRole == "owner" || org.YourRole == "admin" || adminOK {
		body.WriteString(`<nav><a href="/orgs/` + template.HTMLEscapeString(org.Slug) + `/settings">Settings</a> · <a href="/orgs/` + template.HTMLEscapeString(org.Slug) + `/members">Manage members</a>`)
		if org.YourRole == "owner" || org.YourRole == "admin" {
			body.WriteString(` · <a href="/orgs/` + template.HTMLEscapeString(org.Slug) + `/security/sessions">Active sessions</a>`)
		}
		body.WriteString(`</nav>`)
	}
	if !publicOnly || prefs.ShowMembers {
		body.WriteString(`<h2>Members</h2><ul>`)
	}
	for _, member := range members {
		name := member.DisplayName
		if name == "" {
			name = member.Username
		}
		fmt.Fprintf(&body, `<li>%s (@%s) — %s</li>`, template.HTMLEscapeString(name), template.HTMLEscapeString(member.Username), template.HTMLEscapeString(member.Role))
	}
	if !publicOnly || prefs.ShowMembers {
		body.WriteString(`</ul>`)
	}
	a.userForm(w, r, userPageData{Title: org.Name, Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) organizationSettingsPage(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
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
	require2FAAttrs := template.HTMLAttr("")
	if org.Require2FA {
		require2FAAttrs = `checked="checked"`
	}
	fields := []userField{{"name", "Organization name", "text", org.Name, "required maxlength=100"}, {"description", "Description", "text", org.Description, "maxlength=500"}, {"website", "Website", "url", org.Website, "maxlength=2048"}, {"location", "Location", "text", org.Location, "maxlength=200"}, {"visibility", "Visibility (public/private)", "text", org.Visibility, "required"}, {"default_member_role", "Default member role", "text", org.DefaultMemberRole, "required"}, {"require_2fa", "Require two-factor authentication", "checkbox", "on", require2FAAttrs}}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.userPostCSRF(r) {
			a.newUserForm(w, r, "Organization settings", "/orgs/"+org.Slug+"/settings", fields, "The form expired. Reload and try again.", http.StatusForbidden)
			return
		}
		org.Name, org.Description = r.FormValue("name"), r.FormValue("description")
		org.Website, org.Location = r.FormValue("website"), r.FormValue("location")
		org.Visibility, org.DefaultMemberRole = r.FormValue("visibility"), r.FormValue("default_member_role")
		org.Require2FA = r.FormValue("require_2fa") == "on"
		if err := a.Store.UpdateOrganization(r.Context(), org); err != nil {
			a.newUserForm(w, r, "Organization settings", "/orgs/"+org.Slug+"/settings", fields, "Organization settings are invalid.", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, "/orgs/"+org.Slug+"/settings", http.StatusSeeOther)
		return
	}
	csrf := userCSRF(r)
	var body strings.Builder
	if org.YourRole == "owner" {
		members, err := a.Store.OrganizationMembers(r.Context(), org.ID, false)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		body.WriteString(`<h2>Danger zone</h2><form method="post" action="/orgs/` + template.HTMLEscapeString(org.Slug) + `/transfer"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrf) + `"><label for="new_owner">Transfer ownership to a member</label><select id="new_owner" name="new_owner" required>`)
		for _, member := range members {
			if member.Role != "owner" {
				fmt.Fprintf(&body, `<option value="%s">@%s (%s)</option>`, template.HTMLEscapeString(member.UserID), template.HTMLEscapeString(member.Username), template.HTMLEscapeString(member.Role))
			}
		}
		body.WriteString(`<label for="transfer_password">Your password</label><input id="transfer_password" name="current_password" type="password" required autocomplete="current-password"><button type="submit">Transfer ownership</button></form>`)
		fmt.Fprintf(&body, `<form method="post" action="/orgs/%s/delete"><input type="hidden" name="csrf_token" value="%s"><label for="org_name">Type the organization slug to delete it</label><input id="org_name" name="org_name" required><label for="current_password">Your password</label><input id="current_password" name="current_password" type="password" required autocomplete="current-password"><button type="submit">Delete organization</button></form>`, template.HTMLEscapeString(org.Slug), template.HTMLEscapeString(csrf))
	}
	a.userForm(w, r, userPageData{Title: "Organization settings", Action: "/orgs/" + org.Slug + "/settings", Fields: fields, CSRF: csrf, Form: true, Submit: "Save changes", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) organizationEmailPage(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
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
	prefs, err := a.Store.OrganizationPreferences(r.Context(), org.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	emailSettings, err := a.Store.OrganizationEmailByID(r.Context(), org.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 4096); err != nil || !a.userPostCSRF(r) {
			http.Error(w, "The form expired.", http.StatusForbidden)
			return
		}
		switch r.FormValue("action") {
		case "verify_email":
			if err := a.requestOrganizationEmailChange(r, org, strings.TrimSpace(r.FormValue("email"))); err != nil {
				a.userForm(w, r, userPageData{Title: "Organization email", Message: err.Error()}, http.StatusServiceUnavailable)
				return
			}
			a.recordOrganizationInviteEvent(r, org.ID, user.ID, "org.email_changed", map[string]string{"status": "pending_verification"})
		default:
			before := prefs
			prefs.UseOwnerEmail = r.FormValue("use_owner_email") == "on"
			prefs.NotifyNewMember = r.FormValue("notify_new_member") == "on"
			prefs.NotifyMemberLeave = r.FormValue("notify_member_leave") == "on"
			prefs.NotifyRoleChange = r.FormValue("notify_role_change") == "on"
			prefs.NotifyTokenActivity = r.FormValue("notify_token_activity") == "on"
			prefs.NotifyActivitySummary = r.FormValue("notify_activity_summary") == "on"
			prefs.NotifyBilling = r.FormValue("notify_billing") == "on"
			if err := a.Store.UpdateOrganizationNotificationPreferences(r.Context(), prefs); err != nil {
				a.internalError(w, r, err)
				return
			}
			a.recordOrganizationEmailPreferencesChanged(r, org.ID, user.ID, before, prefs)
		}
		http.Redirect(w, r, "/orgs/"+org.Slug+"/email", http.StatusSeeOther)
		return
	}
	csrf := userCSRF(r)
	fields := make([]userField, 0, 7)
	for _, item := range []struct {
		name, label string
		checked     bool
	}{
		{"use_owner_email", "Use owner's email", prefs.UseOwnerEmail},
		{"notify_new_member", "New member", prefs.NotifyNewMember},
		{"notify_member_leave", "Member left", prefs.NotifyMemberLeave},
		{"notify_role_change", "Member role changed", prefs.NotifyRoleChange},
		{"notify_token_activity", "API token activity", prefs.NotifyTokenActivity},
		{"notify_activity_summary", "Weekly activity summary", prefs.NotifyActivitySummary},
		{"notify_billing", "Billing notices", prefs.NotifyBilling},
	} {
		attrs := template.HTMLAttr(`value="on"`)
		if item.checked {
			attrs += ` checked="checked"`
		}
		fields = append(fields, userField{Name: item.name, Label: item.label, Type: "checkbox", Value: "on", Attrs: attrs})
	}
	var emailBody strings.Builder
	fmt.Fprintf(&emailBody, `<section class="section-card" aria-labelledby="organization-email-heading"><h2 id="organization-email-heading">Organization email</h2>`)
	if emailSettings.Email != "" && emailSettings.Verified {
		fmt.Fprintf(&emailBody, `<p>%s — verified</p>`, template.HTMLEscapeString(emailSettings.Email))
	} else if emailSettings.PendingEmail != "" {
		fmt.Fprintf(&emailBody, `<p>Verification pending for %s.</p>`, template.HTMLEscapeString(emailSettings.PendingEmail))
	} else {
		emailBody.WriteString(`<p>Notifications use the owner's email until an organization email is verified.</p>`)
	}
	fmt.Fprintf(&emailBody, `<form method="post" action="/orgs/%s/email"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="action" value="verify_email"><label for="organization-email">Organization email</label><input class="input" id="organization-email" name="email" type="email" maxlength="254" required><button class="btn btn-primary" type="submit">Send verification link</button></form></section>`, template.HTMLEscapeString(org.Slug), template.HTMLEscapeString(csrf))
	a.userForm(w, r, userPageData{Title: org.Name + " organization email and notification preferences", Action: "/orgs/" + org.Slug + "/email/preferences", CSRF: csrf, Form: true, Fields: fields, Submit: "Save preferences", Body: template.HTML(emailBody.String())}, http.StatusOK)
}

func (a *App) requestOrganizationEmailChange(r *http.Request, org store.Organization, email string) error {
	if !a.emailConfigured() {
		return errors.New("email verification requires configured SMTP delivery")
	}
	if !validUserEmail(email) {
		return errors.New("enter a valid organization email address")
	}
	token, err := service.NewSecret(32)
	if err != nil {
		return err
	}
	tokenHash := service.HashToken(token)
	expiresAt := time.Now().Add(24 * time.Hour)
	if err := a.Store.RequestOrganizationEmail(r.Context(), org.ID, email, tokenHash, expiresAt); err != nil {
		return err
	}
	link := a.publicURL(r, "/orgs/"+url.PathEscape(org.Slug)+"/email/verify/"+url.PathEscape(token))
	if link == "" {
		_ = a.Store.ClearPendingOrganizationEmail(r.Context(), org.ID, tokenHash)
		return errors.New("public organization email verification URL is unavailable")
	}
	if err := a.sendEmail(r.Context(), service.EmailMessage{To: email, Subject: "Verify organization email", Text: "Confirm this address for organization " + org.Name + ": " + link}); err != nil {
		_ = a.Store.ClearPendingOrganizationEmail(r.Context(), org.ID, tokenHash)
		return errors.New("verification email could not be delivered")
	}
	return nil
}

func (a *App) organizationEmailVerifyPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), "", true)
	tokenHash := service.HashToken(chi.URLParam(r, "token"))
	if err != nil || !a.Store.OrganizationEmailVerificationValid(r.Context(), org.ID, tokenHash, time.Now()) {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		if _, cookieErr := r.Cookie(userCSRFCookie); cookieErr != nil {
			csrf, secretErr := service.NewSecret(32)
			if secretErr != nil {
				a.internalError(w, r, secretErr)
				return
			}
			a.setUserCSRFCookie(w, r, csrf, time.Now().Add(30*time.Minute))
		}
		body := `<section class="section-card" aria-labelledby="confirm-organization-email-heading"><h2 id="confirm-organization-email-heading">Confirm organization email</h2><p>Confirm this email address for ` + template.HTMLEscapeString(org.Name) + `.</p><form method="post" action="/orgs/` + template.HTMLEscapeString(org.Slug) + `/email/verify/` + template.HTMLEscapeString(chi.URLParam(r, "token")) + `"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(userCSRF(r)) + `"><button class="btn btn-primary" type="submit">Confirm email</button></form></section>`
		a.userForm(w, r, userPageData{Title: "Confirm organization email", Body: template.HTML(body)}, http.StatusOK)
		return
	}
	if r.Method != http.MethodPost || parseLimitedForm(w, r, 4096) != nil || !a.validUserCSRF(r) {
		http.Error(w, "The confirmation form expired.", http.StatusForbidden)
		return
	}
	if err := a.Store.ConfirmOrganizationEmail(r.Context(), org.ID, tokenHash, time.Now()); err != nil {
		http.NotFound(w, r)
		return
	}
	a.recordOrganizationInviteEvent(r, org.ID, "email_verification", "org.email_changed", map[string]string{"status": "verified"})
	http.Redirect(w, r, "/orgs/"+org.Slug+"/email", http.StatusSeeOther)
}

func (a *App) organizationTransferPage(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), user.ID, false)
	if err != nil || org.YourRole != "owner" {
		http.Error(w, "Only the organization owner can transfer ownership.", http.StatusForbidden)
		return
	}
	if err := parseLimitedForm(w, r, 4096); err != nil || !a.userPostCSRF(r) {
		http.Error(w, "The form expired.", http.StatusForbidden)
		return
	}
	if !service.VerifyPassword(user.PasswordHash, r.FormValue("current_password")) {
		http.Error(w, "Your password did not match.", http.StatusBadRequest)
		return
	}
	if err := a.Store.TransferOrganizationOwnership(r.Context(), org.ID, user.ID, r.FormValue("new_owner")); err != nil {
		http.Error(w, "Ownership could not be transferred.", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/orgs/"+org.Slug, http.StatusSeeOther)
}

func (a *App) organizationCreationInvitePage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	csrfCookie, _ := r.Cookie("usenexus_csrf")
	csrf := ""
	if csrfCookie != nil && service.CSRFMatches(csrfCookie.Value, session.CSRFHash) {
		csrf = csrfCookie.Value
	}
	message := ""
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 2048); err != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "The form expired.", http.StatusForbidden)
			return
		}
		token, err := service.NewSecret(32)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if err := a.Store.CreateOrganizationCreationInvite(r.Context(), service.HashToken(token), admin.ID, time.Now().Add(7*24*time.Hour)); err != nil {
			a.internalError(w, r, err)
			return
		}
		message = "Copy this one-time creation code now: " + token
	}
	if csrf == "" {
		http.Error(w, "A valid administrator CSRF token is required.", http.StatusForbidden)
		return
	}
	a.userForm(w, r, userPageData{Title: "Organization creation invites", Message: message, Action: "/server/" + a.configSnapshot().Server.AdminPath + "/orgs/invites", CSRF: csrf, Form: true, Submit: "Create one-time code"}, http.StatusOK)
}

func (a *App) organizationCreationInviteAPI(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Server administrator authentication is required.")
		return
	}
	if !a.validSessionCSRF(r, session) {
		writeAPIError(w, http.StatusForbidden, "CSRF_INVALID", "A valid administrator CSRF token is required.")
		return
	}
	var input struct {
		ExpiresInHours int `json:"expires_in_hours"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid invite request.")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid invite request.")
		return
	}
	if input.ExpiresInHours == 0 {
		input.ExpiresInHours = 168
	}
	if input.ExpiresInHours < 1 || input.ExpiresInHours > 720 {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Invite lifetime must be from 1 to 720 hours.")
		return
	}
	token, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if err := a.Store.CreateOrganizationCreationInvite(r.Context(), service.HashToken(token), admin.ID, time.Now().Add(time.Duration(input.ExpiresInHours)*time.Hour)); err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"code": token, "expires_in_hours": input.ExpiresInHours}})
}

func (a *App) organizationMembersPage(w http.ResponseWriter, r *http.Request) {
	_, user, userOK := a.currentUser(r)
	userID := ""
	if userOK {
		userID = user.ID
	}
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), userID, false)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	manager := org.YourRole == "owner" || org.YourRole == "admin"
	if r.Method == http.MethodPost {
		if !userOK || !manager {
			http.Error(w, "Organization owner or admin access is required.", http.StatusForbidden)
			return
		}
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.userPostCSRF(r) {
			http.Error(w, "The form expired.", http.StatusForbidden)
			return
		}
		target, err := a.Store.UserByUsername(r.Context(), r.FormValue("username"))
		if err != nil {
			http.Error(w, "The member could not be added.", http.StatusBadRequest)
			return
		}
		role := strings.TrimSpace(r.FormValue("role"))
		if role == "" {
			role = org.DefaultMemberRole
		}
		if role == "admin" && org.YourRole != "owner" {
			http.Error(w, "Only the organization owner may grant the admin role.", http.StatusForbidden)
			return
		}
		if err := a.Store.AddOrganizationMember(r.Context(), org.ID, target.ID, role); err != nil {
			http.Error(w, "The member could not be added.", http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, "/orgs/"+org.Slug+"/members", http.StatusSeeOther)
		return
	}
	publicOnly := org.YourRole == ""
	prefs, err := a.Store.OrganizationPreferences(r.Context(), org.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	members, err := a.Store.OrganizationMembers(r.Context(), org.ID, publicOnly)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if publicOnly && !prefs.ShowMembers {
		members = nil
	}
	var body strings.Builder
	if manager {
		csrf := userCSRF(r)
		roleOptions := `<option>member</option>`
		if org.YourRole == "owner" {
			roleOptions += `<option>admin</option>`
		}
		fmt.Fprintf(&body, `<p><a href="/orgs/%s/members/invite">Invite by email</a></p><form method="post" action="/orgs/%s/members"><input type="hidden" name="csrf_token" value="%s"><label for="username">Username</label><input id="username" name="username" required><label for="role">Role</label><select id="role" name="role">%s</select><button type="submit">Add member</button></form>`, template.HTMLEscapeString(org.Slug), template.HTMLEscapeString(org.Slug), csrf, roleOptions)
	}
	body.WriteString(`<ul>`)
	for _, member := range members {
		label := member.DisplayName
		if label == "" {
			label = member.Username
		}
		fmt.Fprintf(&body, `<li>%s (@%s) — %s`, template.HTMLEscapeString(label), template.HTMLEscapeString(member.Username), template.HTMLEscapeString(member.Role))
		if manager && member.Role != "owner" {
			csrf := userCSRF(r)
			roleOptions := `<option>member</option>`
			if org.YourRole == "owner" {
				roleOptions += `<option>admin</option>`
			}
			fmt.Fprintf(&body, `<form method="post" action="/orgs/%s/members/%s/role"><input type="hidden" name="csrf_token" value="%s"><select name="role">%s</select><button>Change role</button></form><form method="post" action="/orgs/%s/members/%s/remove"><input type="hidden" name="csrf_token" value="%s"><button>Remove</button></form>`, template.HTMLEscapeString(org.Slug), template.HTMLEscapeString(member.UserID), csrf, roleOptions, template.HTMLEscapeString(org.Slug), template.HTMLEscapeString(member.UserID), csrf)
		}
		body.WriteString(`</li>`)
	}
	body.WriteString(`</ul>`)
	a.userForm(w, r, userPageData{Title: org.Name + " members", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) organizationInvitePage(w http.ResponseWriter, r *http.Request) {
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
	if !a.organizationsEnabled() || !a.configSnapshot().Server.Orgs.Members.AllowInvites {
		http.NotFound(w, r)
		return
	}
	message := ""
	status := http.StatusOK
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 4096); err != nil || !a.userPostCSRF(r) {
			http.Error(w, "The form expired.", http.StatusForbidden)
			return
		}
		if inviteID := strings.TrimSpace(r.FormValue("revoke_id")); inviteID != "" {
			if err := a.Store.RevokeOrganizationInvite(r.Context(), org.ID, inviteID); err != nil {
				http.NotFound(w, r)
				return
			}
			http.Redirect(w, r, "/orgs/"+url.PathEscape(org.Slug)+"/members/invite", http.StatusSeeOther)
			return
		}
		email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
		parsed, parseErr := mail.ParseAddress(email)
		role := strings.TrimSpace(r.FormValue("role"))
		if role == "" {
			role = "member"
		}
		if parseErr != nil || parsed.Address != email || role != "member" && role != "admin" || org.YourRole == "admin" && role != "member" {
			message, status = "Enter a valid email address and a role you can assign.", http.StatusUnprocessableEntity
		} else {
			token, err := service.NewSecret(32)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			expiresAt := time.Now().UTC().Add(7 * 24 * time.Hour)
			hash := service.HashToken(token)
			invite, err := a.Store.CreateOrganizationInvite(r.Context(), org.ID, user.ID, email, role, hash, expiresAt)
			if err != nil {
				if strings.Contains(err.Error(), "duplicate pending") {
					message, status = "A pending invitation already exists for this email.", http.StatusConflict
				} else {
					message, status = "The invitation could not be created.", http.StatusUnprocessableEntity
				}
			} else {
				acceptURL := a.BuildURL(r, "/orgs/invite/accept/"+url.PathEscape(token))
				mailMessage := service.EmailMessage{To: email, Subject: "Invitation to join " + org.Name, Text: fmt.Sprintf("You were invited to join %s as an organization %s.\n\nReview and accept the invitation: %s\n\nThis invitation expires %s.\n", org.Name, role, acceptURL, expiresAt.Format(time.RFC3339))}
				if err := a.sendEmail(r.Context(), mailMessage); err != nil {
					_ = a.Store.DeleteOrganizationInviteByTokenHash(r.Context(), hash)
					message, status = "The invitation could not be delivered; no active invitation was retained.", http.StatusServiceUnavailable
				} else {
					a.recordOrganizationInviteEvent(r, org.ID, user.ID, "org.invite_created", map[string]string{"invite_id": invite.ID, "role": role})
					http.Redirect(w, r, "/orgs/"+url.PathEscape(org.Slug)+"/members/invite", http.StatusSeeOther)
					return
				}
			}
		}
	}
	invites, err := a.Store.OrganizationInvites(r.Context(), org.ID, time.Now())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	csrf := userCSRF(r)
	roleOptions := `<option value="member">Member</option>`
	if org.YourRole == "owner" {
		roleOptions += `<option value="admin">Admin</option>`
	}
	var body strings.Builder
	fmt.Fprintf(&body, `<form method="post" action="/orgs/%s/members/invite"><input type="hidden" name="csrf_token" value="%s"><label for="email">Email address</label><input id="email" name="email" type="email" required maxlength="254"><label for="role">Organization role</label><select id="role" name="role">%s</select><button type="submit">Send invitation</button></form><h2>Pending invitations</h2><ul>`, template.HTMLEscapeString(org.Slug), csrf, roleOptions)
	for _, invite := range invites {
		fmt.Fprintf(&body, `<li>%s — %s, expires %s <form method="post" action="/orgs/%s/members/invite"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="revoke_id" value="%s"><button type="submit">Revoke</button></form></li>`, template.HTMLEscapeString(invite.Email), template.HTMLEscapeString(invite.Role), template.HTMLEscapeString(invite.ExpiresAt.Format(time.RFC3339)), template.HTMLEscapeString(org.Slug), csrf, template.HTMLEscapeString(invite.ID))
	}
	body.WriteString(`</ul>`)
	a.userForm(w, r, userPageData{Title: org.Name + " member invitations", Message: message, Body: template.HTML(body.String())}, status)
}

func (a *App) organizationMemberAction(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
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
	if err := parseLimitedForm(w, r, 4096); err != nil || !a.userPostCSRF(r) {
		http.Error(w, "The form expired.", http.StatusForbidden)
		return
	}
	userID := chi.URLParam(r, "userID")
	if strings.HasSuffix(r.URL.Path, "/remove") {
		err = a.Store.RemoveOrganizationMember(r.Context(), org.ID, userID)
	} else {
		role := r.FormValue("role")
		if role == "admin" && org.YourRole != "owner" {
			http.Error(w, "Only the organization owner may grant the admin role.", http.StatusForbidden)
			return
		}
		err = a.Store.SetOrganizationMemberRole(r.Context(), org.ID, userID, role)
	}
	if err != nil {
		http.Error(w, "The organization member could not be updated.", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/orgs/"+org.Slug+"/members", http.StatusSeeOther)
}

func (a *App) organizationDeletePage(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), user.ID, false)
	if err != nil || org.YourRole != "owner" {
		http.NotFound(w, r)
		return
	}
	if err := parseLimitedForm(w, r, 4096); err != nil || !a.userPostCSRF(r) {
		http.Error(w, "The form expired.", http.StatusForbidden)
		return
	}
	if r.FormValue("org_name") != org.Slug || !service.VerifyPassword(user.PasswordHash, r.FormValue("current_password")) {
		http.Error(w, "Organization name or password did not match.", http.StatusBadRequest)
		return
	}
	if err := a.Store.DeleteOrganization(r.Context(), org.ID); err != nil {
		a.internalError(w, r, err)
		return
	}
	http.Redirect(w, r, "/orgs", http.StatusSeeOther)
}

func (a *App) listOrganizationsAPI(w http.ResponseWriter, r *http.Request) {
	if !a.organizationsEnabled() {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Organizations are unavailable.")
		return
	}
	_, user, userOK := a.currentUser(r)
	_, _, adminOK := a.currentAdmin(r)
	userID := ""
	if userOK {
		userID = user.ID
	}
	orgs, err := a.Store.ListOrganizations(r.Context(), userID, adminOK)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": orgs, "count": len(orgs)})
}

func (a *App) createOrganizationAPI(w http.ResponseWriter, r *http.Request) {
	mode := a.configSnapshot().Server.Orgs.Creation.Mode
	if !a.organizationsEnabled() || mode == "disabled" || mode == "" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Organization creation is disabled.")
		return
	}
	_, user, userOK := a.currentUser(r)
	adminSession, _, adminOK := a.currentAdmin(r)
	if (mode == "admin_only" && !adminOK) || (mode != "admin_only" && !userOK) {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	if mode == "admin_only" && !a.validSessionCSRF(r, adminSession) {
		writeAPIError(w, http.StatusForbidden, "CSRF_INVALID", "A valid administrator CSRF token is required.")
		return
	}
	var input struct {
		Slug           string `json:"slug"`
		Name           string `json:"name"`
		Description    string `json:"description"`
		Website        string `json:"website"`
		Location       string `json:"location"`
		Visibility     string `json:"visibility"`
		CreationInvite string `json:"creation_invite"`
		OwnerUsername  string `json:"owner_username"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid organization request.")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid organization request.")
		return
	}
	visibility := input.Visibility
	if visibility == "" {
		visibility = a.configSnapshot().Server.Orgs.Profile.DefaultVisibility
	}
	ownerID := user.ID
	if mode == "admin_only" {
		owner, err := a.Store.UserByUsername(r.Context(), input.OwnerUsername)
		if err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The initial owner account is unavailable.")
			return
		}
		ownerID = owner.ID
	}
	organization := store.Organization{Slug: input.Slug, Name: input.Name, Description: input.Description, Website: input.Website, Location: input.Location, Visibility: visibility, DefaultMemberRole: a.configSnapshot().Server.Orgs.Members.DefaultRole, Require2FA: a.configSnapshot().Server.Orgs.Members.Require2FA}
	var org store.Organization
	var err error
	if mode == "invite" {
		org, err = a.Store.CreateOrganizationWithInvite(r.Context(), organization, ownerID, service.HashToken(input.CreationInvite))
	} else {
		org, err = a.Store.CreateOrganization(r.Context(), organization, ownerID)
	}
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Organization details are invalid or the slug is unavailable.")
		return
	}
	w.Header().Set("Location", "/api/"+a.configSnapshot().Server.APIVersion+"/orgs/"+org.Slug)
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": org})
}

func (a *App) getOrganizationAPI(w http.ResponseWriter, r *http.Request) {
	_, user, userOK := a.currentUser(r)
	_, _, adminOK := a.currentAdmin(r)
	userID := ""
	if userOK {
		userID = user.ID
	}
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), userID, adminOK)
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Organization was not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": org})
}

func (a *App) organizationSettingsAPI(w http.ResponseWriter, r *http.Request) {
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
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"general": org, "your_permissions": map[string]bool{"can_edit_settings": true, "can_manage_members": true, "can_manage_billing": false, "can_delete_org": org.YourRole == "owner"}}})
		return
	}
	var input struct {
		Name              string `json:"name"`
		Description       string `json:"description"`
		Website           string `json:"website"`
		Location          string `json:"location"`
		Visibility        string `json:"visibility"`
		DefaultMemberRole string `json:"default_member_role"`
		Require2FA        *bool  `json:"require_2fa"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid organization settings.")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid organization settings.")
		return
	}
	if input.Name != "" {
		org.Name = input.Name
	}
	if input.Description != "" {
		org.Description = input.Description
	}
	if input.Website != "" {
		org.Website = input.Website
	}
	if input.Location != "" {
		org.Location = input.Location
	}
	if input.Visibility != "" {
		org.Visibility = input.Visibility
	}
	if input.DefaultMemberRole != "" {
		org.DefaultMemberRole = input.DefaultMemberRole
	}
	if input.Require2FA != nil {
		org.Require2FA = *input.Require2FA
	}
	if err := a.Store.UpdateOrganization(r.Context(), org); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Organization settings are invalid.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": org})
}

func (a *App) organizationMembersAPI(w http.ResponseWriter, r *http.Request) {
	_, user, userOK := a.currentUser(r)
	_, _, adminOK := a.currentAdmin(r)
	userID := ""
	if userOK {
		userID = user.ID
	}
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), userID, adminOK)
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Organization was not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	manager := adminOK || org.YourRole == "owner" || org.YourRole == "admin"
	if r.Method == http.MethodGet {
		publicOnly := org.YourRole == "" && !adminOK
		prefs, err := a.Store.OrganizationPreferences(r.Context(), org.ID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		members, err := a.Store.OrganizationMembers(r.Context(), org.ID, publicOnly)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if publicOnly && !prefs.ShowMembers {
			members = nil
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": members, "count": len(members)})
		return
	}
	if !manager {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Organization owner or admin access is required.")
		return
	}
	var input struct {
		Username string `json:"username"`
		Role     string `json:"role"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid member request.")
		return
	}
	target, err := a.Store.UserByUsername(r.Context(), input.Username)
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "User was not found.")
		return
	}
	role := input.Role
	if role == "" {
		role = org.DefaultMemberRole
	}
	if role == "admin" && org.YourRole != "owner" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Only the organization owner may grant the admin role.")
		return
	}
	if err := a.Store.AddOrganizationMember(r.Context(), org.ID, target.ID, role); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Member could not be added.")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]string{"username": target.Username, "role": role}})
}

func (a *App) organizationMemberAPI(w http.ResponseWriter, r *http.Request) {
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
	if r.Method == http.MethodGet {
		publicOnly := org.YourRole == ""
		prefs, prefsErr := a.Store.OrganizationPreferences(r.Context(), org.ID)
		if prefsErr != nil {
			a.internalError(w, r, prefsErr)
			return
		}
		if publicOnly && !prefs.ShowMembers {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Organization member was not found.")
			return
		}
		members, listErr := a.Store.OrganizationMembers(r.Context(), org.ID, publicOnly)
		if listErr != nil {
			a.internalError(w, r, listErr)
			return
		}
		for _, member := range members {
			if member.UserID == chi.URLParam(r, "userID") {
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": member})
				return
			}
		}
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Organization member was not found.")
		return
	}
	if org.YourRole != "owner" && org.YourRole != "admin" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Organization owner or admin access is required.")
		return
	}
	if r.Method == http.MethodDelete {
		err = a.Store.RemoveOrganizationMember(r.Context(), org.ID, chi.URLParam(r, "userID"))
	} else {
		var input struct {
			Role string `json:"role"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A member role is required.")
			return
		}
		if input.Role == "admin" && org.YourRole != "owner" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Only the organization owner may grant the admin role.")
			return
		}
		err = a.Store.SetOrganizationMemberRole(r.Context(), org.ID, chi.URLParam(r, "userID"), input.Role)
	}
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Organization member could not be updated.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "updated"}})
}

func (a *App) deleteOrganizationAPI(w http.ResponseWriter, r *http.Request) {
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
	if org.YourRole != "owner" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Only the organization owner can delete it.")
		return
	}
	if err := a.Store.DeleteOrganization(r.Context(), org.ID); err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "deleted"}})
}

func (a *App) organizationEmailAPI(w http.ResponseWriter, r *http.Request) {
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
	emailSettings, err := a.Store.OrganizationEmailByID(r.Context(), org.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"email": emailSettings.Email, "verified": emailSettings.Verified, "pending_email": emailSettings.PendingEmail}})
		return
	}
	var input struct {
		Email string `json:"email"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid organization email request.")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid organization email request.")
		return
	}
	if !validUserEmail(strings.TrimSpace(input.Email)) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Enter a valid organization email address.")
		return
	}
	if err := a.requestOrganizationEmailChange(r, org, strings.TrimSpace(input.Email)); err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "EMAIL_UNAVAILABLE", err.Error())
		return
	}
	a.recordOrganizationInviteEvent(r, org.ID, user.ID, "org.email_changed", map[string]string{"status": "pending_verification"})
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]string{"status": "pending_verification"}})
}

func (a *App) organizationEmailPreferencesAPI(w http.ResponseWriter, r *http.Request) {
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
	preferences, err := a.Store.OrganizationPreferences(r.Context(), org.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": organizationEmailPreferenceValues(preferences)})
		return
	}
	var input struct {
		UseOwnerEmail         *bool `json:"use_owner_email"`
		NotifyNewMember       *bool `json:"notify_new_member"`
		NotifyMemberLeave     *bool `json:"notify_member_leave"`
		NotifyRoleChange      *bool `json:"notify_role_change"`
		NotifyTokenActivity   *bool `json:"notify_token_activity"`
		NotifyActivitySummary *bool `json:"notify_activity_summary"`
		NotifyBilling         *bool `json:"notify_billing"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || input.UseOwnerEmail == nil || input.NotifyNewMember == nil || input.NotifyMemberLeave == nil || input.NotifyRoleChange == nil || input.NotifyTokenActivity == nil || input.NotifyActivitySummary == nil || input.NotifyBilling == nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "All seven organization notification preferences must be boolean values.")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid organization notification preferences request.")
		return
	}
	updated := preferences
	updated.UseOwnerEmail = *input.UseOwnerEmail
	updated.NotifyNewMember = *input.NotifyNewMember
	updated.NotifyMemberLeave = *input.NotifyMemberLeave
	updated.NotifyRoleChange = *input.NotifyRoleChange
	updated.NotifyTokenActivity = *input.NotifyTokenActivity
	updated.NotifyActivitySummary = *input.NotifyActivitySummary
	updated.NotifyBilling = *input.NotifyBilling
	if err := a.Store.UpdateOrganizationNotificationPreferences(r.Context(), updated); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordOrganizationEmailPreferencesChanged(r, org.ID, user.ID, preferences, updated)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": organizationEmailPreferenceValues(updated)})
}

func organizationEmailPreferenceValues(preferences store.OrganizationPreferences) map[string]bool {
	return map[string]bool{
		"use_owner_email":         preferences.UseOwnerEmail,
		"notify_new_member":       preferences.NotifyNewMember,
		"notify_member_leave":     preferences.NotifyMemberLeave,
		"notify_role_change":      preferences.NotifyRoleChange,
		"notify_token_activity":   preferences.NotifyTokenActivity,
		"notify_activity_summary": preferences.NotifyActivitySummary,
		"notify_billing":          preferences.NotifyBilling,
	}
}

func (a *App) recordOrganizationEmailPreferencesChanged(r *http.Request, orgID, userID string, before, after store.OrganizationPreferences) {
	changed := make([]string, 0, 7)
	if before.UseOwnerEmail != after.UseOwnerEmail {
		changed = append(changed, "use_owner_email")
	}
	if before.NotifyNewMember != after.NotifyNewMember {
		changed = append(changed, "notify_new_member")
	}
	if before.NotifyMemberLeave != after.NotifyMemberLeave {
		changed = append(changed, "notify_member_leave")
	}
	if before.NotifyRoleChange != after.NotifyRoleChange {
		changed = append(changed, "notify_role_change")
	}
	if before.NotifyTokenActivity != after.NotifyTokenActivity {
		changed = append(changed, "notify_token_activity")
	}
	if before.NotifyActivitySummary != after.NotifyActivitySummary {
		changed = append(changed, "notify_activity_summary")
	}
	if before.NotifyBilling != after.NotifyBilling {
		changed = append(changed, "notify_billing")
	}
	a.recordAudit(r, audit.Entry{Event: "org.email_preferences_changed", Category: "organizations", Severity: "info", Actor: audit.Actor{Type: "user", ID: userID}, Target: map[string]any{"type": "organization", "id": orgID, "org_id": orgID}, Details: map[string]any{"preferences": changed}, Result: "success"})
}

func (a *App) organizationTransferAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), user.ID, false)
	if err != nil || org.YourRole != "owner" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Only the organization owner can transfer ownership.")
		return
	}
	var input struct {
		UserID   string `json:"user_id"`
		Password string `json:"password"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || input.UserID == "" || !service.VerifyPassword(user.PasswordHash, input.Password) {
		writeAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Ownership transfer confirmation is invalid.")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid ownership transfer request.")
		return
	}
	if err := a.Store.TransferOrganizationOwnership(r.Context(), org.ID, user.ID, input.UserID); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Ownership could not be transferred.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"owner_id": input.UserID}})
}
