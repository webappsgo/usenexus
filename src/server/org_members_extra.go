package server

import (
	"database/sql"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
)

func (a *App) organizationLeavePage(w http.ResponseWriter, r *http.Request) {
	if !a.organizationsEnabled() {
		http.NotFound(w, r)
		return
	}
	_, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if err := parseLimitedForm(w, r, 2048); err != nil || !a.userPostCSRF(r) {
		http.Error(w, "The form expired.", http.StatusForbidden)
		return
	}
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), user.ID, false)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := a.Store.LeaveOrganization(r.Context(), org.ID, user.ID); err != nil {
		if err.Error() == "last organization owner cannot leave" {
			a.userForm(w, r, userPageData{Title: "Organization ownership required", Message: "Transfer ownership before leaving this organization."}, http.StatusConflict)
			return
		}
		a.internalError(w, r, err)
		return
	}
	a.recordOrganizationInviteEvent(r, org.ID, user.ID, "org.member_left", nil)
	http.Redirect(w, r, "/orgs", http.StatusSeeOther)
}

func (a *App) leaveOrganizationAPI(w http.ResponseWriter, r *http.Request) {
	if !a.organizationsEnabled() {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Organizations are unavailable.")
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
	if !a.userBearerRequest(r) && !a.userPostCSRF(r) {
		writeAPIError(w, http.StatusForbidden, "CSRF_INVALID", "A valid user CSRF token is required.")
		return
	}
	if err := a.Store.LeaveOrganization(r.Context(), org.ID, user.ID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Organization membership was not found.")
			return
		}
		if err.Error() == "last organization owner cannot leave" {
			writeAPIError(w, http.StatusConflict, "LAST_OWNER", "Transfer ownership before leaving the organization.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	a.recordOrganizationInviteEvent(r, org.ID, user.ID, "org.member_left", nil)
	w.WriteHeader(http.StatusNoContent)
}
