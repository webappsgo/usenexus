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

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/server/service"
)

var domainSuspensionReasons = map[string]bool{"abuse": true, "tos_violation": true, "billing": true, "security": true, "admin_request": true}

func (a *App) adminDomainsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 4096); err != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "The form expired.", http.StatusForbidden)
			return
		}
		domain, err := a.Store.CustomDomainByDomain(r.Context(), chi.URLParam(r, "domain"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		action := strings.TrimSuffix(r.URL.Path, "/")
		switch {
		case strings.HasSuffix(action, "/suspend"):
			reason := r.FormValue("reason")
			if !domainSuspensionReasons[reason] {
				http.Error(w, "Choose a valid suspension reason.", http.StatusBadRequest)
				return
			}
			err = a.Store.SetCustomDomainStatus(r.Context(), domain.ID, "suspended", reason, "admin", admin.ID)
		case strings.HasSuffix(action, "/unsuspend"):
			err = a.Store.SetCustomDomainStatus(r.Context(), domain.ID, "active", "", "admin", admin.ID)
		case strings.HasSuffix(action, "/delete"):
			if r.PostFormValue("confirm") != domain.Domain {
				http.Error(w, "Type the domain name to confirm deletion.", http.StatusBadRequest)
				return
			}
			err = a.Store.DeleteCustomDomain(r.Context(), domain.ID, "", "", "admin", admin.ID, true)
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				http.NotFound(w, r)
				return
			}
			a.internalError(w, r, err)
			return
		}
		a.invalidateCustomDomainCache()
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/domains", http.StatusSeeOther)
		return
	}
	domains, err := a.Store.ListAllCustomDomains(r.Context(), 200, 0)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body strings.Builder
	body.WriteString(`<div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">Domain</th><th scope="col">Owner</th><th scope="col">Status</th><th scope="col">SSL</th><th scope="col">Manage</th></tr></thead><tbody>`)
	for _, domain := range domains {
		fmt.Fprintf(&body, `<tr><td>%s</td><td>%s %s</td><td>%s</td><td>%s</td><td><a href="/server/%s/domains/%s">Manage</a></td></tr>`, template.HTMLEscapeString(domain.Domain), template.HTMLEscapeString(domain.OwnerType), template.HTMLEscapeString(domain.OwnerID), template.HTMLEscapeString(domain.Status), template.HTMLEscapeString(domain.SSLStatus), template.HTMLEscapeString(a.configSnapshot().Server.AdminPath), template.HTMLEscapeString(pathEscapeDomain(domain.Domain)))
	}
	body.WriteString(`</tbody></table></div>`)
	base := "/server/" + a.configSnapshot().Server.AdminPath + "/domains"
	if domain := chi.URLParam(r, "domain"); domain != "" {
		item, err := a.Store.CustomDomainByDomain(r.Context(), domain)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		events, err := a.Store.ListCustomDomainAudit(r.Context(), item.ID, 100)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		var detail strings.Builder
		csrfValue := ""
		if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
			csrfValue = cookie.Value
		}
		fmt.Fprintf(&detail, `<h1 class="page-title">Custom domain %s</h1><p>Status: %s · verification: %s · SSL: %s</p><p>Last SSL error: %s</p><form method="post" action="%s/%s/suspend"><input type="hidden" name="csrf_token" value="%s"><label>Reason <select name="reason" required>`, template.HTMLEscapeString(item.Domain), template.HTMLEscapeString(item.Status), template.HTMLEscapeString(item.VerificationStatus), template.HTMLEscapeString(item.SSLStatus), template.HTMLEscapeString(item.SSLError), template.HTMLEscapeString(base), template.HTMLEscapeString(pathEscapeDomain(item.Domain)), template.HTMLEscapeString(csrfValue))
		for _, reason := range []string{"abuse", "tos_violation", "billing", "security", "admin_request"} {
			fmt.Fprintf(&detail, `<option value="%s">%s</option>`, reason, reason)
		}
		fmt.Fprintf(&detail, `</select></label><button>Suspend</button></form><form method="post" action="%s/%s/unsuspend"><input type="hidden" name="csrf_token" value="%s"><button>Unsuspend</button></form><form method="post" action="%s/%s/delete"><input type="hidden" name="csrf_token" value="%s"><label for="domain-delete-confirm">Type %s to confirm deletion</label><input id="domain-delete-confirm" name="confirm" required autocomplete="off"><button>Force delete</button></form><h2>Audit log</h2><ul>`, template.HTMLEscapeString(base), template.HTMLEscapeString(pathEscapeDomain(item.Domain)), template.HTMLEscapeString(csrfValue), template.HTMLEscapeString(base), template.HTMLEscapeString(pathEscapeDomain(item.Domain)), template.HTMLEscapeString(csrfValue), template.HTMLEscapeString(item.Domain))
		for _, event := range events {
			fmt.Fprintf(&detail, `<li>%s — %s (%s %s), %s</li>`, template.HTMLEscapeString(event.CreatedAt.UTC().Format("2006-01-02 15:04:05 UTC")), template.HTMLEscapeString(event.Action), template.HTMLEscapeString(event.ActorType), template.HTMLEscapeString(event.ActorID), template.HTMLEscapeString(event.Details))
		}
		detail.WriteString(`</ul>`)
		a.userForm(w, r, userPageData{Title: "Custom domain administration", Body: template.HTML(detail.String())}, http.StatusOK)
		return
	}
	a.userForm(w, r, userPageData{Title: "Custom domain administration", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) adminDomainsAPI(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator authentication is required.")
		return
	}
	if r.Method != http.MethodGet {
		cookie, cookieErr := r.Cookie("usenexus_csrf")
		token := r.Header.Get("X-CSRF-Token")
		if cookieErr != nil || !service.CSRFMatches(cookie.Value, session.CSRFHash) || subtleCompare(cookie.Value, token) != 1 {
			writeAPIError(w, http.StatusForbidden, "CSRF_INVALID", "The request security token is invalid.")
			return
		}
	}
	if chi.URLParam(r, "domain") == "" {
		if r.Method != http.MethodGet {
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not supported for the domain collection.")
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		domains, err := a.Store.ListAllCustomDomains(r.Context(), limit, offset)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": domains, "count": len(domains)})
		return
	}
	domain, err := a.Store.CustomDomainByDomain(r.Context(), chi.URLParam(r, "domain"))
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "DOMAIN_NOT_FOUND", "Custom domain was not found.")
		return
	}
	if r.Method == http.MethodGet {
		events, err := a.Store.ListCustomDomainAudit(r.Context(), domain.ID, 100)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": domain, "audit": events})
		return
	}
	switch {
	case r.Method == http.MethodDelete:
		err = a.Store.DeleteCustomDomain(r.Context(), domain.ID, "", "", "admin", admin.ID, true)
	case strings.HasSuffix(r.URL.Path, "/suspend"):
		var input struct {
			Reason string `json:"reason"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&input); err != nil || !domainSuspensionReasons[input.Reason] {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid suspension reason is required.")
			return
		}
		err = a.Store.SetCustomDomainStatus(r.Context(), domain.ID, "suspended", input.Reason, "admin", admin.ID)
	case strings.HasSuffix(r.URL.Path, "/unsuspend"):
		err = a.Store.SetCustomDomainStatus(r.Context(), domain.ID, "active", "", "admin", admin.ID)
	case strings.HasSuffix(r.URL.Path, "/ssl/renew"):
		challenge := domain.SSLChallenge
		if challenge == "" {
			challenge = "auto"
		}
		err = a.enableCustomDomainSSL(r.Context(), domain, challenge)
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This domain operation is not supported.")
		return
	}
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "DOMAIN_NOT_FOUND", "Custom domain was not found.")
		} else {
			a.internalError(w, r, err)
		}
		return
	}
	a.invalidateCustomDomainCache()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "updated"}})
}
