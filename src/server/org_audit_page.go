package server

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/server/service"
)

func (a *App) organizationAuditExportPage(w http.ResponseWriter, r *http.Request) {
	if !a.organizationsEnabled() || a.Store == nil {
		http.NotFound(w, r)
		return
	}
	principal, ok := a.organizationAuditWebPrincipal(w, r)
	if !ok {
		return
	}
	pageURL := "/orgs/" + url.PathEscape(principal.org.Slug) + "/security/audit/export"
	if r.Method == http.MethodPost {
		if parseLimitedForm(w, r, 8192) != nil || !a.organizationAuditWebCSRFValid(r, principal) {
			a.renderOrganizationAuditExportPage(w, r, principal, "", "The form expired. Reload and try again.", http.StatusForbidden)
			return
		}
		from, err := organizationAuditFormDate(r.FormValue("from"), false)
		if err != nil {
			a.renderOrganizationAuditExportPage(w, r, principal, "", "Enter a valid start date.", http.StatusUnprocessableEntity)
			return
		}
		to, err := organizationAuditFormDate(r.FormValue("to"), true)
		if err != nil || !from.IsZero() && !to.IsZero() && from.After(to) {
			a.renderOrganizationAuditExportPage(w, r, principal, "", "Enter an end date on or after the start date.", http.StatusUnprocessableEntity)
			return
		}
		input := map[string]string{"format": strings.TrimSpace(r.FormValue("format"))}
		if !from.IsZero() {
			input["from"] = from.Format(time.RFC3339Nano)
		}
		if !to.IsZero() {
			input["to"] = to.Format(time.RFC3339Nano)
		}
		payload, err := json.Marshal(input)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		request := r.Clone(r.Context())
		request.Body = io.NopCloser(bytes.NewReader(payload))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		a.organizationAuditExportRequest(response, request, principal)
		if response.Code != http.StatusAccepted {
			a.renderOrganizationAuditExportPage(w, r, principal, "", "The audit export could not be created. Narrow the date range and try again.", response.Code)
			return
		}
		var result struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.Data.ID == "" {
			a.internalError(w, r, errors.New("audit export response did not include an export ID"))
			return
		}
		http.Redirect(w, r, pageURL+"?export="+url.QueryEscape(result.Data.ID), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	message := ""
	if id := r.URL.Query().Get("export"); id != "" {
		item, err := a.Store.OrganizationAuditExport(r.Context(), principal.org.ID, id)
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		message = `<p role="status">Export ready: <a href="` + template.HTMLEscapeString(pageURL+"/"+url.PathEscape(item.ID)) + `">Download ` + template.HTMLEscapeString(strings.ToUpper(item.Format)) + ` audit export</a>. Expires ` + template.HTMLEscapeString(item.ExpiresAt.UTC().Format(time.RFC3339)) + `.</p>`
	}
	a.renderOrganizationAuditExportPage(w, r, principal, message, "", http.StatusOK)
}

func (a *App) organizationAuditExportDownloadPage(w http.ResponseWriter, r *http.Request) {
	if !a.organizationsEnabled() || a.Store == nil {
		http.NotFound(w, r)
		return
	}
	principal, ok := a.organizationAuditWebPrincipal(w, r)
	if !ok {
		return
	}
	item, err := a.Store.OrganizationAuditExport(r.Context(), principal.org.ID, chi.URLParam(r, "id"))
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	contentType, extension := organizationAuditExportType(item.Format)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="organization-audit-`+principal.org.Slug+`-`+item.ID+extension+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", fmt.Sprint(len(item.Payload)))
	_, _ = w.Write(item.Payload)
}

func (a *App) organizationAuditWebPrincipal(w http.ResponseWriter, r *http.Request) (organizationAuditPrincipal, bool) {
	if a.Store == nil {
		a.renderErrorPage(w, r, http.StatusServiceUnavailable, "Unavailable", "Organization audit storage is unavailable.")
		return organizationAuditPrincipal{}, false
	}
	principal := organizationAuditPrincipal{}
	principal.adminSess, principal.admin, principal.isAdmin = a.currentAdmin(r)
	if !principal.isAdmin {
		principal.session, principal.user, _ = a.currentUser(r)
		if principal.user.ID == "" {
			http.Redirect(w, r, "/server/auth/login?return="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return organizationAuditPrincipal{}, false
		}
	}
	viewerID := principal.user.ID
	org, err := a.Store.OrganizationBySlug(r.Context(), chi.URLParam(r, "slug"), viewerID, principal.isAdmin)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return organizationAuditPrincipal{}, false
	}
	if err != nil {
		a.internalError(w, r, err)
		return organizationAuditPrincipal{}, false
	}
	if !principal.isAdmin && org.YourRole != "owner" && org.YourRole != "admin" {
		http.Error(w, "Organization owner or admin access is required.", http.StatusForbidden)
		return organizationAuditPrincipal{}, false
	}
	principal.org = org
	if principal.isAdmin {
		a.recordOrganizationAuditView(r, principal)
	}
	return principal, true
}

func (a *App) organizationAuditWebCSRFValid(r *http.Request, principal organizationAuditPrincipal) bool {
	if principal.isAdmin {
		return a.validSessionCSRF(r, principal.adminSess)
	}
	return a.userPostCSRF(r)
}

func organizationAuditFormDate(value string, end bool) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, nil
	}
	date, err := time.Parse("2006-01-02", value)
	if err != nil {
		return time.Time{}, err
	}
	if end {
		date = date.Add(24*time.Hour - time.Nanosecond)
	}
	return date.UTC(), nil
}

func (a *App) renderOrganizationAuditExportPage(w http.ResponseWriter, r *http.Request, principal organizationAuditPrincipal, message, problem string, status int) {
	csrf := ""
	if principal.isAdmin {
		if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, principal.adminSess.CSRFHash) {
			csrf = cookie.Value
		}
	} else {
		var err error
		csrf, err = a.userFormCSRFToken(w, r)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
	}
	var body strings.Builder
	fmt.Fprintf(&body, `<section class="section-card"><h2>Export organization audit log</h2>%s`, message)
	if problem != "" {
		body.WriteString(`<p role="alert" class="alert alert-error">` + template.HTMLEscapeString(problem) + `</p>`)
	}
	fmt.Fprintf(&body, `<form method="post" action="/orgs/%s/security/audit/export"><input type="hidden" name="csrf_token" value="%s"><label for="audit-format">Format</label><select class="input" id="audit-format" name="format"><option value="json">JSON</option><option value="csv">CSV</option><option value="pdf">PDF</option></select><label for="audit-from">From</label><input class="input" id="audit-from" type="date" name="from"><label for="audit-to">To</label><input class="input" id="audit-to" type="date" name="to"><button class="btn btn-primary" type="submit">Create export</button></form></section>`, template.HTMLEscapeString(principal.org.Slug), template.HTMLEscapeString(csrf))
	a.userForm(w, r, userPageData{Title: principal.org.Name + " audit export", Body: template.HTML(body.String())}, status)
}
