package server

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) adminCompliancePage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	base := "/server/" + a.configSnapshot().Server.AdminPath + "/compliance"
	path := strings.TrimPrefix(r.URL.Path, base)
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 16384); err != nil || !a.validSessionCSRF(r, session) {
			a.writeAdminUserForm(w, r, userPageData{Title: "Compliance", Message: "The form expired or could not be read."}, http.StatusForbidden)
			return
		}
		switch {
		case path == "/standards":
			enabled := r.FormValue("enabled") == "true"
			if value := r.FormValue("enabled"); value != "true" && value != "false" {
				a.writeAdminUserForm(w, r, userPageData{Title: "Compliance", Message: "Choose a valid standard state."}, http.StatusUnprocessableEntity)
				return
			}
			standard := r.FormValue("standard")
			if err := config.SaveComplianceStandard(a.ConfigPath, standard, enabled); err != nil {
				a.writeAdminUserForm(w, r, userPageData{Title: "Compliance", Message: "The compliance standard could not be saved."}, http.StatusUnprocessableEntity)
				return
			}
			a.recordAudit(r, audit.Entry{Event: "admin.compliance_standard_updated", Category: "compliance", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "standard", "id": standard}, Result: "success"})
			http.Redirect(w, r, base+"?status=Compliance+standard+saved.", http.StatusSeeOther)
			return
		case path == "/report":
			payload := map[string]string{}
			if standard := strings.TrimSpace(r.FormValue("standard")); standard != "" {
				payload["standard"] = standard
			}
			response := httptest.NewRecorder()
			reportRequest := apiJSONRequest(r, payload)
			a.complianceReportAPI(response, reportRequest)
			if response.Code != http.StatusAccepted {
				a.writeAdminUserForm(w, r, userPageData{Title: "Compliance report", Message: "The report could not be queued."}, response.Code)
				return
			}
			http.Redirect(w, r, base+"?status=Compliance+report+queued.", http.StatusSeeOther)
			return
		case path == "/breaches":
			input := map[string]any{
				"occurred_at": r.FormValue("occurred_at"), "discovered_at": r.FormValue("discovered_at"),
				"severity": r.FormValue("severity"), "type": r.FormValue("type"),
				"summary": r.FormValue("summary"), "description": r.FormValue("description"),
				"detection_method": r.FormValue("detection_method"), "affected_data": splitAdminLines(r.FormValue("affected_data")),
			}
			if count, err := strconv.Atoi(r.FormValue("affected_count")); err == nil && count >= 0 {
				input["affected_count"] = count
			} else {
				a.writeAdminUserForm(w, r, userPageData{Title: "Report a breach", Message: "Affected count must be a nonnegative integer."}, http.StatusUnprocessableEntity)
				return
			}
			if containment := strings.TrimSpace(r.FormValue("containment")); containment != "" {
				input["containment"] = containment
			}
			response := httptest.NewRecorder()
			a.securityBreachesCollectionAPI(response, apiJSONRequest(r, input), clientAdminIdentity{admin: &admin})
			if response.Code != http.StatusCreated {
				a.writeAdminUserForm(w, r, userPageData{Title: "Report a breach", Message: "The breach report is invalid or could not be saved."}, response.Code)
				return
			}
			var result struct {
				Data struct {
					ID string `json:"id"`
				} `json:"data"`
			}
			if json.Unmarshal(response.Body.Bytes(), &result) != nil || result.Data.ID == "" {
				a.internalError(w, r, fmt.Errorf("created breach response is incomplete"))
				return
			}
			http.Redirect(w, r, base+"/breaches/"+result.Data.ID, http.StatusSeeOther)
			return
		case strings.HasPrefix(path, "/breaches/"):
			id := chi.URLParam(r, "breach_id")
			action := chi.URLParam(r, "action")
			if action == "" {
				segments := strings.Split(strings.Trim(path, "/"), "/")
				if len(segments) == 3 {
					action = segments[2]
				}
			}
			response := httptest.NewRecorder()
			if action != "" {
				a.securityBreachActionAPI(response, r, id, action, clientAdminIdentity{admin: &admin})
			} else {
				payload := map[string]any{"containment": r.FormValue("containment")}
				if status := strings.TrimSpace(r.FormValue("status")); status != "" {
					payload["status"] = status
				}
				a.updateSecurityBreachAPI(response, apiJSONRequest(r, payload), id, clientAdminIdentity{admin: &admin})
			}
			if response.Code < 200 || response.Code >= 300 {
				a.writeAdminUserForm(w, r, userPageData{Title: "Breach update", Message: "The breach action could not be completed."}, response.Code)
				return
			}
			http.Redirect(w, r, base+"/breaches/"+id, http.StatusSeeOther)
			return
		}
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if path == "/" || path == "" {
		a.renderComplianceDashboard(w, r, base)
		return
	}
	if path == "/breaches" {
		a.renderComplianceBreaches(w, r, base)
		return
	}
	if strings.HasPrefix(path, "/breaches/") {
		if strings.HasSuffix(path, "/report") {
			a.securityBreachReadAPI("report")(w, r)
			return
		}
		id := chi.URLParam(r, "breach_id")
		item, err := a.Store.SecurityBreachByID(r.Context(), id)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		a.renderComplianceBreach(w, r, base, item, strings.HasSuffix(path, "/investigate"))
		return
	}
	http.NotFound(w, r)
}

func (a *App) adminComplianceReportDownload(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.currentAdmin(r); !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	report, err := a.Store.ComplianceReportByID(r.Context(), chi.URLParam(r, "report_id"))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		a.internalError(w, r, err)
		return
	}
	if report.Status == "queued" {
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if !json.Valid([]byte(report.Snapshot)) {
		a.internalError(w, r, fmt.Errorf("stored compliance report is invalid"))
		return
	}
	filename := mime.FormatMediaType("attachment", map[string]string{"filename": "compliance-report-" + report.ID + ".json"})
	if filename == "" {
		a.internalError(w, r, errors.New("compliance report filename is invalid"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", filename)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(report.Snapshot))
}

func (a *App) renderComplianceDashboard(w http.ResponseWriter, r *http.Request, base string) {
	settings, err := config.ReadComplianceSettings(a.ConfigPath)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body strings.Builder
	fmt.Fprintf(&body, `<p><a href="%s/breaches">Manage breach reports</a></p><h2>Compliance report</h2><form method="post" action="%s/report"><input type="hidden" name="csrf_token" value="%s"><label>Standard <input name="standard"></label><button type="submit">Generate report</button></form><h2>Compliance standards</h2><ul>`, template.HTMLEscapeString(base), template.HTMLEscapeString(base), template.HTMLEscapeString(adminCSRFCookieValue(r)))
	csrf := adminCSRFCookieValue(r)
	for _, standard := range config.ComplianceStandards() {
		enabled := settings[standard]
		value, label := "true", "Enable"
		if enabled {
			value, label = "false", "Disable"
		}
		fmt.Fprintf(&body, `<li>%s: %t <form method="post" action="%s/standards"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="standard" value="%s"><input type="hidden" name="enabled" value="%s"><button type="submit">%s %s</button></form></li>`, template.HTMLEscapeString(standard), enabled, template.HTMLEscapeString(base), template.HTMLEscapeString(csrf), template.HTMLEscapeString(standard), value, label, template.HTMLEscapeString(standard))
	}
	body.WriteString(`</ul>`)
	a.writeAdminUserForm(w, r, userPageData{Title: "Compliance", Message: r.URL.Query().Get("status"), Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) renderComplianceBreaches(w http.ResponseWriter, r *http.Request, base string) {
	items, err := a.Store.ListSecurityBreaches(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body strings.Builder
	body.WriteString(`<div class="table-wrapper"><table class="data-table"><thead><tr><th>ID</th><th>Status</th><th>Severity</th><th>Affected count</th></tr></thead><tbody>`)
	for _, item := range items {
		fmt.Fprintf(&body, `<tr><td><a href="%s/breaches/%s">%s</a></td><td>%s</td><td>%s</td><td>%d</td></tr>`, template.HTMLEscapeString(base), template.HTMLEscapeString(item.ID), template.HTMLEscapeString(item.ID), template.HTMLEscapeString(item.Status), template.HTMLEscapeString(item.Severity), item.AffectedCount)
	}
	body.WriteString(`</tbody></table></div><h2>Report a new breach</h2>`)
	csrf := adminCSRFCookieValue(r)
	fmt.Fprintf(&body, `<form method="post" action="%s/breaches"><input type="hidden" name="csrf_token" value="%s"><label>Occurred at (RFC3339 UTC) <input name="occurred_at" placeholder="2026-12-02T12:00:00Z" required></label><label>Discovered at (RFC3339 UTC) <input name="discovered_at" placeholder="2026-12-02T13:00:00Z" required></label><label>Severity <select name="severity" required><option>critical</option><option>high</option><option>medium</option><option>low</option></select></label><label>Type <input name="type" required maxlength="128"></label><label>Summary <input name="summary" required maxlength="500"></label><label>Description <textarea name="description" required maxlength="4000"></textarea></label><label>Affected data categories, one per line <textarea name="affected_data" required></textarea></label><label>Affected count <input name="affected_count" type="number" min="0" required></label><label>Detection method <select name="detection_method"><option>automated</option><option>manual</option><option>external</option></select></label><label>Containment notes <textarea name="containment" maxlength="4000"></textarea></label><button type="submit">Report breach</button></form>`, template.HTMLEscapeString(base), template.HTMLEscapeString(csrf))
	a.writeAdminUserForm(w, r, userPageData{Title: "Compliance breaches", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) renderComplianceBreach(w http.ResponseWriter, r *http.Request, base string, item store.SecurityBreach, investigate bool) {
	var body strings.Builder
	fmt.Fprintf(&body, `<dl><dt>Status</dt><dd>%s</dd><dt>Severity</dt><dd>%s</dd><dt>Occurred</dt><dd>%s</dd><dt>Discovered</dt><dd>%s</dd><dt>Affected count</dt><dd>%d</dd><dt>Summary</dt><dd>%s</dd><dt>Description</dt><dd>%s</dd><dt>Containment</dt><dd>%s</dd></dl><h2>Timeline</h2><ol>`, template.HTMLEscapeString(item.Status), template.HTMLEscapeString(item.Severity), template.HTMLEscapeString(item.OccurredAt.Format("2006-01-02 15:04:05Z")), template.HTMLEscapeString(item.DiscoveredAt.Format("2006-01-02 15:04:05Z")), item.AffectedCount, template.HTMLEscapeString(item.Summary), template.HTMLEscapeString(item.Description), template.HTMLEscapeString(item.Containment))
	for _, event := range item.Timeline {
		fmt.Fprintf(&body, `<li>%s — %s</li>`, template.HTMLEscapeString(event.CreatedAt.Format("2006-01-02 15:04:05Z")), template.HTMLEscapeString(event.Description))
	}
	body.WriteString(`</ol>`)
	csrf := adminCSRFCookieValue(r)
	fmt.Fprintf(&body, `<form method="post" action="%s/breaches/%s"><input type="hidden" name="csrf_token" value="%s"><label>Next status <select name="status"><option value="">No status change</option><option>investigating</option><option>contained</option><option>notifying</option><option>remediated</option><option>resolved</option></select></label><label>Containment notes <textarea name="containment" maxlength="4000">%s</textarea></label><button type="submit">Save update</button></form>`, template.HTMLEscapeString(base), template.HTMLEscapeString(item.ID), template.HTMLEscapeString(csrf), template.HTMLEscapeString(item.Containment))
	for _, action := range []string{"investigate", "contain", "notify", "resolve"} {
		label := strings.ToUpper(action[:1]) + action[1:]
		fmt.Fprintf(&body, `<form method="post" action="%s/breaches/%s/%s"><input type="hidden" name="csrf_token" value="%s"><button type="submit">%s</button></form>`, template.HTMLEscapeString(base), template.HTMLEscapeString(item.ID), action, template.HTMLEscapeString(csrf), template.HTMLEscapeString(label))
	}
	if investigate {
		body.WriteString(`<h2>Investigation</h2><p>Use the lifecycle controls to record investigation findings and containment progress.</p>`)
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Breach " + item.ID, Body: template.HTML(body.String())}, http.StatusOK)
}

func apiJSONRequest(r *http.Request, payload any) *http.Request {
	encoded, _ := json.Marshal(payload)
	request := r.Clone(r.Context())
	request.Body = io.NopCloser(bytes.NewReader(encoded))
	request.Header.Set("Content-Type", "application/json")
	return request
}

func adminCSRFCookieValue(r *http.Request) string {
	cookie, err := r.Cookie("usenexus_csrf")
	if err != nil {
		return ""
	}
	return cookie.Value
}
