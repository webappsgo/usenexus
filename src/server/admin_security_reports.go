package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type securityAdminReport struct {
	TrackingID string
	Summary    string
	Severity   string
	Status     string
	Created    string
	Body       string
	Researcher string
	Email      string
	Comment    string
	Disclosure string
	CVEID      string
}

var securityAdminReportsTemplate = template.Must(template.New("security-admin-reports").Parse(`<section class="section-card"><nav aria-label="Security reports"><a href="{{.Base}}">All reports</a> · <a href="{{.Base}}?status=received">Received</a> · <a href="{{.Base}}?status=triaged">Triaged</a> · <a href="{{.Base}}?status=confirmed">Confirmed</a> · <a href="{{.Base}}?status=patching">Patching</a> · <a href="{{.Base}}?status=disclosed">Disclosed</a></nav>{{if .Detail}}<h2>{{.Report.TrackingID}} · {{.Report.Summary}}</h2><dl><dt>Severity</dt><dd>{{.Report.Severity}}</dd><dt>Status</dt><dd>{{.Report.Status}}</dd><dt>Created</dt><dd>{{.Report.Created}}</dd><dt>Researcher</dt><dd>{{.Report.Researcher}} ({{.Report.Email}})</dd></dl><h3>Report</h3><pre>{{.Report.Body}}</pre><form method="post" action="{{.Base}}/{{.Report.TrackingID}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label>Status <select name="status" required><option value="received"{{if eq .Report.Status "received"}} selected{{end}}>Received</option><option value="triaged"{{if eq .Report.Status "triaged"}} selected{{end}}>Triaged</option><option value="confirmed"{{if eq .Report.Status "confirmed"}} selected{{end}}>Confirmed</option><option value="patching"{{if eq .Report.Status "patching"}} selected{{end}}>Patching</option><option value="disclosed"{{if eq .Report.Status "disclosed"}} selected{{end}}>Disclosed</option><option value="wont_fix"{{if eq .Report.Status "wont_fix"}} selected{{end}}>Won't fix</option></select></label><label>Severity <select name="severity" required><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="informational">Informational</option></select></label><label>Researcher comment (status update only) <textarea name="researcher_comment" maxlength="2000">{{.Report.Comment}}</textarea></label><label>Expected disclosure date <input type="date" name="disclosure_date" value="{{.Report.Disclosure}}"></label><label>CVE ID <input class="input" name="cve_id" value="{{.Report.CVEID}}" pattern="CVE-[0-9]{4}-N[0-9]{4,}" maxlength="32"></label><button class="btn btn-primary" type="submit">Save report update</button></form>{{else}}<h2>Security reports</h2><form method="get" action="{{.Base}}"><label>Filter status <select name="status"><option value="">All</option>{{range .Statuses}}<option value="{{.}}"{{if eq $.Filter .}} selected{{end}}>{{.}}</option>{{end}}</select></label><button class="btn btn-secondary" type="submit">Filter</button></form><div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">Tracking ID</th><th scope="col">Summary</th><th scope="col">Severity</th><th scope="col">Status</th><th scope="col">Received</th></tr></thead><tbody>{{range .Reports}}<tr><td><a href="{{$.Base}}/{{.TrackingID}}">{{.TrackingID}}</a></td><td>{{.Summary}}</td><td>{{.Severity}}</td><td>{{.Status}}</td><td>{{.Created}}</td></tr>{{else}}<tr><td colspan="5">No reports found.</td></tr>{{end}}</tbody></table></div>{{end}}</section>`))

type securityAdminReportsPageData struct {
	Base, CSRF, Filter string
	Detail             bool
	Report             securityAdminReport
	Reports            []securityAdminReport
	Statuses           []string
}

func (a *App) adminSecurityReportsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	base := "/server/" + a.configSnapshot().Server.AdminPath + "/security/reports"
	trackingID := chi.URLParam(r, "tracking_id")
	if r.Method == http.MethodPost {
		if trackingID == "" || parseLimitedForm(w, r, 16<<10) != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "request verification failed", http.StatusForbidden)
			return
		}
		if err := a.updateSecurityAdminReport(r, trackingID, admin.Username); err != nil {
			http.Error(w, "report update could not be saved", http.StatusUnprocessableEntity)
			return
		}
		http.Redirect(w, r, base+"/"+trackingID, http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	csrf := ""
	csrf = a.adminCSRFCookie(w, r, session)
	data := securityAdminReportsPageData{Base: base, CSRF: csrf, Filter: r.URL.Query().Get("status"), Statuses: []string{"received", "triaged", "confirmed", "patching", "disclosed", "wont_fix"}}
	if trackingID != "" {
		report, err := a.loadSecurityAdminReport(r, trackingID)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		data.Detail, data.Report = true, report
		a.recordAudit(r, audit.Entry{Event: "security.report_viewed", Category: "security", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"tracking_id": trackingID}, Result: "success"})
	} else {
		reports, err := a.listSecurityAdminReports(r, data.Filter, 500, 0)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		data.Reports = reports
	}
	var body strings.Builder
	if err := securityAdminReportsTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Security reports", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) adminSecurityReportsAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		trackingID := chi.URLParam(r, "tracking_id")
		if trackingID != "" {
			report, err := a.loadSecurityAdminReport(r, trackingID)
			if err != nil {
				writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Security report was not found.")
				return
			}
			a.recordAudit(r, audit.Entry{Event: "security.report_viewed", Category: "security", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"tracking_id": trackingID}, Result: "success"})
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": securityAdminReportAPIData(report, true)})
			return
		}
		status := r.URL.Query().Get("status")
		if status != "" && securityStatusRank(status) < 0 {
			writeAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", "status is invalid.")
			return
		}
		limit, offset := 50, 0
		var err error
		if raw := r.URL.Query().Get("limit"); raw != "" {
			limit, err = strconv.Atoi(raw)
			if err != nil || limit < 1 || limit > 100 {
				writeAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", "limit must be between 1 and 100.")
				return
			}
		}
		if raw := r.URL.Query().Get("offset"); raw != "" {
			offset, err = strconv.Atoi(raw)
			if err != nil || offset < 0 || offset > 1000000 {
				writeAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", "offset must be between 0 and 1000000.")
				return
			}
		}
		reports, err := a.listSecurityAdminReports(r, status, limit, offset)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		data := make([]map[string]any, 0, len(reports))
		for _, report := range reports {
			data = append(data, securityAdminReportAPIData(report, false))
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data, "pagination": map[string]int{"limit": limit, "offset": offset}})
	case http.MethodPatch:
		if token.Scope == "read" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
			return
		}
		trackingID := chi.URLParam(r, "tracking_id")
		if trackingID == "" {
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "PATCH requires one report tracking ID.")
			return
		}
		var update securityAdminReportUpdate
		if err := decodeAdminJSON(w, r, 1<<20, &update); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid report update object is required.")
			return
		}
		if err := a.updateSecurityAdminReportFields(r, trackingID, admin.Username, update); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"tracking_id": trackingID, "status": update.Status}})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH for security reports.")
	}
}

func securityAdminReportAPIData(report securityAdminReport, includeBody bool) map[string]any {
	data := map[string]any{
		"tracking_id":        report.TrackingID,
		"summary":            report.Summary,
		"severity":           report.Severity,
		"status":             report.Status,
		"created_at":         report.Created,
		"researcher_comment": report.Comment,
		"disclosure_date":    report.Disclosure,
		"cve_id":             report.CVEID,
	}
	if includeBody {
		data["body"] = report.Body
	}
	return data
}

func (a *App) listSecurityAdminReports(r *http.Request, status string, limit, offset int) ([]securityAdminReport, error) {
	var reports []securityAdminReport
	err := a.Store.Read(r.Context(), store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		query := `SELECT tracking_id, severity, status, body_enc, body_alg, created_at FROM security_reports`
		args := []any{}
		if status != "" {
			query += ` WHERE status = ?`
			args = append(args, status)
		}
		query += ` ORDER BY created_at DESC LIMIT ? OFFSET ?`
		args = append(args, limit, offset)
		rows, err := db.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var item securityAdminReport
			var encrypted []byte
			var algorithm string
			var created time.Time
			if err := rows.Scan(&item.TrackingID, &item.Severity, &item.Status, &encrypted, &algorithm, &created); err != nil {
				return err
			}
			plain, err := a.decryptSecurityReportBody(algorithm, encrypted)
			if err != nil {
				return err
			}
			var input securityReportSubmission
			if err := json.Unmarshal(plain, &input); err != nil {
				return err
			}
			item.Summary, item.Created = input.Summary, created.UTC().Format(time.RFC3339)
			reports = append(reports, item)
		}
		return rows.Err()
	})
	return reports, err
}

func (a *App) loadSecurityAdminReport(r *http.Request, trackingID string) (securityAdminReport, error) {
	var item securityAdminReport
	err := func() error {
		securityPGPKeyMu.Lock()
		defer securityPGPKeyMu.Unlock()
		return a.Store.Read(r.Context(), store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
			var bodyCipher, contactCipher []byte
			var algorithm string
			var created time.Time
			var comment string
			var disclosure sql.NullTime
			var cveID sql.NullString
			err := db.QueryRowContext(ctx, `SELECT severity, status, body_enc, body_alg, contact_enc, created_at, researcher_comment, disclosure_date, cve_id FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&item.Severity, &item.Status, &bodyCipher, &algorithm, &contactCipher, &created, &comment, &disclosure, &cveID)
			if err != nil {
				return err
			}
			body, err := a.decryptSecurityReportBodyLocked(algorithm, bodyCipher)
			if err != nil {
				return err
			}
			var input securityReportSubmission
			if err := json.Unmarshal(body, &input); err != nil {
				return err
			}
			key, err := decodeEncryptionKey(a.configSnapshot().Server.Security.EncryptionKey)
			if err != nil {
				return fmt.Errorf("security report key unavailable: %w", err)
			}
			defer clear(key)
			contact, err := service.DecryptSecret(key, contactCipher)
			if err != nil {
				previous, previousErr := a.previousEncryptionKey(ctx, key)
				if previousErr != nil {
					return errors.New("security report contact cannot be decrypted with the current or previous encryption key")
				}
				defer clear(previous)
				contact, err = service.DecryptSecret(previous, contactCipher)
				if err != nil {
					return errors.New("security report contact cannot be decrypted with the current or previous encryption key")
				}
			}
			defer clear(contact)
			var researcher securityReportContact
			if err := json.Unmarshal(contact, &researcher); err != nil {
				return err
			}
			item.TrackingID, item.Summary, item.Created, item.Body = trackingID, input.Summary, created.UTC().Format(time.RFC3339), string(body)
			item.Researcher, item.Email, item.Comment = researcher.Name, researcher.Email, comment
			if cveID.Valid {
				item.CVEID = cveID.String
			}
			if disclosure.Valid {
				item.Disclosure = disclosure.Time.UTC().Format("2006-01-02")
			}
			return nil
		})
	}()
	return item, err
}

func securityStatusRank(status string) int {
	switch status {
	case "received":
		return 0
	case "triaged":
		return 1
	case "confirmed":
		return 2
	case "patching":
		return 3
	case "disclosed":
		return 4
	case "wont_fix":
		return 5
	default:
		return -1
	}
}

func (a *App) updateSecurityAdminReport(r *http.Request, trackingID, username string) error {
	return a.updateSecurityAdminReportFields(r, trackingID, username, securityAdminReportUpdate{
		Status: r.FormValue("status"), Severity: r.FormValue("severity"),
		ResearcherComment: r.FormValue("researcher_comment"), DisclosureDate: r.FormValue("disclosure_date"), CVEID: r.FormValue("cve_id"),
	})
}

type securityAdminReportUpdate struct {
	Status            string `json:"status"`
	Severity          string `json:"severity"`
	ResearcherComment string `json:"researcher_comment"`
	DisclosureDate    string `json:"disclosure_date"`
	CVEID             string `json:"cve_id"`
}

var securityCVEPattern = regexp.MustCompile(`^CVE-[0-9]{4}-N[0-9]{4,}$`)

func (a *App) updateSecurityAdminReportFields(r *http.Request, trackingID, username string, update securityAdminReportUpdate) error {
	status, severity := strings.TrimSpace(update.Status), strings.TrimSpace(update.Severity)
	comment, disclosure := strings.TrimSpace(update.ResearcherComment), strings.TrimSpace(update.DisclosureDate)
	cveID := strings.ToUpper(strings.TrimSpace(update.CVEID))
	if len([]rune(comment)) > 2000 || securityStatusRank(status) < 0 {
		return fmt.Errorf("invalid status or comment")
	}
	switch severity {
	case "critical", "high", "medium", "low", "informational":
	default:
		return fmt.Errorf("invalid severity")
	}
	if cveID != "" && !securityCVEPattern.MatchString(cveID) {
		return fmt.Errorf("invalid CVE identifier")
	}
	var disclosureValue any
	if disclosure != "" {
		parsed, err := time.Parse("2006-01-02", disclosure)
		if err != nil {
			return err
		}
		disclosureValue = parsed.UTC().Format("2006-01-02")
	}
	var oldStatus string
	var oldCVEID sql.NullString
	err := a.Store.Write(r.Context(), store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		var creditPref string
		var creditName sql.NullString
		var oldSeverity string
		if err := tx.QueryRowContext(ctx, `SELECT status, severity, credit_pref, credit_name, cve_id FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&oldStatus, &oldSeverity, &creditPref, &creditName, &oldCVEID); err != nil {
			return err
		}
		if status != "wont_fix" && status != oldStatus && securityStatusRank(status) < securityStatusRank(oldStatus) {
			return fmt.Errorf("status cannot move backwards")
		}
		closedAt := any(nil)
		if status == "disclosed" || status == "wont_fix" {
			closedAt = time.Now().UTC()
		}
		if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET status = ?, severity = ?, researcher_comment = ?, disclosure_date = ?, cve_id = ?, updated_at = ?, closed_at = COALESCE(closed_at, ?) WHERE tracking_id = ?`, status, severity, comment, disclosureValue, nullableString(cveID != "", cveID), time.Now().UTC(), closedAt, trackingID); err != nil {
			return err
		}
		if status == "disclosed" && creditPref != "no" {
			credit := ""
			if creditPref == "anon" {
				var count int
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_thanks WHERE credit LIKE ?`, "Anonymous Researcher #%").Scan(&count); err != nil {
					return err
				}
				credit = fmt.Sprintf("Anonymous Researcher #%d", count+1)
			} else if creditName.Valid {
				credit = creditName.String
			}
			if credit != "" {
				_, err := tx.ExecContext(ctx, `INSERT INTO security_thanks (tracking_id, credit, handle, visible, severity, disclosed_on) SELECT ?, ?, ?, ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM security_thanks WHERE tracking_id = ?)`, trackingID, credit, nullableString(creditPref == "handle", credit), true, severity, time.Now().UTC().Format("2006-01-02"), trackingID)
				if err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	a.recordAudit(r, audit.Entry{Event: "security.report_updated", Category: "security", Severity: "info", Actor: audit.Actor{Type: "admin", ID: username}, Target: map[string]any{"tracking_id": trackingID, "old_status": oldStatus, "new_status": status}, Result: "success"})
	if a.Logger != nil {
		a.Logger.Info("security.report_updated", "tracking_id", trackingID, "old_status", oldStatus, "new_status", status)
	}
	cveChanged := cveID != "" && ((!oldCVEID.Valid) || oldCVEID.String != cveID)
	statusChanged := status != oldStatus
	if (cveChanged || statusChanged) && a.emailConfigured() {
		if err := a.notifySecurityStatusChange(r, trackingID, status, cveID, cveChanged); err != nil && a.Logger != nil {
			a.Logger.Warn("send security report status notice", "tracking_id", trackingID, "error", err)
		}
	}
	return nil
}

func nullableString(ok bool, value string) any {
	if ok {
		return value
	}
	return nil
}

func (a *App) notifySecurityStatusChange(r *http.Request, trackingID, status, cveID string, cveChanged bool) error {
	if !a.emailConfigured() {
		return nil
	}
	contact, err := func() (securityReportContact, error) {
		securityPGPKeyMu.Lock()
		defer securityPGPKeyMu.Unlock()
		var result securityReportContact
		key, err := decodeEncryptionKey(a.configSnapshot().Server.Security.EncryptionKey)
		if err != nil {
			return result, fmt.Errorf("security report key unavailable: %w", err)
		}
		defer clear(key)
		var ciphertext []byte
		if err := a.Store.Read(r.Context(), store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
			return db.QueryRowContext(ctx, `SELECT contact_enc FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&ciphertext)
		}); err != nil {
			return result, err
		}
		if len(ciphertext) == 0 {
			return result, nil
		}
		plain, err := service.DecryptSecret(key, ciphertext)
		if err != nil {
			previous, previousErr := a.previousEncryptionKey(r.Context(), key)
			if previousErr != nil {
				return result, errors.New("security report contact cannot be decrypted with the current or previous encryption key")
			}
			defer clear(previous)
			plain, err = service.DecryptSecret(previous, ciphertext)
			if err != nil {
				return result, errors.New("security report contact cannot be decrypted with the current or previous encryption key")
			}
		}
		defer clear(plain)
		if err := json.Unmarshal(plain, &result); err != nil {
			return securityReportContact{}, err
		}
		return result, nil
	}()
	if err != nil {
		return err
	}
	if contact.Email == "" {
		return nil
	}
	text := "The status of your security report " + trackingID + " is now " + status + "."
	subject := "Security report status updated"
	if cveChanged {
		subject = "CVE assigned to security report"
		if cveID != "" {
			text += " CVE: " + cveID + "."
		}
	}
	return a.sendEmail(r.Context(), service.EmailMessage{To: contact.Email, Subject: subject, Text: text})
}
