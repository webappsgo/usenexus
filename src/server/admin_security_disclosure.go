package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type securityDisclosureAdminData struct {
	Base, CSRF, View, Policy string
	Thanks                   []securityThanksAdminRow
}

type securityThanksAdminRow struct {
	TrackingID, Credit, Handle, Severity, DisclosedOn string
	Visible                                           bool
}

var securityDisclosureAdminTemplate = template.Must(template.New("security-disclosure-admin").Parse(`<section class="section-card"><nav aria-label="Security disclosure administration"><a href="{{.Base}}/reports">Reports</a> · <a href="{{.Base}}/policy">Policy</a> · <a href="{{.Base}}/thanks">Acknowledgments</a></nav>{{if eq .View "policy"}}<h2>Edit disclosure policy</h2><p>Leave blank to use the built-in policy.</p><form method="post" action="{{.Base}}/policy"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="policy">Policy Markdown</label><textarea class="input" id="policy" name="policy" rows="24" maxlength="65536">{{.Policy}}</textarea><button class="btn btn-primary" type="submit">Save policy</button></form><form method="post" action="{{.Base}}/policy/reset"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Reset to default</button></form>{{else}}<h2>Researcher acknowledgments</h2>{{range .Thanks}}<form method="post" action="{{$.Base}}/thanks"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="tracking_id" value="{{.TrackingID}}"><p><strong>{{.TrackingID}}</strong> · {{.Severity}} · disclosed {{.DisclosedOn}}</p><label>Credit <input class="input" name="credit" value="{{.Credit}}" maxlength="120" required></label><label>Handle <input class="input" name="handle" value="{{.Handle}}" maxlength="120"></label><label><input type="checkbox" name="visible" value="true"{{if .Visible}} checked{{end}}> Show publicly</label><button class="btn btn-secondary" type="submit">Save acknowledgment</button></form>{{else}}<p>No acknowledgments have been added.</p>{{end}}{{end}}</section>`))

func (a *App) adminSecurityDisclosurePage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	base := "/server/" + a.configSnapshot().Server.AdminPath + "/security"
	view := strings.TrimPrefix(r.URL.Path, base+"/")
	if view != "policy" && view != "thanks" {
		http.NotFound(w, r)
		return
	}
	csrf := ""
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = cookie.Value
	}
	data := securityDisclosureAdminData{Base: base, CSRF: csrf, View: view}
	if r.Method == http.MethodPost {
		if parseLimitedForm(w, r, 65536+4096) != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "request verification failed", http.StatusForbidden)
			return
		}
		if view == "policy" {
			policy := r.FormValue("policy")
			if len(policy) > 65536 || !utf8.ValidString(policy) {
				http.Error(w, "policy must be valid UTF-8 and no larger than 65,536 bytes", http.StatusUnprocessableEntity)
				return
			}
			if err := a.saveSecurityPolicy(r.Context(), policy); err != nil {
				a.internalError(w, r, err)
				return
			}
			a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"setting": "web.security.policy", "bytes": len(policy)}, Result: "success"})
			http.Redirect(w, r, base+"/policy?status=Policy+saved", http.StatusSeeOther)
			return
		}
		id, credit, handle := strings.TrimSpace(r.FormValue("tracking_id")), strings.TrimSpace(r.FormValue("credit")), strings.TrimSpace(r.FormValue("handle"))
		if id == "" || credit == "" || len([]rune(credit)) > 120 || len([]rune(handle)) > 120 {
			http.Error(w, "invalid acknowledgment details", http.StatusBadRequest)
			return
		}
		if err := a.updateSecurityThanks(r.Context(), id, credit, handle, r.FormValue("visible") == "true" || r.FormValue("visible") == "on"); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "admin.security_thanks_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"tracking_id": id}, Result: "success"})
		http.Redirect(w, r, base+"/thanks?status=Acknowledgment+saved", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if view == "policy" {
		var err error
		data.Policy, err = a.storedSecurityPolicy(r.Context())
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if strings.TrimSpace(data.Policy) == "" {
			data.Policy, err = a.effectiveSecurityPolicy(r)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
		}
	} else {
		rows, err := a.loadSecurityThanksAdmin(r.Context())
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		data.Thanks = rows
	}
	var body strings.Builder
	if err := securityDisclosureAdminTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Security disclosure", Message: r.URL.Query().Get("status"), Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) adminSecurityPolicyResetPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if parseLimitedForm(w, r, 4096) != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "request verification failed", http.StatusForbidden)
		return
	}
	if err := a.saveSecurityPolicy(r.Context(), ""); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"setting": "web.security.policy", "bytes": 0}, Result: "success"})
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/security/policy?status=Policy+reset+to+default", http.StatusSeeOther)
}

func (a *App) adminSecurityPolicyAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	stored, err := a.storedSecurityPolicy(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	switch r.Method {
	case http.MethodGet:
		policy, err := a.effectiveSecurityPolicy(r)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"policy": policy, "is_default": strings.TrimSpace(stored) == ""}})
	case http.MethodPut:
		var request struct {
			Policy *string `json:"policy"`
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536+128))
		if err != nil || !utf8.Valid(body) {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid UTF-8 JSON policy object is required.")
			return
		}
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil || decoder.Decode(new(any)) != io.EOF || request.Policy == nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A JSON policy string is required.")
			return
		}
		if len(*request.Policy) > 65536 || !utf8.ValidString(*request.Policy) {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Policy must be valid UTF-8 and no larger than 65,536 bytes.")
			return
		}
		policy := *request.Policy
		if strings.TrimSpace(policy) == "" {
			policy = ""
		}
		if err := a.saveSecurityPolicy(r.Context(), policy); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"setting": "web.security.policy", "bytes": len(policy)}, Result: "success"})
		policy, err = a.effectiveSecurityPolicy(r)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"policy": policy, "is_default": strings.TrimSpace(*request.Policy) == ""}})
	case http.MethodDelete:
		if err := a.saveSecurityPolicy(r.Context(), ""); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"setting": "web.security.policy", "bytes": 0}, Result: "success"})
		policy, err := a.effectiveSecurityPolicy(r)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"policy": policy, "is_default": true}})
	default:
		w.Header().Set("Allow", "GET, PUT, DELETE")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET, PUT, or DELETE.")
	}
}

func (a *App) storedSecurityPolicy(ctx context.Context) (string, error) {
	if policy := a.configSnapshot().Web.Security.Policy; strings.TrimSpace(policy) != "" {
		return policy, nil
	}
	var policy string
	err := a.Store.Read(ctx, store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		err := db.QueryRowContext(ctx, `SELECT value FROM security_settings WHERE name = ?`, "policy").Scan(&policy)
		if err == sql.ErrNoRows {
			return nil
		}
		return err
	})
	return policy, err
}

func (a *App) effectiveSecurityPolicy(r *http.Request) (string, error) {
	stored, err := a.storedSecurityPolicy(r.Context())
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(stored) != "" {
		return stored, nil
	}
	sections, err := a.securityPolicySections(r)
	if err != nil {
		return "", err
	}
	var markdown strings.Builder
	for _, section := range sections {
		markdown.WriteString("## " + section.Title + "\n\n")
		if section.Text != "" {
			markdown.WriteString(section.Text)
		} else {
			for _, link := range section.Links {
				markdown.WriteString("[" + link.Text + "](" + link.URL + ")\n")
			}
		}
		markdown.WriteString("\n\n")
	}
	return strings.TrimSpace(markdown.String()), nil
}

func (a *App) saveSecurityPolicy(ctx context.Context, policy string) error {
	if strings.TrimSpace(a.ConfigPath) == "" {
		return errors.New("server configuration path is unavailable")
	}
	if len(policy) > 65536 || !utf8.ValidString(policy) {
		return errors.New("policy must be valid UTF-8 and no larger than 65,536 bytes")
	}
	settings := a.configSnapshot().Web
	settings.Security.Policy = policy
	if err := config.SaveWebSettings(a.ConfigPath, settings); err != nil {
		return err
	}
	a.updateConfig(func(cfg *appConfig) { cfg.Web.Security.Policy = policy })
	return a.Store.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_settings WHERE name = ?`, "policy").Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			_, err := tx.ExecContext(ctx, `UPDATE security_settings SET value = ?, updated_at = ? WHERE name = ?`, policy, time.Now().UTC(), "policy")
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO security_settings (name, value, updated_at) VALUES (?, ?, ?)`, "policy", policy, time.Now().UTC())
		return err
	})
}

func (a *App) loadSecurityThanksAdmin(ctx context.Context) ([]securityThanksAdminRow, error) {
	rowsOut := make([]securityThanksAdminRow, 0)
	err := a.Store.Read(ctx, store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		rows, err := db.QueryContext(ctx, `SELECT tracking_id, credit, COALESCE(handle, ''), severity, disclosed_on, visible FROM security_thanks ORDER BY disclosed_on DESC, tracking_id ASC`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var item securityThanksAdminRow
			var date time.Time
			if err := rows.Scan(&item.TrackingID, &item.Credit, &item.Handle, &item.Severity, &date, &item.Visible); err != nil {
				return err
			}
			item.DisclosedOn = date.UTC().Format("2006-01-02")
			rowsOut = append(rowsOut, item)
		}
		return rows.Err()
	})
	return rowsOut, err
}

func (a *App) updateSecurityThanks(ctx context.Context, trackingID, credit, handle string, visible bool) error {
	return a.Store.Write(ctx, store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		result, err := tx.ExecContext(ctx, `UPDATE security_thanks SET credit = ?, handle = ?, visible = ? WHERE tracking_id = ?`, credit, nullableString(handle != "", handle), visible, trackingID)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			return sql.ErrNoRows
		}
		return nil
	})
}
