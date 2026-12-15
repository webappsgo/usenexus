package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type ipBlocksPageData struct {
	Blocks     []store.IPBlock
	History    []store.IPBlock
	Settings   config.IPBlockConfig
	CSRF       string
	Action     string
	BulkAction string
	Allowlist  string
	Message    string
}

var ipBlocksPageTemplate = template.Must(template.New("ip-blocks").Funcs(template.FuncMap{"blockPath": func(value string) string { return strings.ReplaceAll(value, "/", "_") }}).Parse(`
<section><h2>Firewall</h2>{{if .Message}}<p role="status">{{.Message}}</p>{{end}}
<h2>IP block settings</h2><form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="save_settings"><label>IP blocking <select name="enabled"><option value="true"{{if .Settings.Enabled}} selected{{end}}>On</option><option value="false"{{if not .Settings.Enabled}} selected{{end}}>Off</option></select></label><label>Escalation <select name="escalation"><option value="true"{{if .Settings.Escalation}} selected{{end}}>On</option><option value="false"{{if not .Settings.Escalation}} selected{{end}}>Off</option></select></label><label>First block duration <input name="first_duration" value="{{.Settings.FirstDuration}}" required></label><label>Maximum block duration <input name="max_duration" value="{{.Settings.MaxDuration}}" required></label><button type="submit">Save IP block settings</button></form>
<h2>Add block</h2><form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="add"><label>IP or CIDR <input name="ip" required></label><label>Type <select name="type"><option value="temporary">Temporary (1 hour)</option><option value="extended">Extended (24 hours)</option><option value="permanent">Permanent</option></select></label><label>Reason <input name="reason" required></label><button type="submit">Block</button></form>
<h2>Active blocks</h2><form method="post" action="{{.BulkAction}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="unblock"><div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">Select</th><th scope="col">IP/CIDR</th><th scope="col">Type</th><th scope="col">Reason</th><th scope="col">Blocked at</th><th scope="col">Expires</th><th scope="col">Offenses</th><th scope="col">Action</th></tr></thead><tbody>{{range .Blocks}}<tr><td><input type="checkbox" name="ip" value="{{.IP}}" aria-label="Select {{.IP}}"></td><td><a href="{{$.Action}}/{{blockPath .IP}}">{{.IP}}</a></td><td>{{.Type}}</td><td>{{.Reason}}</td><td>{{.BlockedAt}}</td><td>{{if .ExpiresAt}}{{.ExpiresAt}}{{else}}Never{{end}}</td><td>{{.OffenseCount}}</td><td><button type="submit" name="ip" value="{{.IP}}" formaction="{{$.Action}}/{{blockPath .IP}}/delete" formmethod="post">Unblock selected entry</button></td></tr>{{else}}<tr><td colspan="8">No active blocks.</td></tr>{{end}}</tbody></table></div><button type="submit">Unblock selected</button></form>
<h2>Block history</h2><ul>{{range .History}}<li>{{.IP}} · {{.Reason}} · {{.BlockedAt}}</li>{{else}}<li>No expired blocks.</li>{{end}}</ul><form method="post" action="{{.Action}}/expired/delete"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button type="submit">Purge expired blocks</button></form><p><a href="{{.Action}}/export">Export active blocks (CSV)</a></p><p><a href="{{.Allowlist}}">Manage trusted IP allowlist</a></p></section>`))

func (a *App) adminIPBlocksPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	message := r.URL.Query().Get("status")
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "request verification failed", http.StatusForbidden)
			return
		}
		switch r.FormValue("action") {
		case "save_settings":
			settings := config.IPBlockConfig{Enabled: r.FormValue("enabled") == "true", Escalation: r.FormValue("escalation") == "true", FirstDuration: strings.TrimSpace(r.FormValue("first_duration")), MaxDuration: strings.TrimSpace(r.FormValue("max_duration"))}
			if err := config.ValidateIPBlockSettings(settings); err != nil {
				a.renderIPBlocksPage(w, r, err.Error(), http.StatusUnprocessableEntity)
				return
			}
			if err := config.SaveIPBlockSettings(a.ConfigPath, settings); err != nil {
				a.internalError(w, r, err)
				return
			}
			a.updateConfig(func(cfg *appConfig) { cfg.Server.Security.IPBlock = settings })
			message = "IP block settings saved."
		case "add":
			block, err := newManualIPBlock(r.FormValue("ip"), store.BlockType(r.FormValue("type")), r.FormValue("reason"), admin.ID, time.Now())
			if err != nil {
				a.renderIPBlocksPage(w, r, "Enter a valid IP or CIDR and block type.", http.StatusUnprocessableEntity)
				return
			}
			if err := a.Store.SaveIPBlock(r.Context(), block); err != nil {
				a.internalError(w, r, err)
				return
			}
			a.recordAudit(r, audit.Entry{Event: "security.ip_blocked", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"ip": block.IP}, Details: map[string]any{"reason": block.Reason, "type": block.Type, "auto": false}, Result: "success"})
			message = "IP block added."
		case "remove", "bulk_remove":
			keys := append([]string(nil), r.Form["ips"]...)
			if single := r.FormValue("single_ip"); single != "" {
				keys = []string{single}
			}
			if r.FormValue("action") == "remove" {
				keys = append(keys, r.FormValue("ip"))
			}
			if len(keys) == 0 {
				a.renderIPBlocksPage(w, r, "Select at least one IP block.", http.StatusUnprocessableEntity)
				return
			}
			for _, value := range keys {
				key, err := canonicalBlockKey(value)
				if err != nil {
					http.Error(w, "invalid IP block", http.StatusBadRequest)
					return
				}
				removed, err := a.Store.DeleteIPBlock(r.Context(), key)
				if err != nil {
					a.internalError(w, r, err)
					return
				}
				if removed {
					a.recordAudit(r, audit.Entry{Event: "security.ip_unblocked", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"ip": key}, Result: "success"})
				}
			}
			message = "Selected IP blocks removed."
		default:
			http.Error(w, "unsupported firewall action", http.StatusBadRequest)
			return
		}
	}
	a.renderIPBlocksPage(w, r, message, http.StatusOK)
}

func (a *App) renderIPBlocksPage(w http.ResponseWriter, r *http.Request, message string, status int) {
	allBlocks, err := a.Store.ListIPBlocks(r.Context(), true)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	blocks, history := make([]store.IPBlock, 0, len(allBlocks)), make([]store.IPBlock, 0)
	now := time.Now().UTC()
	for _, block := range allBlocks {
		if block.ReleasedAt == nil && (block.ExpiresAt == nil || block.ExpiresAt.After(now)) {
			blocks = append(blocks, block)
		} else {
			history = append(history, block)
		}
	}
	csrf := ""
	if session, _, ok := a.currentAdmin(r); ok {
		if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
			csrf = cookie.Value
		}
	}
	var body strings.Builder
	base := "/server/" + a.configSnapshot().Server.AdminPath + "/security/blocked-ips"
	data := ipBlocksPageData{Blocks: blocks, History: history, Settings: a.configSnapshot().Server.Security.IPBlock, CSRF: csrf, Action: base, BulkAction: base + "/bulk", Allowlist: "/server/" + a.configSnapshot().Server.AdminPath + "/security/allowlist", Message: message}
	if err := ipBlocksPageTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Firewall", Body: template.HTML(body.String())}, status)
}

func (a *App) adminIPBlocksAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	base := "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath + "/security/blocked-ips"
	if r.URL.Path == base {
		switch r.Method {
		case http.MethodGet:
			blocks, err := a.Store.ListIPBlocks(r.Context(), false)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": blocks})
		case http.MethodPost:
			var request struct {
				IP       string `json:"ip"`
				Reason   string `json:"reason"`
				Duration string `json:"duration"`
			}
			if err := decodeAdminSecurityJSON(w, r, &request); err != nil {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid block request.")
				return
			}
			kind := store.BlockTypePermanent
			if request.Duration != "" {
				kind = store.BlockTypeTemporary
			}
			reason := strings.TrimSpace(request.Reason)
			if reason == "" {
				reason = "manual"
			}
			now := time.Now().UTC()
			block, err := newManualIPBlock(request.IP, kind, reason, admin.ID, now)
			if err != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "A valid IP/CIDR and reason are required.")
				return
			}
			if request.Duration != "" {
				duration, valid := parseBlockExtension(request.Duration)
				if !valid {
					writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Block duration must be between 1m and 365d.")
					return
				}
				expires := block.BlockedAt.Add(duration)
				block.ExpiresAt = &expires
			}
			existing, lookupErr := a.Store.GetIPBlock(r.Context(), block.IP)
			if lookupErr != nil && !errors.Is(lookupErr, sql.ErrNoRows) {
				a.internalError(w, r, lookupErr)
				return
			}
			if lookupErr == nil && existing.ReleasedAt == nil && (existing.ExpiresAt == nil || existing.ExpiresAt.After(now)) {
				writeAPIError(w, http.StatusConflict, "CONFLICT", "An active block already exists for this address.")
				return
			}
			if err := a.Store.SaveIPBlock(r.Context(), block); err != nil {
				a.internalError(w, r, err)
				return
			}
			a.recordAudit(r, audit.Entry{Event: "security.ip_blocked", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"ip": block.IP}, Details: map[string]any{"reason": block.Reason, "type": block.Type, "auto": false}, Result: "success"})
			writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": block})
		default:
			w.Header().Set("Allow", "GET, POST")
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		}
		return
	}
	if strings.TrimSuffix(r.URL.Path, "/") == base+"/expired" {
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", "DELETE")
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use DELETE to purge expired blocks.")
			return
		}
		count, err := a.Store.PurgeExpiredIPBlocks(r.Context())
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "purged": count})
		return
	}
	if r.URL.Path == base+"/export" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET to export IP blocks.")
			return
		}
		blocks, err := a.Store.ListIPBlocks(r.Context(), false)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		format := r.URL.Query().Get("format")
		if format == "" || format == "csv" {
			var output bytes.Buffer
			writer := csv.NewWriter(&output)
			_ = writer.Write([]string{"ip", "cidr", "type", "reason", "blocked_at", "expires_at", "offense_count", "auto_blocked", "blocked_by"})
			for _, block := range blocks {
				expires := ""
				if block.ExpiresAt != nil {
					expires = block.ExpiresAt.UTC().Format(time.RFC3339)
				}
				_ = writer.Write([]string{block.IP, block.CIDR, string(block.Type), block.Reason, block.BlockedAt.UTC().Format(time.RFC3339), expires, fmt.Sprint(block.OffenseCount), fmt.Sprint(block.AutoBlocked), block.BlockedBy})
			}
			writer.Flush()
			if err := writer.Error(); err != nil {
				a.internalError(w, r, err)
				return
			}
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="blocked-ips.csv"`)
			_, _ = w.Write(output.Bytes())
			return
		}
		if format != "json" {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Format must be csv or json.")
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="blocked-ips.json"`)
		writeJSON(w, http.StatusOK, blocks)
		return
	}
	if r.URL.Path == base+"/bulk" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use POST to update IP blocks in bulk.")
			return
		}
		var request struct {
			Action string   `json:"action"`
			IPs    []string `json:"ips"`
		}
		if err := decodeAdminSecurityJSON(w, r, &request); err != nil || request.Action != "unblock" || len(request.IPs) < 1 || len(request.IPs) > 500 {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Action must be unblock and ips must contain 1 to 500 addresses or CIDRs.")
			return
		}
		var unblocked int
		notFound := make([]string, 0)
		for _, value := range request.IPs {
			key, err := canonicalBlockKey(value)
			if err != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Every entry must be a valid address or CIDR.")
				return
			}
			removed, err := a.Store.DeleteIPBlock(r.Context(), key)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			if !removed {
				notFound = append(notFound, value)
				continue
			}
			unblocked++
			a.recordAudit(r, audit.Entry{Event: "security.ip_unblocked", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"ip": key}, Result: "success"})
		}
		writeJSON(w, http.StatusOK, map[string]any{"unblocked": unblocked, "not_found": notFound})
		return
	}
	if !strings.HasPrefix(r.URL.Path, base+"/") {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "IP block not found.")
		return
	}
	encoded := strings.TrimPrefix(r.URL.Path, base+"/")
	decoded, err := url.PathUnescape(encoded)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_IP", "A valid IP or CIDR key is required.")
		return
	}
	key, err := canonicalBlockKey(strings.ReplaceAll(decoded, "_", "/"))
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_IP", "A valid IP or CIDR key is required.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		block, err := a.Store.GetIPBlock(r.Context(), key)
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "IP block not found.")
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": block})
	case http.MethodDelete:
		removed, err := a.Store.DeleteIPBlock(r.Context(), key)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if !removed {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "IP block not found.")
			return
		}
		a.recordAudit(r, audit.Entry{Event: "security.ip_unblocked", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"ip": key}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ip": key})
	case http.MethodPatch:
		var request map[string]json.RawMessage
		if err := decodeAdminSecurityJSON(w, r, &request); err != nil || len(request) != 1 {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Provide exactly one of extend or permanent.")
			return
		}
		block, err := a.Store.GetIPBlock(r.Context(), key)
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "IP block not found.")
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		var newExpiry string
		if raw, ok := request["extend"]; ok {
			var value string
			if json.Unmarshal(raw, &value) != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Extend must be a duration from 1m through 365d.")
				return
			}
			duration, ok := parseBlockExtension(value)
			if !ok {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Extend must be a duration from 1m through 365d.")
				return
			}
			baseTime := time.Now().UTC()
			if block.ExpiresAt != nil && block.ExpiresAt.After(baseTime) {
				baseTime = *block.ExpiresAt
			}
			expires := baseTime.Add(duration)
			block.ExpiresAt, block.Type = &expires, store.BlockTypeExtended
			newExpiry = expires.Format(time.RFC3339)
		} else if raw, ok := request["permanent"]; ok {
			var permanent bool
			if json.Unmarshal(raw, &permanent) != nil || !permanent {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Permanent must be true.")
				return
			}
			block.ExpiresAt, block.Type, newExpiry = nil, store.BlockTypePermanent, "never"
		} else {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Provide exactly one of extend or permanent.")
			return
		}
		if err := a.Store.SaveIPBlock(r.Context(), block); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "security.ip_block_extended", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"ip": key}, Details: map[string]any{"new_expiry": newExpiry}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": block})
	default:
		w.Header().Set("Allow", "GET, DELETE, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func (a *App) adminIPBlockExportPage(w http.ResponseWriter, r *http.Request) {
	request := r.Clone(r.Context())
	request.URL = new(url.URL)
	*request.URL = *r.URL
	request.URL.Path = "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath + "/security/blocked-ips/export"
	response := httptest.NewRecorder()
	a.adminIPBlocksAPI(response, request)
	for name, values := range response.Header() {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(response.Code)
	_, _ = w.Write(response.Body.Bytes())
}

func (a *App) adminIPBlockDetailPage(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.currentAdmin(r); !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	key, err := canonicalBlockKey(strings.ReplaceAll(chi.URLParam(r, "ip"), "_", "/"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	block, err := a.Store.GetIPBlock(r.Context(), key)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	csrf := adminCSRFCookieValue(r)
	base := "/server/" + a.configSnapshot().Server.AdminPath + "/security/blocked-ips/" + strings.ReplaceAll(key, "/", "_")
	var body strings.Builder
	fmt.Fprintf(&body, `<dl><dt>IP or CIDR</dt><dd>%s</dd><dt>Type</dt><dd>%s</dd><dt>Reason</dt><dd>%s</dd><dt>Blocked</dt><dd>%s</dd><dt>Expires</dt><dd>%s</dd><dt>Offense count</dt><dd>%d</dd><dt>Auto blocked</dt><dd>%t</dd><dt>Blocked by</dt><dd>%s</dd></dl><p><a href="/server/%s/logs/audit?q=%s">Related audit events</a></p>`, template.HTMLEscapeString(block.IP), template.HTMLEscapeString(string(block.Type)), template.HTMLEscapeString(block.Reason), template.HTMLEscapeString(block.BlockedAt.UTC().Format(time.RFC3339)), blockExpiry(block.ExpiresAt), block.OffenseCount, block.AutoBlocked, template.HTMLEscapeString(block.BlockedBy), template.HTMLEscapeString(a.configSnapshot().Server.AdminPath), url.QueryEscape(key))
	fmt.Fprintf(&body, `<form method="post" action="%s/delete"><input type="hidden" name="csrf_token" value="%s"><button type="submit">Unblock</button></form><form method="post" action="%s/extend"><input type="hidden" name="csrf_token" value="%s"><label>Extend by <input name="duration" value="24h" required></label><button type="submit">Extend block</button></form><form method="post" action="%s/permanent"><input type="hidden" name="csrf_token" value="%s"><button type="submit">Make permanent</button></form>`, template.HTMLEscapeString(base), template.HTMLEscapeString(csrf), template.HTMLEscapeString(base), template.HTMLEscapeString(csrf), template.HTMLEscapeString(base), template.HTMLEscapeString(csrf))
	a.writeAdminUserForm(w, r, userPageData{Title: "Blocked IP details", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) adminIPBlockDetailActionPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if err := parseLimitedForm(w, r, 4096); err != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "request verification failed", http.StatusForbidden)
		return
	}
	key, err := canonicalBlockKey(strings.ReplaceAll(chi.URLParam(r, "ip"), "_", "/"))
	if err != nil {
		http.Error(w, "invalid IP block", http.StatusBadRequest)
		return
	}
	action := strings.TrimSuffix(r.URL.Path, "/")
	switch {
	case strings.HasSuffix(action, "/delete"):
		removed, err := a.Store.DeleteIPBlock(r.Context(), key)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if !removed {
			http.NotFound(w, r)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "security.ip_unblocked", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"ip": key}, Result: "success"})
	case strings.HasSuffix(action, "/extend"), strings.HasSuffix(action, "/permanent"):
		block, err := a.Store.GetIPBlock(r.Context(), key)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		newExpiry := "never"
		if strings.HasSuffix(action, "/extend") {
			duration, valid := parseBlockExtension(r.FormValue("duration"))
			if !valid {
				http.Error(w, "duration must be between 1m and 365d", http.StatusUnprocessableEntity)
				return
			}
			base := time.Now().UTC()
			if block.ExpiresAt != nil && block.ExpiresAt.After(base) {
				base = *block.ExpiresAt
			}
			expires := base.Add(duration)
			block.ExpiresAt, block.Type, newExpiry = &expires, store.BlockTypeExtended, expires.Format(time.RFC3339)
		} else {
			block.ExpiresAt, block.Type = nil, store.BlockTypePermanent
		}
		if err := a.Store.SaveIPBlock(r.Context(), block); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "security.ip_block_extended", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"ip": key}, Details: map[string]any{"new_expiry": newExpiry}, Result: "success"})
	default:
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/security/blocked-ips?status=Block+updated", http.StatusSeeOther)
}

func (a *App) adminIPBlockBulkPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if err := parseLimitedForm(w, r, 16384); err != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "request verification failed", http.StatusForbidden)
		return
	}
	keys := r.Form["ip"]
	if r.FormValue("action") != "unblock" || len(keys) < 1 || len(keys) > 500 {
		http.Error(w, "select between 1 and 500 IP blocks to unblock", http.StatusUnprocessableEntity)
		return
	}
	for _, value := range keys {
		key, err := canonicalBlockKey(value)
		if err != nil {
			http.Error(w, "invalid IP block", http.StatusBadRequest)
			return
		}
		removed, err := a.Store.DeleteIPBlock(r.Context(), key)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if removed {
			a.recordAudit(r, audit.Entry{Event: "security.ip_unblocked", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"ip": key}, Result: "success"})
		}
	}
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/security/blocked-ips?status=Selected+blocks+removed", http.StatusSeeOther)
}

func (a *App) adminIPBlockExpiredDeletePage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if err := parseLimitedForm(w, r, 4096); err != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "request verification failed", http.StatusForbidden)
		return
	}
	count, err := a.Store.PurgeExpiredIPBlocks(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, audit.Entry{Event: "security.expired_ip_blocks_purged", Category: "security", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"count": count}, Result: "success"})
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/security/blocked-ips?status=Expired+blocks+purged", http.StatusSeeOther)
}

func blockExpiry(value *time.Time) string {
	if value == nil {
		return "Never"
	}
	return value.UTC().Format(time.RFC3339)
}

func newManualIPBlock(value string, kind store.BlockType, reason, actor string, now time.Time) (store.IPBlock, error) {
	key, err := canonicalBlockKey(value)
	if err != nil {
		return store.IPBlock{}, err
	}
	if kind != store.BlockTypeTemporary && kind != store.BlockTypeExtended && kind != store.BlockTypePermanent {
		return store.IPBlock{}, errors.New("invalid IP block type")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 500 {
		return store.IPBlock{}, errors.New("block reason is required and must be at most 500 characters")
	}
	block := store.IPBlock{IP: key, Type: kind, Reason: reason, BlockedAt: now.UTC(), OffenseCount: 1, BlockedBy: actor}
	if strings.Contains(key, "/") {
		block.CIDR = key
	}
	switch kind {
	case store.BlockTypeTemporary:
		expires := now.Add(time.Hour).UTC()
		block.ExpiresAt = &expires
	case store.BlockTypeExtended:
		expires := now.Add(24 * time.Hour).UTC()
		block.ExpiresAt = &expires
	}
	return block, nil
}

func canonicalBlockKey(value string) (string, error) {
	value = strings.TrimSpace(value)
	if address, err := netip.ParseAddr(value); err == nil {
		address = address.Unmap()
		return netip.PrefixFrom(address, address.BitLen()).String(), nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return "", fmt.Errorf("invalid IP or CIDR: %w", err)
	}
	if prefix.Addr().Is4In6() {
		bits := prefix.Bits() - 96
		if bits < 0 {
			bits = 0
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), bits)
	}
	return prefix.Masked().String(), nil
}

func parseBlockExtension(value string) (time.Duration, bool) {
	if len(value) < 2 {
		return 0, false
	}
	unitCode := value[len(value)-1]
	amount, err := strconv.Atoi(value[:len(value)-1])
	if err != nil || amount < 1 {
		return 0, false
	}
	var unit time.Duration
	switch unitCode {
	case 'm':
		unit = time.Minute
	case 'h':
		unit = time.Hour
	case 'd':
		unit = 24 * time.Hour
	default:
		return 0, false
	}
	maximum := 365 * 24 * time.Hour
	if time.Duration(amount) > maximum/unit {
		return 0, false
	}
	return time.Duration(amount) * unit, true
}

func (a *App) adminIPBlockSettingsAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	type securitySettings struct {
		Allowlist      []config.IPAllowlistEntry   `json:"allowlist"`
		Blocklists     config.BlocklistsConfig     `json:"blocklists"`
		IPBlock        config.IPBlockConfig        `json:"ip_block"`
		AccountLockout config.AccountLockoutConfig `json:"account_lockout"`
	}
	switch r.Method {
	case http.MethodGet:
		settings := a.configSnapshot().Server.Security
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": securitySettings{Allowlist: settings.Allowlist, Blocklists: settings.Blocklists, IPBlock: settings.IPBlock, AccountLockout: settings.AccountLockout}})
	case http.MethodPatch:
		var patch struct {
			Allowlist      *[]config.IPAllowlistEntry   `json:"allowlist"`
			Blocklists     *config.BlocklistsConfig     `json:"blocklists"`
			IPBlock        *config.IPBlockConfig        `json:"ip_block"`
			AccountLockout *config.AccountLockoutConfig `json:"account_lockout"`
		}
		if err := decodeAdminJSON(w, r, 1<<20, &patch); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid security settings.")
			return
		}
		settings := a.configSnapshot().Server.Security
		if patch.Allowlist != nil {
			settings.Allowlist = *patch.Allowlist
		}
		if patch.Blocklists != nil {
			settings.Blocklists = *patch.Blocklists
		}
		if patch.IPBlock != nil {
			settings.IPBlock = *patch.IPBlock
		}
		if patch.AccountLockout != nil {
			settings.AccountLockout = *patch.AccountLockout
		}
		if err := config.SaveSecuritySettings(a.ConfigPath, settings); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		if a.blocklists != nil && patch.Blocklists != nil {
			if err := a.blocklists.Reconfigure(settings.Blocklists); err != nil {
				a.internalError(w, r, err)
				return
			}
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Security.Allowlist = settings.Allowlist })
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Security.Blocklists = settings.Blocklists })
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Security.IPBlock = settings.IPBlock })
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Security.AccountLockout = settings.AccountLockout })
		a.recordAudit(r, audit.Entry{Event: "admin.security_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": securitySettings{Allowlist: settings.Allowlist, Blocklists: settings.Blocklists, IPBlock: settings.IPBlock, AccountLockout: settings.AccountLockout}})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH to manage security settings.")
	}
}

func (a *App) recordLoginFailureAndMaybeBlock(r *http.Request, remote string) {
	settings := a.configSnapshot().Server.Security.IPBlock
	if !settings.Enabled {
		a.recordLoginFailure(remote)
		return
	}
	a.recordLoginFailure(remote)
	address, err := netip.ParseAddr(a.clientIP(r))
	if err != nil {
		return
	}
	address = address.Unmap()
	if matchingAllowlist(address, a.configSnapshot().Server.Security.Allowlist) != "" {
		return
	}
	now := time.Now().UTC()
	key := "ip-block-attempts:" + address.String()
	a.loginMu.Lock()
	window, exists := a.loginAttempts[key]
	if !exists && len(a.loginAttempts) >= 10000 {
		a.loginMu.Unlock()
		return
	}
	if !now.Before(window.Until) {
		window = loginWindow{Until: now.Add(5 * time.Minute)}
	}
	window.Count++
	a.loginAttempts[key] = window
	count := window.Count
	a.loginMu.Unlock()
	if count < 10 {
		return
	}
	previous, previousErr := a.Store.GetIPBlock(r.Context(), address.String()+map[bool]string{true: "/32", false: "/128"}[address.Is4()])
	offenses := 0
	if previousErr == nil && previous.ExpiresAt != nil && previous.ExpiresAt.After(now) {
		return
	}
	if settings.Escalation && previousErr == nil && previous.AutoBlocked {
		since := now.Sub(previous.BlockedAt)
		switch {
		case previous.OffenseCount == 1 && since <= 24*time.Hour:
			offenses = 2
		case previous.OffenseCount == 2 && since <= 24*time.Hour:
			offenses = 3
		case previous.OffenseCount >= 3 && since <= 7*24*time.Hour:
			offenses = previous.OffenseCount + 1
		}
	}
	if offenses == 0 {
		offenses = 1
	}
	firstDuration, err := config.ParseIPBlockDuration(settings.FirstDuration)
	if err != nil || firstDuration <= 0 {
		return
	}
	maxDuration, err := config.ParseIPBlockDuration(settings.MaxDuration)
	if err != nil || maxDuration < firstDuration {
		return
	}
	duration, kind := firstDuration, store.BlockTypeTemporary
	switch offenses {
	case 2:
		duration = 4 * time.Hour
	case 3:
		duration, kind = 24*time.Hour, store.BlockTypeExtended
	default:
		if offenses >= 4 {
			duration, kind = maxDuration, store.BlockTypeExtended
		}
	}
	if duration > maxDuration {
		duration = maxDuration
	}
	expires := now.Add(duration)
	block := store.IPBlock{IP: address.String() + map[bool]string{true: "/32", false: "/128"}[address.Is4()], Type: kind, Reason: "brute_force", BlockedAt: now, ExpiresAt: &expires, OffenseCount: offenses, AutoBlocked: true}
	if previousErr != nil && !errors.Is(previousErr, sql.ErrNoRows) {
		if a.Logger != nil {
			a.Logger.Error("read prior IP block offense", "ip", address.String(), "error", previousErr)
		}
		return
	}
	if previousErr == nil && !previous.AutoBlocked {
		return
	}
	if err := a.Store.SaveIPBlock(r.Context(), block); err != nil {
		if a.Logger != nil {
			a.Logger.Error("persist automatic IP block", "ip", address.String(), "error", err)
		}
		return
	}
	a.recordAudit(r, audit.Entry{Event: "security.ip_blocked", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "system"}, Target: map[string]any{"ip": block.IP}, Details: map[string]any{"reason": block.Reason, "duration": duration.String(), "auto": true, "offense_count": offenses}, Result: "success"})
	severity := "medium"
	if offenses >= 4 {
		severity = "critical"
	} else if offenses > 1 {
		severity = "high"
	}
	a.recordAudit(r, audit.Entry{Event: "security.breach_detected", Category: "security", Severity: severity, Actor: audit.Actor{Type: "system"}, Target: map[string]any{"ip": block.IP}, Details: map[string]any{"detection_type": "brute_force", "attempts": count, "window": "5m", "offense_count": offenses}, Result: "success"})
	a.recordAudit(r, audit.Entry{Event: "security.breach_auto_action", Category: "security", Severity: severity, Actor: audit.Actor{Type: "system"}, Target: map[string]any{"ip": block.IP}, Details: map[string]any{"action": "ip_block", "reason": "brute_force", "duration": duration.String(), "admin_alert": true}, Result: "success"})
	a.sendIPBlockAdminAlert(r, address, offenses, duration)
}

func (a *App) sendIPBlockAdminAlert(r *http.Request, address netip.Addr, offenses int, duration time.Duration) {
	if !a.emailConfigured() {
		return
	}
	recipients, err := a.Store.AdminAlertRecipients(r.Context())
	if err != nil {
		if a.Logger != nil {
			a.Logger.Error("load administrator recipients for IP block alert", "error", err)
		}
		return
	}
	templates := emailTemplates{directory: a.EmailTemplateDir, logger: a.Logger}
	content, _, err := templates.content("breach_admin_alert")
	if err != nil {
		if a.Logger != nil {
			a.Logger.Error("load IP block alert email template", "error", err)
		}
		return
	}
	appName := strings.TrimSpace(a.configSnapshot().Server.Branding.Title)
	if appName == "" {
		appName = "usenexus"
	}
	appURL := a.publicURL(r, "/")
	incidentID, err := service.NewSecret(16)
	if err != nil {
		if a.Logger != nil {
			a.Logger.Error("create IP block alert identifier", "error", err)
		}
		return
	}
	severity := "MEDIUM"
	if offenses >= 4 {
		severity = "CRITICAL"
	} else if offenses > 1 {
		severity = "HIGH"
	}
	overrides := map[string]string{"breach_id": incidentID, "severity": severity, "breach_type": "repeated brute-force sign-in attempts", "breach_summary": "A source IP exceeded the failed sign-in threshold.", "detection_method": "automated", "trigger": "brute_force", "source_ip": address.String(), "affected_scope": "single source IP", "affected_users": "unknown", "affected_data": "authentication metadata", "auto_actions": fmt.Sprintf("Blocked the source for %s after offense %d.", duration, offenses), "notification_deadline": "Immediate", "compliance_requirements": "Review the security audit log.", "contact_email": "", "contact_phone": "", "details": "Repeated failed sign-in attempts were detected."}
	for _, recipient := range recipients {
		message, err := renderEmailTemplateWithVariables("breach_admin_alert", content, "", recipient.Email, recipient.Username, appName, appURL, a.configSnapshot().Server.FQDN, "", address.String(), overrides)
		if err != nil {
			if a.Logger != nil {
				a.Logger.Error("render IP block alert email", "error", err)
			}
			return
		}
		message.To = recipient.Email
		go func(message service.EmailMessage, username string) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := a.sendEmail(ctx, message); err != nil && a.Logger != nil {
				a.Logger.Error("send IP block alert email", "admin", username, "error", err)
			}
		}(message, recipient.Username)
	}
}

// IPBlockMiddleware rejects requests from manually or automatically blocked IPs.
func (a *App) IPBlockMiddleware(clientIP func(*http.Request) string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !a.configSnapshot().Server.Security.IPBlock.Enabled {
				next.ServeHTTP(w, r)
				return
			}
			if clientIP == nil {
				next.ServeHTTP(w, r)
				return
			}
			address, err := netip.ParseAddr(clientIP(r))
			if err != nil {
				next.ServeHTTP(w, r)
				return
			}
			address = address.Unmap()
			if matchingAllowlist(address, a.configSnapshot().Server.Security.Allowlist) != "" {
				next.ServeHTTP(w, r)
				return
			}
			blocks, err := a.Store.ListIPBlocks(r.Context(), false)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			for _, block := range blocks {
				var prefix netip.Prefix
				if block.CIDR != "" {
					prefix, err = netip.ParsePrefix(block.CIDR)
				} else {
					prefix, err = netip.ParsePrefix(block.IP)
				}
				if err == nil && prefix.Contains(address) {
					a.recordAudit(r, audit.Entry{Event: "security.threat_blocked", Category: "security", Severity: "warn", Target: map[string]any{"ip": address.String()}, Details: map[string]any{"block": block.IP, "reason": block.Reason}, Result: "blocked"})
					http.Error(w, i18n.Translate(requestLanguage(r), "errors.forbidden"), http.StatusForbidden)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
