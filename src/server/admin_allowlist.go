package server

import (
	"encoding/base64"
	"errors"
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
)

type allowlistAdminEntry struct{ ID, CIDR, Description, AddedBy string }
type allowlistAdminPageData struct {
	Entries                                       []allowlistAdminEntry
	CSRF, Action, Message, CheckedIP, CheckResult string
}

var allowlistAdminTemplate = template.Must(template.New("admin-allowlist-page").Parse(`<section class="section-card"><h2>Allowlist (trusted IPs)</h2><p>Allowlisted IPs bypass blocklists, rate limits, and country blocking. Authentication is always required.</p>{{if .Message}}<p role="status" class="alert alert-info">{{.Message}}</p>{{end}}{{if .CheckResult}}<p role="status">{{.CheckedIP}}: {{.CheckResult}}</p>{{end}}<h3>Current entries</h3><ul>{{range .Entries}}<li><code>{{.CIDR}}</code> {{if .Description}}{{.Description}}{{else}}(no description){{end}} · {{.AddedBy}}<form method="post" action="{{$.Action}}/{{.ID}}/delete"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-danger" type="submit">Remove</button></form></li>{{else}}<li>No trusted IPs are configured.</li>{{end}}</ul><h3>Add entry</h3><form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label>IP address or CIDR <input class="input" name="cidr" required></label><label>Note <input class="input" name="note" maxlength="200"></label><button class="btn btn-primary" type="submit">Add to allowlist</button></form><h3>Check IP</h3><form method="post" action="{{.Action}}/check"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="check"><label>IP address <input class="input" name="ip" value="{{.CheckedIP}}" required></label><button class="btn btn-secondary" type="submit">Check</button></form></section>`))

func (a *App) adminAllowlistPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	message, checkedIP, checkResult := r.URL.Query().Get("status"), strings.TrimSpace(r.URL.Query().Get("ip")), ""
	if checkedIP != "" {
		if address, err := netip.ParseAddr(checkedIP); err != nil {
			message = "Enter a valid IP address."
		} else if cidr := matchingAllowlist(address, a.configSnapshot().Server.Security.Allowlist); cidr != "" {
			checkResult = "Allowlisted by " + cidr
		} else {
			checkResult = "not allowlisted"
		}
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "request verification failed", http.StatusForbidden)
			return
		}
		entries := append([]config.IPAllowlistEntry(nil), a.configSnapshot().Server.Security.Allowlist...)
		if r.FormValue("action") == "check" || strings.HasSuffix(r.URL.Path, "/check") {
			checkedIP = strings.TrimSpace(r.FormValue("ip"))
			address, err := netip.ParseAddr(checkedIP)
			if err != nil {
				a.renderAdminAllowlist(w, r, entries, "Enter a valid IP address.", checkedIP, "", http.StatusUnprocessableEntity)
				return
			}
			if entry, found := matchingAllowlistEntry(address, entries); found {
				checkResult = "allowlisted by " + entry.CIDR
				if entry.Description != "" {
					checkResult += " (" + entry.Description + ")"
				}
			} else {
				checkResult = "not allowlisted"
			}
			a.renderAdminAllowlist(w, r, entries, "", checkedIP, checkResult, http.StatusOK)
			return
		}
		switch r.FormValue("action") {
		case "", "add":
			entry, err := config.NormalizeAllowlistEntry(config.IPAllowlistEntry{CIDR: r.FormValue("cidr"), Description: r.FormValue("note")})
			if err != nil {
				a.renderAdminAllowlist(w, r, entries, err.Error(), "", "", http.StatusUnprocessableEntity)
				return
			}
			entries = append(entries, entry)
			if err := a.saveAllowlist(entries); err != nil {
				http.Error(w, "allowlist could not be saved", http.StatusInternalServerError)
				return
			}
			a.updateConfig(func(cfg *appConfig) { cfg.Server.Security.Allowlist = entries })
			a.recordAudit(r, audit.Entry{Event: "security.ip_allowlisted", Category: "security", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"cidr": entry.CIDR}, Details: map[string]any{"description": entry.Description}, Result: "success"})
			message = "Trusted IP added."
		default:
			http.Error(w, "unsupported allowlist action", http.StatusBadRequest)
			return
		}
		a.renderAdminAllowlist(w, r, entries, message, checkedIP, checkResult, http.StatusOK)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.renderAdminAllowlist(w, r, a.configSnapshot().Server.Security.Allowlist, message, checkedIP, checkResult, http.StatusOK)
}

func (a *App) adminAllowlistRemovePage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost || parseLimitedForm(w, r, 4096) != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "request verification failed", http.StatusForbidden)
		return
	}
	encodedID := chi.URLParam(r, "id")
	decodedID, err := base64.RawURLEncoding.DecodeString(encodedID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	normalized, err := config.NormalizeAllowlistEntry(config.IPAllowlistEntry{CIDR: string(decodedID)})
	if err != nil || normalized.CIDR != string(decodedID) {
		http.NotFound(w, r)
		return
	}
	entries := a.configSnapshot().Server.Security.Allowlist
	filtered := make([]config.IPAllowlistEntry, 0, len(entries))
	removed := false
	for _, entry := range entries {
		if entry.CIDR == normalized.CIDR {
			removed = true
			continue
		}
		filtered = append(filtered, entry)
	}
	if !removed {
		http.NotFound(w, r)
		return
	}
	if err := a.saveAllowlist(filtered); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.updateConfig(func(cfg *appConfig) { cfg.Server.Security.Allowlist = filtered })
	a.recordAudit(r, audit.Entry{Event: "security.ip_allowlist_removed", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"cidr": normalized.CIDR}, Result: "success"})
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/security/allowlist?status=Trusted+IP+removed", http.StatusSeeOther)
}

func (a *App) renderAdminAllowlist(w http.ResponseWriter, r *http.Request, entries []config.IPAllowlistEntry, message, checkedIP, checkResult string, status int) {
	csrf := ""
	if session, _, ok := a.currentAdmin(r); ok {
		csrf = a.adminCSRFCookie(w, r, session)
	}
	rows := make([]allowlistAdminEntry, 0, len(entries))
	for _, entry := range entries {
		rows = append(rows, allowlistAdminEntry{ID: base64.RawURLEncoding.EncodeToString([]byte(entry.CIDR)), CIDR: entry.CIDR, Description: entry.Description, AddedBy: "config"})
	}
	var body strings.Builder
	data := allowlistAdminPageData{Entries: rows, CSRF: csrf, Action: "/server/" + a.configSnapshot().Server.AdminPath + "/security/allowlist", Message: message, CheckedIP: checkedIP, CheckResult: checkResult}
	if err := allowlistAdminTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Allowlist", Body: template.HTML(body.String())}, status)
}

func (a *App) saveAllowlist(entries []config.IPAllowlistEntry) error {
	if a.ConfigPath == "" {
		return errors.New("server configuration path is unavailable")
	}
	return config.SaveAllowlistSettings(a.ConfigPath, entries)
}

func matchingAllowlist(address netip.Addr, entries []config.IPAllowlistEntry) string {
	entry, found := matchingAllowlistEntry(address, entries)
	if found {
		prefix, _ := netip.ParsePrefix(entry.CIDR)
		return prefix.Masked().String()
	}
	return ""
}

func matchingAllowlistEntry(address netip.Addr, entries []config.IPAllowlistEntry) (config.IPAllowlistEntry, bool) {
	address = address.Unmap()
	for _, entry := range entries {
		prefix, err := netip.ParsePrefix(entry.CIDR)
		if err == nil && prefix.Contains(address) {
			entry.CIDR = prefix.Masked().String()
			return entry, true
		}
	}
	return config.IPAllowlistEntry{}, false
}

func (a *App) adminAllowlistAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	base := "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath + "/security/allowlist"
	if strings.HasPrefix(r.URL.Path, base+"/check/") {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET to check an IP.")
			return
		}
		value := strings.TrimPrefix(r.URL.Path, base+"/check/")
		value, _ = url.PathUnescape(value)
		address, err := netip.ParseAddr(value)
		if err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "INVALID_IP", "A valid IP address is required.")
			return
		}
		if entry, found := matchingAllowlistEntry(address, a.configSnapshot().Server.Security.Allowlist); found {
			writeJSON(w, http.StatusOK, map[string]any{"allowlisted": true, "cidr": entry.CIDR, "description": entry.Description})
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"allowlisted": false})
		return
	}
	if r.URL.Path == base {
		switch r.Method {
		case http.MethodGet:
			entries := make([]map[string]any, 0, len(a.configSnapshot().Server.Security.Allowlist))
			for _, entry := range a.configSnapshot().Server.Security.Allowlist {
				entries = append(entries, map[string]any{"cidr": entry.CIDR, "description": entry.Description, "added_by": "config"})
			}
			writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
		case http.MethodPost:
			var input config.IPAllowlistEntry
			if err := decodeAdminJSON(w, r, 4096, &input); err != nil {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid IP or CIDR is required.")
				return
			}
			entry, err := config.NormalizeAllowlistEntry(input)
			if err != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
				return
			}
			entries := append(append([]config.IPAllowlistEntry(nil), a.configSnapshot().Server.Security.Allowlist...), entry)
			if err := a.saveAllowlist(entries); err != nil {
				writeAPIError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Allowlist could not be saved.")
				return
			}
			a.updateConfig(func(cfg *appConfig) { cfg.Server.Security.Allowlist = entries })
			a.recordAudit(r, audit.Entry{Event: "security.ip_allowlisted", Category: "security", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"cidr": entry.CIDR}, Result: "success"})
			writeJSON(w, http.StatusCreated, map[string]any{"cidr": entry.CIDR, "description": entry.Description})
		default:
			w.Header().Set("Allow", "GET, POST")
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or POST for the allowlist.")
		}
		return
	}
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", "DELETE")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use DELETE to remove an allowlist entry.")
		return
	}
	encodedID := chi.URLParam(r, "id")
	decodedID, err := base64.RawURLEncoding.DecodeString(encodedID)
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Allowlist entry was not found.")
		return
	}
	normalized, err := config.NormalizeAllowlistEntry(config.IPAllowlistEntry{CIDR: string(decodedID)})
	if err != nil || normalized.CIDR != string(decodedID) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Allowlist entry was not found.")
		return
	}
	cidr := normalized.CIDR
	filtered := make([]config.IPAllowlistEntry, 0, len(a.configSnapshot().Server.Security.Allowlist))
	removed := false
	for _, entry := range a.configSnapshot().Server.Security.Allowlist {
		if entry.CIDR == cidr {
			removed = true
			continue
		}
		filtered = append(filtered, entry)
	}
	if !removed {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Allowlist entry was not found.")
		return
	}
	if err := a.saveAllowlist(filtered); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Allowlist could not be saved.")
		return
	}
	a.updateConfig(func(cfg *appConfig) { cfg.Server.Security.Allowlist = filtered })
	a.recordAudit(r, audit.Entry{Event: "security.ip_allowlist_removed", Category: "security", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"cidr": cidr}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}
