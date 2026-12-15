package server

import (
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/blocklist"
	"github.com/webappsgo/usenexus/src/server/service"
)

type blocklistsPageData struct {
	Settings            config.BlocklistsConfig
	SourcesList         []config.BlocklistSource
	Sources             string
	Status              []string
	CSRF, Action, Error string
}

func splitAdminLines(value string) []string {
	var lines []string
	for _, line := range strings.FieldsFunc(value, func(character rune) bool {
		return character == '\r' || character == '\n'
	}) {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func blocklistPageFormat(format string) string {
	if format == "" {
		return "auto"
	}
	return format
}

func (a *App) adminBlocklistSourcePage(w http.ResponseWriter, r *http.Request, manager *blocklist.Manager) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := parseLimitedForm(w, r, 1<<20); err != nil || !a.validSessionCSRF(r, session) {
		a.renderBlocklistsPage(w, r, a.configSnapshot().Server.Security.Blocklists, manager, "The form expired or could not be read.", http.StatusForbidden)
		return
	}
	settings := a.configSnapshot().Server.Security.Blocklists
	base := "/server/" + a.configSnapshot().Server.AdminPath + "/network/blocklists/sources"
	tail := strings.TrimPrefix(r.URL.Path, base)
	event := "admin.blocklist_source_changed"
	switch {
	case tail == "":
		source := config.BlocklistSource{ID: strings.TrimSpace(r.FormValue("id")), Type: strings.TrimSpace(r.FormValue("type")), URL: strings.TrimSpace(r.FormValue("url")), Format: blocklistPageFormat(strings.TrimSpace(r.FormValue("format"))), Enabled: r.FormValue("enabled") == "1"}
		settings.ExtraSources = append(settings.ExtraSources, source)
		event = "admin.blocklist_source_added"
	case strings.HasSuffix(tail, "/remove"):
		id := strings.Trim(strings.TrimSuffix(tail, "/remove"), "/")
		if r.FormValue("confirm") != id {
			a.renderBlocklistsPage(w, r, settings, manager, "Type the exact source id to confirm removal.", http.StatusUnprocessableEntity)
			return
		}
		found := -1
		for i, source := range settings.ExtraSources {
			if source.ID == id {
				found = i
				break
			}
		}
		if found < 0 {
			a.renderBlocklistsPage(w, r, settings, manager, "Blocklist source was not found.", http.StatusNotFound)
			return
		}
		settings.ExtraSources = append(settings.ExtraSources[:found], settings.ExtraSources[found+1:]...)
		event = "admin.blocklist_source_removed"
	default:
		id := strings.Trim(tail, "/")
		found := -1
		for i, source := range settings.ExtraSources {
			if source.ID == id {
				found = i
				break
			}
		}
		if found < 0 {
			a.renderBlocklistsPage(w, r, settings, manager, "Blocklist source was not found.", http.StatusNotFound)
			return
		}
		source := settings.ExtraSources[found]
		source.URL = strings.TrimSpace(r.FormValue("url"))
		source.Format = blocklistPageFormat(strings.TrimSpace(r.FormValue("format")))
		source.Enabled = r.FormValue("enabled") == "1"
		settings.ExtraSources[found] = source
	}
	if err := config.ValidateBlocklistSettings(settings); err != nil {
		a.renderBlocklistsPage(w, r, settings, manager, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	previous := a.configSnapshot().Server.Security.Blocklists
	if err := config.SaveBlocklistSettings(a.ConfigPath, settings); err != nil {
		a.renderBlocklistsPage(w, r, previous, manager, "Blocklist source could not be saved.", http.StatusServiceUnavailable)
		return
	}
	if manager != nil {
		if err := manager.Reconfigure(settings); err != nil {
			if rollbackErr := config.SaveBlocklistSettings(a.ConfigPath, previous); rollbackErr != nil {
				a.Logger.Error("rollback failed blocklist source save", "error", rollbackErr)
			}
			a.renderBlocklistsPage(w, r, previous, manager, "Blocklist source could not be applied.", http.StatusUnprocessableEntity)
			return
		}
	}
	a.updateConfig(func(cfg *appConfig) { cfg.Server.Security.Blocklists = settings })
	a.recordAudit(r, audit.Entry{Event: event, Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/network/blocklists?status="+url.QueryEscape("Blocklist source saved."), http.StatusSeeOther)
}

var blocklistsPageTemplate = template.Must(template.New("admin-blocklists").Parse(`<section class="section-card"><h2>Blocklists</h2><p>The built-in firehol_level1 list is always active and cannot be removed or disabled.</p>{{if .Error}}<p role="alert" class="error">{{.Error}}</p>{{end}}{{if .Status}}<h3>Source status</h3><ul>{{range .Status}}<li>{{.}}</li>{{end}}</ul>{{end}}<form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label><input type="checkbox" name="enabled"{{if .Settings.Enabled}} checked{{end}}> Enable blocklist enforcement</label><label><input type="checkbox" name="auto_update"{{if .Settings.AutoUpdate}} checked{{end}}> Automatically update enabled sources</label><label>Action <select name="action"><option value="reject"{{if eq .Settings.Action "reject"}} selected{{end}}>Reject with 403</option><option value="drop"{{if eq .Settings.Action "drop"}} selected{{end}}>Drop connection</option></select></label><label>Reject message override <input class="input" name="reject_message" maxlength="500" value="{{.Settings.RejectMessage}}"></label><label><input type="checkbox" name="log_blocked"{{if .Settings.LogBlocked}} checked{{end}}> Log blocked requests</label><h3>Additional sources</h3><label for="blocklist-sources">One source per line: id|type (ip or domain)|HTTPS URL|enabled|format (auto, plain, cidr, hosts).</label><textarea class="input" id="blocklist-sources" name="sources" rows="8">{{.Sources}}</textarea><button class="btn btn-primary" type="submit">Save blocklist settings</button></form><h3>Manage sources</h3>{{range .SourcesList}}<form method="post" action="{{$.Action}}/sources/{{.ID}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><label>HTTPS URL <input class="input" name="url" value="{{.URL}}" required></label><label>Format <select name="format"><option value="auto"{{if eq .Format "auto"}} selected{{end}}>auto</option><option value="plain"{{if eq .Format "plain"}} selected{{end}}>plain</option><option value="cidr"{{if eq .Format "cidr"}} selected{{end}}>cidr</option><option value="hosts"{{if eq .Format "hosts"}} selected{{end}}>hosts</option></select></label><input type="hidden" name="enabled" value="0"><label><input type="checkbox" name="enabled" value="1"{{if .Enabled}} checked{{end}}> Enabled</label><button class="btn" type="submit">Update {{.ID}}</button></form><form method="post" action="{{$.Action}}/sources/{{.ID}}/remove"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><label>Type {{.ID}} to confirm removal <input class="input" name="confirm" required></label><button class="btn" type="submit">Remove {{.ID}}</button></form>{{end}}<h3>Add source</h3><form method="post" action="{{.Action}}/sources"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label>Source ID <input class="input" name="id" required pattern="[a-z0-9_]{1,64}"></label><label>Type <select name="type"><option value="ip">IP</option><option value="domain">Domain</option></select></label><label>HTTPS URL <input class="input" name="url" type="url" required></label><label>Format <select name="format"><option value="auto">auto</option><option value="plain">plain</option><option value="cidr">cidr</option><option value="hosts">hosts</option></select></label><button class="btn btn-primary" type="submit">Add source</button></form></section>`))

func (a *App) adminBlocklistsPage(w http.ResponseWriter, r *http.Request, manager *blocklist.Manager) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	settings := a.configSnapshot().Server.Security.Blocklists
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 1<<20); err != nil || !a.validSessionCSRF(r, session) {
			a.renderBlocklistsPage(w, r, settings, manager, "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		settings.Enabled = r.FormValue("enabled") == "on"
		settings.AutoUpdate = r.FormValue("auto_update") == "on"
		settings.Action = r.FormValue("action")
		settings.RejectMessage = strings.TrimSpace(r.FormValue("reject_message"))
		settings.LogBlocked = r.FormValue("log_blocked") == "on"
		settings.ExtraSources = nil
		for _, line := range splitAdminLines(r.FormValue("sources")) {
			parts := strings.Split(line, "|")
			if len(parts) != 4 && len(parts) != 5 {
				a.renderBlocklistsPage(w, r, settings, manager, "Each source line must contain id|type|HTTPS URL|enabled.", http.StatusUnprocessableEntity)
				return
			}
			enabled := strings.TrimSpace(parts[3])
			if enabled != "true" && enabled != "false" {
				a.renderBlocklistsPage(w, r, settings, manager, "Source enabled must be true or false.", http.StatusUnprocessableEntity)
				return
			}
			format := "auto"
			if len(parts) == 5 && strings.TrimSpace(parts[4]) != "" {
				format = strings.TrimSpace(parts[4])
			}
			settings.ExtraSources = append(settings.ExtraSources, config.BlocklistSource{ID: strings.TrimSpace(parts[0]), Type: strings.TrimSpace(parts[1]), URL: strings.TrimSpace(parts[2]), Format: format, Enabled: enabled == "true"})
		}
		if err := config.ValidateBlocklistSettings(settings); err != nil {
			a.renderBlocklistsPage(w, r, settings, manager, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		if err := config.SaveBlocklistSettings(a.ConfigPath, settings); err != nil {
			a.Logger.Error("save blocklist settings", "error", err)
			a.renderBlocklistsPage(w, r, settings, manager, "Blocklist settings could not be saved.", http.StatusServiceUnavailable)
			return
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Security.Blocklists = settings })
		if manager != nil {
			if err := manager.Reconfigure(settings); err != nil {
				a.Logger.Error("reload blocklist settings", "error", err)
			}
		}
		a.recordAudit(r, audit.Entry{Event: "admin.blocklists_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/network/blocklists?status="+url.QueryEscape("Blocklist settings saved."), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.renderBlocklistsPage(w, r, settings, manager, "", http.StatusOK)
}

func (a *App) renderBlocklistsPage(w http.ResponseWriter, r *http.Request, settings config.BlocklistsConfig, manager *blocklist.Manager, problem string, status int) {
	csrf := ""
	if session, _, ok := a.currentAdmin(r); ok {
		if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
			csrf = cookie.Value
		}
	}
	var rows []string
	sourcesList := append([]config.BlocklistSource(nil), settings.ExtraSources...)
	for i := range sourcesList {
		source := &sourcesList[i]
		source.Format = blocklistPageFormat(source.Format)
		enabled := "false"
		if source.Enabled {
			enabled = "true"
		}
		rows = append(rows, strings.Join([]string{source.ID, source.Type, source.URL, enabled, source.Format}, "|"))
	}
	var statusRows []string
	if manager != nil {
		stats := manager.Stats()
		for _, source := range stats.Sources {
			state := "Never updated"
			if source.LastUpdated != nil {
				state = source.LastUpdated.UTC().Format(time.RFC3339)
			}
			statusRows = append(statusRows, fmt.Sprintf("%s: %d rules; %s; %d bytes", source.ID, source.RuleCount, state, source.FileSize))
		}
	}
	var body strings.Builder
	if err := blocklistsPageTemplate.Execute(&body, blocklistsPageData{Settings: settings, Sources: strings.Join(rows, "\n"), SourcesList: sourcesList, Status: statusRows, CSRF: csrf, Action: "/server/" + a.configSnapshot().Server.AdminPath + "/network/blocklists", Error: problem}); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Blocklists", Body: template.HTML(body.String()), Message: r.URL.Query().Get("status")}, status)
}

func (a *App) adminBlocklistsAPI(w http.ResponseWriter, r *http.Request, manager *blocklist.Manager) {
	base := "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath + "/network/blocklists"
	tail := strings.TrimPrefix(r.URL.Path, base)
	if tail != "" && !strings.HasPrefix(tail, "/") {
		tail = "/" + tail
	}
	admin, ok := a.adminAPIRequest(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	if manager == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Blocklist service is unavailable.")
		return
	}
	switch {
	case (tail == "" || tail == "/stats") && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, manager.Stats())
	case tail == "" && r.Method == http.MethodPatch:
		var settings config.BlocklistsConfig
		if err := decodeAdminJSON(w, r, 1<<20, &settings); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid blocklist settings object is required.")
			return
		}
		if err := config.SaveBlocklistSettings(a.ConfigPath, settings); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		if err := manager.Reconfigure(settings); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Security.Blocklists = settings })
		a.recordAudit(r, audit.Entry{Event: "admin.blocklists_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "settings": settings, "stats": manager.Stats()})
	case strings.HasPrefix(tail, "/check/") && r.Method == http.MethodGet:
		value, err := url.PathUnescape(strings.TrimPrefix(tail, "/check/"))
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid IP address is required.")
			return
		}
		ip, err := netip.ParseAddr(value)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid IP address is required.")
			return
		}
		matched, rng := manager.CheckIP(ip)
		writeJSON(w, http.StatusOK, map[string]any{"ip": ip.String(), "blocked": len(matched) > 0, "matched_lists": matched, "matched_range": rng})
	case tail == "/update" && r.Method == http.MethodPost:
		if err := manager.UpdateAll(r.Context()); err != nil {
			writeJSON(w, http.StatusAccepted, map[string]any{"success": false, "error": "one or more sources failed; previous data remains active", "stats": manager.Stats()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "stats": manager.Stats()})
	case strings.HasPrefix(tail, "/update/") && r.Method == http.MethodPost:
		id, err := url.PathUnescape(strings.TrimPrefix(tail, "/update/"))
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid source id is required.")
			return
		}
		if err := manager.Update(r.Context(), id); err != nil {
			writeAPIError(w, http.StatusBadGateway, "UPDATE_FAILED", "The source update failed; its previous data remains active.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "stats": manager.Stats()})
	case tail == "/sources" && r.Method == http.MethodPost:
		var source config.BlocklistSource
		if err := decodeAdminJSON(w, r, 1<<20, &source); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid source object is required.")
			return
		}
		settings := a.configSnapshot().Server.Security.Blocklists
		settings.ExtraSources = append(settings.ExtraSources, source)
		if err := config.SaveBlocklistSettings(a.ConfigPath, settings); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		if err := manager.Reconfigure(settings); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Security.Blocklists = settings })
		a.recordAudit(r, audit.Entry{Event: "admin.blocklist_source_added", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"source": source.ID}, Result: "success"})
		writeJSON(w, http.StatusCreated, map[string]any{"success": true, "source": source})
	case strings.HasPrefix(tail, "/sources/") && (r.Method == http.MethodPatch || r.Method == http.MethodDelete):
		id, err := url.PathUnescape(strings.TrimPrefix(tail, "/sources/"))
		if err != nil || id == blocklist.DefaultSourceID {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "The built-in source cannot be changed or removed.")
			return
		}
		settings := a.configSnapshot().Server.Security.Blocklists
		found := -1
		for i, source := range settings.ExtraSources {
			if source.ID == id {
				found = i
				break
			}
		}
		if found < 0 {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Blocklist source was not found.")
			return
		}
		if r.Method == http.MethodDelete {
			settings.ExtraSources = append(settings.ExtraSources[:found], settings.ExtraSources[found+1:]...)
		} else {
			var patch config.BlocklistSource
			if err := decodeAdminJSON(w, r, 1<<20, &patch); err != nil {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid source object is required.")
				return
			}
			if patch.ID != "" && patch.ID != id {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Source id cannot be changed.")
				return
			}
			patch.ID = id
			settings.ExtraSources[found] = patch
		}
		if err := config.SaveBlocklistSettings(a.ConfigPath, settings); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		if err := manager.Reconfigure(settings); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Security.Blocklists = settings })
		a.recordAudit(r, audit.Entry{Event: "admin.blocklist_source_changed", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"source": id}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "settings": settings})
	default:
		if r.Method == http.MethodGet || r.Method == http.MethodPatch || r.Method == http.MethodPost || r.Method == http.MethodDelete {
			w.Header().Set("Allow", "GET, PATCH, POST, DELETE")
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Blocklist API route was not found.")
			return
		}
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not supported for blocklists.")
	}
}

func (a *App) ConfigureBlocklists(dataDir string) error {
	trusted := make([]netip.Prefix, 0, len(a.configSnapshot().Server.TrustedProxies.Additional))
	for _, value := range a.configSnapshot().Server.TrustedProxies.Additional {
		value = strings.TrimSpace(value)
		if prefix, err := netip.ParsePrefix(value); err == nil {
			trusted = append(trusted, prefix.Masked())
			continue
		}
		if address, err := netip.ParseAddr(value); err == nil {
			bits := 128
			if address.Is4() {
				bits = 32
			}
			trusted = append(trusted, netip.PrefixFrom(address.Unmap(), bits))
			continue
		}
		addresses, err := net.LookupIP(value)
		if err != nil {
			a.Logger.Warn("trusted proxy hostname could not be resolved for blocklist safety", "error", err)
			continue
		}
		for _, address := range addresses {
			ip, ok := netip.AddrFromSlice(address)
			if ok {
				ip = ip.Unmap()
				bits := 128
				if ip.Is4() {
					bits = 32
				}
				trusted = append(trusted, netip.PrefixFrom(ip, bits))
			}
		}
	}
	manager, err := blocklist.NewManager(dataDir, a.configSnapshot().Server.Security.Blocklists, trusted, a.Logger)
	if err != nil {
		return fmt.Errorf("initialize blocklist manager: %w", err)
	}
	a.blocklists = manager
	return nil
}
