package server

import (
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type securitySettingsPageData struct {
	CSRF      string
	Settings  config.SecurityConfig
	Allowlist string
	Sources   []config.BlocklistSource
	Message   string
	Action    string
}

var securitySettingsPageTemplate = template.Must(template.New("security-settings").Parse(`<section class="section-card"><h2>Security settings</h2>{{if .Message}}<p role="status">{{.Message}}</p>{{end}}<form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><h2>Account lockout</h2><label>Soft lock attempts <input type="number" min="1" name="soft_lock_attempts" value="{{.Settings.AccountLockout.SoftLockAttempts}}" required></label><label>Soft lock window <input name="soft_lock_window" value="{{.Settings.AccountLockout.SoftLockWindow}}" required></label><label>Soft lock duration <input name="soft_lock_duration" value="{{.Settings.AccountLockout.SoftLockDuration}}" required></label><label>Hard lock attempts <input type="number" min="1" name="hard_lock_attempts" value="{{.Settings.AccountLockout.HardLockAttempts}}" required></label><label>Hard lock window <input name="hard_lock_window" value="{{.Settings.AccountLockout.HardLockWindow}}" required></label><label>Hard lock duration <input name="hard_lock_duration" value="{{.Settings.AccountLockout.HardLockDuration}}" required></label><label>Permanent lock attempts <input type="number" min="1" name="permanent_lock_attempts" value="{{.Settings.AccountLockout.PermanentLockAttempts}}" required></label><label>Permanent lock window <input name="permanent_lock_window" value="{{.Settings.AccountLockout.PermanentLockWindow}}" required></label><h2>IP blocking</h2><label><input type="hidden" name="ip_block.enabled" value="0"><input type="checkbox" name="ip_block.enabled" value="1"{{if .Settings.IPBlock.Enabled}} checked{{end}}> Enable IP blocking</label><label><input type="hidden" name="ip_block.escalation" value="0"><input type="checkbox" name="ip_block.escalation" value="1"{{if .Settings.IPBlock.Escalation}} checked{{end}}> Escalate repeat blocks</label><label>First block duration <input name="ip_block.first_duration" value="{{.Settings.IPBlock.FirstDuration}}" required></label><label>Maximum block duration <input name="ip_block.max_duration" value="{{.Settings.IPBlock.MaxDuration}}" required></label><h2>Trusted IP allowlist</h2><label>One IP or CIDR per line; add <code> | description</code> after an address when needed<textarea name="allowlist" rows="8">{{.Allowlist}}</textarea></label><h2>Blocklist policy</h2><label><input type="hidden" name="blocklists.enabled" value="0"><input type="checkbox" name="blocklists.enabled" value="1"{{if .Settings.Blocklists.Enabled}} checked{{end}}> Enable blocklists</label><label><input type="hidden" name="blocklists.auto_update" value="0"><input type="checkbox" name="blocklists.auto_update" value="1"{{if .Settings.Blocklists.AutoUpdate}} checked{{end}}> Update blocklists automatically</label><label>Action <select name="blocklists.action"><option value="reject"{{if eq .Settings.Blocklists.Action "reject"}} selected{{end}}>Reject</option><option value="drop"{{if eq .Settings.Blocklists.Action "drop"}} selected{{end}}>Drop</option></select></label><label>Reject message <input name="blocklists.reject_message" value="{{.Settings.Blocklists.RejectMessage}}"></label><label><input type="hidden" name="blocklists.log_blocked" value="0"><input type="checkbox" name="blocklists.log_blocked" value="1"{{if .Settings.Blocklists.LogBlocked}} checked{{end}}> Log blocked requests</label><p>Configured sources: {{len .Sources}}. <a href="/server/{{.SettingsPath}}/network/blocklists">Manage blocklist sources</a></p><button class="btn btn-primary" type="submit">Save security settings</button></form></section>`))

func (a *App) adminSecuritySettingsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	settings := a.configSnapshot().Server.Security
	message := r.URL.Query().Get("status")
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 1<<20); err != nil || !a.validSessionCSRF(r, session) {
			a.renderSecuritySettingsPage(w, r, session, settings, "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		var err error
		settings.AccountLockout.SoftLockAttempts, err = strconv.Atoi(r.FormValue("soft_lock_attempts"))
		if err == nil {
			settings.AccountLockout.SoftLockWindow = strings.TrimSpace(r.FormValue("soft_lock_window"))
			settings.AccountLockout.SoftLockDuration = strings.TrimSpace(r.FormValue("soft_lock_duration"))
			settings.AccountLockout.HardLockAttempts, err = strconv.Atoi(r.FormValue("hard_lock_attempts"))
		}
		if err == nil {
			settings.AccountLockout.HardLockWindow = strings.TrimSpace(r.FormValue("hard_lock_window"))
			settings.AccountLockout.HardLockDuration = strings.TrimSpace(r.FormValue("hard_lock_duration"))
			settings.AccountLockout.PermanentLockAttempts, err = strconv.Atoi(r.FormValue("permanent_lock_attempts"))
		}
		if err != nil {
			a.renderSecuritySettingsPage(w, r, session, settings, "Enter whole-number account lockout thresholds.", http.StatusUnprocessableEntity)
			return
		}
		settings.AccountLockout.PermanentLockWindow = strings.TrimSpace(r.FormValue("permanent_lock_window"))
		settings.IPBlock.Enabled = formCheckbox(r, "ip_block.enabled")
		settings.IPBlock.Escalation = formCheckbox(r, "ip_block.escalation")
		settings.IPBlock.FirstDuration = strings.TrimSpace(r.FormValue("ip_block.first_duration"))
		settings.IPBlock.MaxDuration = strings.TrimSpace(r.FormValue("ip_block.max_duration"))
		settings.Blocklists.Enabled = formCheckbox(r, "blocklists.enabled")
		settings.Blocklists.AutoUpdate = formCheckbox(r, "blocklists.auto_update")
		settings.Blocklists.LogBlocked = formCheckbox(r, "blocklists.log_blocked")
		settings.Blocklists.Action = strings.TrimSpace(r.FormValue("blocklists.action"))
		settings.Blocklists.RejectMessage = strings.TrimSpace(r.FormValue("blocklists.reject_message"))
		settings.Allowlist, err = parseSecurityAllowlist(r.FormValue("allowlist"))
		if err != nil {
			a.renderSecuritySettingsPage(w, r, session, settings, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		if err := config.SaveSecuritySettings(a.ConfigPath, settings); err != nil {
			a.renderSecuritySettingsPage(w, r, session, settings, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		if a.blocklists != nil {
			if err := a.blocklists.Reconfigure(settings.Blocklists); err != nil {
				a.internalError(w, r, err)
				return
			}
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Security = settings })
		a.recordAudit(r, audit.Entry{Event: "admin.security_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		http.Redirect(w, r, r.URL.Path+"?status=Security+settings+saved.", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.renderSecuritySettingsPage(w, r, session, settings, message, http.StatusOK)
}

func formCheckbox(r *http.Request, name string) bool {
	values := r.Form[name]
	return len(values) > 0 && values[len(values)-1] == "1"
}

func parseSecurityAllowlist(value string) ([]config.IPAllowlistEntry, error) {
	var entries []config.IPAllowlistEntry
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		cidr, description, _ := strings.Cut(line, "|")
		entries = append(entries, config.IPAllowlistEntry{CIDR: strings.TrimSpace(cidr), Description: strings.TrimSpace(description)})
	}
	return entries, nil
}

func (a *App) renderSecuritySettingsPage(w http.ResponseWriter, r *http.Request, session store.Session, settings config.SecurityConfig, message string, status int) {
	csrf := ""
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = cookie.Value
	}
	var allowlist strings.Builder
	for _, entry := range settings.Allowlist {
		fmt.Fprintf(&allowlist, "%s | %s\n", entry.CIDR, entry.Description)
	}
	var body strings.Builder
	data := struct {
		securitySettingsPageData
		SettingsPath string
	}{securitySettingsPageData{CSRF: csrf, Settings: settings, Allowlist: strings.TrimSpace(allowlist.String()), Sources: settings.Blocklists.ExtraSources, Message: message, Action: "/server/" + a.configSnapshot().Server.AdminPath + "/security/settings"}, a.configSnapshot().Server.AdminPath}
	if err := securitySettingsPageTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Security settings", Body: template.HTML(body.String())}, status)
}
