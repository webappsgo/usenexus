package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
)

const adminLogExportLimit int64 = 100 << 20

var adminLogAllowedTypes = map[string][]string{
	"access": {"apache", "nginx", "json", "custom"}, "server": {"text", "json"},
	"error": {"text", "json"}, "audit": {"json"},
	"security": {"fail2ban", "syslog", "cef", "json", "text"}, "debug": {"text", "json"},
}

type adminLogSettingsView struct {
	Access, Server, Error, Security, Debug config.LogFileConfig
	Audit                                  config.AuditLogConfig
	Defaults                               config.LogDefaultsConfig
	Compress                               bool
	Syslog                                 config.SyslogLogConfig
}

func adminLogSettings(cfg config.Config) adminLogSettingsView {
	l := cfg.Server.Logs
	return adminLogSettingsView{Access: l.Access, Server: l.Server, Error: l.Error, Audit: l.Audit, Security: l.Security, Debug: l.Debug, Defaults: l.Defaults, Compress: l.Defaults.Compress, Syslog: l.Remote.Syslog}
}

func (a *App) logSettingsResponse() map[string]any {
	v := adminLogSettings(a.configSnapshot())
	verifyPeer := true
	if v.Syslog.TLS.VerifyPeer != nil {
		verifyPeer = *v.Syslog.TLS.VerifyPeer
	}
	log := map[string]any{
		"access": map[string]any{"type": v.Access.Format, "custom": v.Access.Custom}, "custom": v.Defaults.Custom,
		"server": map[string]any{"type": v.Server.Format}, "error": map[string]any{"type": v.Error.Format},
		"audit": map[string]any{"type": v.Audit.Format, "compress": v.Audit.Compress}, "security": map[string]any{"type": v.Security.Format},
		"debug": map[string]any{"type": v.Debug.Format}, "compress": v.Compress,
		"syslog": map[string]any{"enabled": v.Syslog.Enabled, "forward_debug": v.Syslog.ForwardDebug, "address": v.Syslog.Address, "transport": v.Syslog.Transport, "app_name": v.Syslog.AppName, "facility": v.Syslog.Facility,
			"tls_verify_peer": verifyPeer, "tls_ca_file": filepath.Base(v.Syslog.TLS.CAFile), "tls_client_cert_file": filepath.Base(v.Syslog.TLS.ClientCertFile), "tls_client_key_file": filepath.Base(v.Syslog.TLS.ClientKeyFile)},
	}
	return map[string]any{"log": log, "allowed_types": adminLogAllowedTypes}
}

func (a *App) adminLogSettingsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 16384); err != nil || !a.validSessionCSRF(r, session) {
			a.renderAdminLogSettings(w, r, "Request verification failed.", http.StatusForbidden)
			return
		}
		patch, err := parseAdminLogPatch(url.Values(r.PostForm))
		if err != nil {
			a.renderAdminLogSettings(w, r, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		if a.ConfigPath == "" {
			a.renderAdminLogSettings(w, r, "Server configuration path is unavailable.", http.StatusServiceUnavailable)
			return
		}
		logs := a.configSnapshot().Server.Logs
		applyAdminLogPatch(&logs, patch)
		if err = config.ValidateRemoteLogs(logs.Remote); err != nil {
			a.renderAdminLogSettings(w, r, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		if err = config.SaveServerLogSettings(a.ConfigPath, logs); err != nil {
			a.Logger.Error("save administrator log settings", "request_id", RequestIDFromContext(r.Context()), "error", err)
			a.renderAdminLogSettings(w, r, "Log settings could not be saved.", http.StatusBadRequest)
			return
		}
		if _, err = a.reloadConfiguration(r.Context(), a.ConfigPath); err != nil {
			a.renderAdminLogSettings(w, r, "Settings were saved but could not be applied.", http.StatusServiceUnavailable)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"changed_keys": patch.keys()}, Result: "success"})
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/logs/settings?status="+url.QueryEscape("Log settings applied."), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.renderAdminLogSettings(w, r, r.URL.Query().Get("status"), http.StatusOK)
}

func (a *App) renderAdminLogSettings(w http.ResponseWriter, r *http.Request, message string, status int) {
	session, _, _ := a.currentAdmin(r)
	csrf := ""
	if c, err := r.Cookie(csrfCookieName); err == nil && session.CSRFHash != "" {
		csrf = c.Value
	}
	encoded, _ := json.MarshalIndent(a.logSettingsResponse(), "", "  ")
	body := `<section class="section-card"><h2>Log settings</h2><p role="status">` + template.HTMLEscapeString(message) + `</p><p>Settings are displayed as JSON for review. Submit the supported fields as form keys using dotted names.</p><form method="post"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrf) + `"><label>Settings JSON <textarea class="input" name="settings" rows="24">` + template.HTMLEscapeString(string(encoded)) + `</textarea></label><button class="btn btn-primary" type="submit">Save log settings</button></form></section>`
	a.writeAdminUserForm(w, r, userPageData{Title: "Log settings", Body: template.HTML(body)}, status)
}

type adminLogPatch map[string]any

func parseAdminLogPatch(form url.Values) (adminLogPatch, error) {
	raw := strings.TrimSpace(form.Get("settings"))
	if raw == "" {
		raw = strings.TrimSpace(form.Get("log"))
	}
	var envelope struct {
		Log map[string]any `json:"log"`
	}
	if err := json.Unmarshal([]byte(raw), &envelope); err != nil || envelope.Log == nil {
		return nil, fmt.Errorf("settings must contain a log object")
	}
	return envelope.Log, nil
}

func (p adminLogPatch) keys() []string {
	var out []string
	for key := range p {
		out = append(out, "log."+key)
	}
	return out
}

func applyAdminLogPatch(logs *config.ServerLogsConfig, patch adminLogPatch) {
	for key, value := range patch {
		obj, _ := value.(map[string]any)
		switch key {
		case "access":
			logs.Access.Format = stringValue(obj["type"])
			if v, ok := obj["custom"].(string); ok {
				logs.Access.Custom = v
			}
		case "server":
			logs.Server.Format = stringValue(obj["type"])
		case "error":
			logs.Error.Format = stringValue(obj["type"])
		case "audit":
			logs.Audit.Format = stringValue(obj["type"])
			if raw, exists := obj["compress"]; exists {
				if value, ok := raw.(bool); ok {
					logs.Audit.Compress = &value
				} else if raw == nil {
					logs.Audit.Compress = nil
				}
			}
		case "security":
			logs.Security.Format = stringValue(obj["type"])
		case "debug":
			logs.Debug.Format = stringValue(obj["type"])
		case "custom":
			logs.Defaults.Custom, _ = value.(string)
		case "compress":
			if b, ok := value.(bool); ok {
				logs.Defaults.Compress = b
			}
		case "syslog":
			if b, ok := obj["enabled"].(bool); ok {
				logs.Remote.Syslog.Enabled = b
			}
			if b, ok := obj["forward_debug"].(bool); ok {
				logs.Remote.Syslog.ForwardDebug = b
			}
			if s, ok := obj["address"].(string); ok {
				logs.Remote.Syslog.Address = s
			}
			if s, ok := obj["transport"].(string); ok {
				logs.Remote.Syslog.Transport = s
			}
			if s, ok := obj["app_name"].(string); ok {
				logs.Remote.Syslog.AppName = s
			}
			if s, ok := obj["facility"].(string); ok {
				logs.Remote.Syslog.Facility = s
			}
			if b, ok := obj["tls_verify_peer"].(bool); ok {
				logs.Remote.Syslog.TLS.VerifyPeer = &b
			}
			if s, ok := obj["tls_ca_file"].(string); ok {
				logs.Remote.Syslog.TLS.CAFile = s
			}
			if s, ok := obj["tls_client_cert_file"].(string); ok {
				logs.Remote.Syslog.TLS.ClientCertFile = s
			}
			if s, ok := obj["tls_client_key_file"].(string); ok {
				logs.Remote.Syslog.TLS.ClientKeyFile = s
			}
		}
	}
}

func stringValue(value any) string { result, _ := value.(string); return result }

func (a *App) adminLogFail2banPage(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.currentAdmin(r); !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	filter, jail, err := a.fail2banContents()
	if err != nil {
		http.Error(w, "Fail2ban rules require the security log type fail2ban.", http.StatusConflict)
		return
	}
	base := "/server/" + a.configSnapshot().Server.AdminPath + "/logs/security/fail2ban/download"
	body := `<section class="section-card"><h2>Fail2ban rules</h2><p>Copy these files into the listed directories and configure Fail2ban yourself. This page does not change Fail2ban or the firewall.</p><h3>Filter</h3><pre>` + template.HTMLEscapeString(filter) + `</pre><p><a href="` + base + `?part=filter">Download filter</a></p><h3>Jail</h3><pre>` + template.HTMLEscapeString(jail) + `</pre><p><a href="` + base + `?part=jail">Download jail</a></p></section>`
	a.writeAdminUserForm(w, r, userPageData{Title: "Fail2ban rules", Body: template.HTML(body)}, http.StatusOK)
}

func (a *App) fail2banContents() (string, string, error) {
	cfg := a.configSnapshot()
	if cfg.Server.Logs.Security.Format != "fail2ban" {
		return "", "", fmt.Errorf("fail2ban format is disabled")
	}
	name := "usenexus"
	logDir := a.LogDir
	if logDir == "" {
		logDir = "logs"
	}
	filter := "[Definition]\nfailregex = ^\\S+ \\[security\\] Failed login attempt from <HOST> for user .*$\n            ^\\S+ \\[security\\] Rate limit exceeded from <HOST>$\n"
	jail := fmt.Sprintf("[%s]\nenabled  = true\nfilter   = %s\nlogpath  = %s\nmaxretry = 5\n", name, name, filepath.Join(logDir, "security.log"))
	return filter, jail, nil
}

func (a *App) adminLogFail2banDownload(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.currentAdmin(r); !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	f, j, err := a.fail2banContents()
	if err != nil {
		http.Error(w, "Fail2ban rules require the security log type fail2ban.", http.StatusConflict)
		return
	}
	part := r.URL.Query().Get("part")
	name, content := "", ""
	switch part {
	case "filter":
		name = "usenexus.conf"
		content = f
	case "jail":
		name = "usenexus.local"
		content = j
	default:
		http.Error(w, "part must be filter or jail", http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = io.WriteString(w, content)
}

func (a *App) adminLogExportPage(w http.ResponseWriter, r *http.Request) {
	a.exportAdminLog(w, r, a.LogDir, false)
}

func (a *App) exportAdminLog(w http.ResponseWriter, r *http.Request, logDir string, api bool) {
	fail := func(status int, code, message string) {
		if api {
			writeAPIError(w, status, code, message)
			return
		}
		http.Error(w, message, status)
	}
	var adminUsername string
	if api {
		admin, ok := a.adminAPIRequest(w, r, false)
		if !ok {
			return
		}
		adminUsername = admin.Username
	} else if _, admin, ok := a.currentAdmin(r); !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	} else {
		adminUsername = admin.Username
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		fail(http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	kind := strings.TrimPrefix(r.URL.Path, "/")
	if i := strings.LastIndex(kind, "/logs/"); i >= 0 {
		kind = kind[i+6:]
	}
	kind = strings.TrimSuffix(kind, "/export")
	if _, err := adminLogPath(a.configSnapshot().Server.Logs, logDir, kind); err != nil {
		fail(http.StatusNotFound, "NOT_FOUND", "Unknown log type.")
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "text"
	}
	if format != "text" && format != "json" && format != "cef" {
		fail(http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Format must be json, text, or cef.")
		return
	}
	if format == "cef" && (kind != "security" || a.configSnapshot().Server.Logs.Security.Format != "cef") {
		fail(http.StatusUnprocessableEntity, "VALIDATION_FAILED", "CEF export requires the security log to use CEF.")
		return
	}
	limit := 100000
	if v := r.URL.Query().Get("limit"); v != "" {
		n, e := strconv.Atoi(v)
		if e != nil || n < 1 || n > 100000 {
			fail(http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Limit must be between 1 and 100000.")
			return
		}
		limit = n
	}
	var since, until time.Time
	var err error
	if v := r.URL.Query().Get("since"); v != "" {
		since, err = time.Parse(time.RFC3339, v)
		_, offset := since.Zone()
		if err != nil || offset != 0 {
			fail(http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Since must be a UTC RFC 3339 timestamp.")
			return
		}
	}
	if v := r.URL.Query().Get("until"); v != "" {
		until, err = time.Parse(time.RFC3339, v)
		_, offset := until.Zone()
		if err != nil || offset != 0 {
			fail(http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Until must be a UTC RFC 3339 timestamp.")
			return
		}
	}
	if !since.IsZero() && !until.IsZero() && since.After(until) {
		fail(http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Since must not be after until.")
		return
	}
	path, err := adminLogPath(a.configSnapshot().Server.Logs, logDir, kind)
	if err != nil {
		fail(http.StatusNotFound, "NOT_FOUND", "Unknown log type.")
		return
	}
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		fail(http.StatusNotFound, "NOT_FOUND", "Log file is unavailable.")
		return
	}
	if err != nil {
		fail(http.StatusInternalServerError, "INTERNAL_ERROR", "Log file could not be read.")
		return
	}
	var out bytes.Buffer
	scan := bufio.NewScanner(io.LimitReader(f, adminLogExportLimit+1))
	scan.Buffer(make([]byte, 4096), int(adminLogExportLimit+1))
	count := 0
	q := r.URL.Query().Get("q")
	for scan.Scan() {
		line := scan.Text()
		if q != "" && !strings.Contains(line, q) {
			continue
		}
		stamp := extractLogTimestamp(line)
		if !since.IsZero() && (stamp.IsZero() || stamp.Before(since)) {
			continue
		}
		if !until.IsZero() && (stamp.IsZero() || !stamp.Before(until)) {
			continue
		}
		if count >= limit {
			break
		}
		if format == "json" {
			var entry any
			obj := map[string]any{"time": stamp.UTC().Format(time.RFC3339), "line": line}
			if json.Unmarshal([]byte(line), &entry) == nil {
				obj = map[string]any{"time": stamp.UTC().Format(time.RFC3339), "entry": entry}
			}
			b, _ := json.Marshal(obj)
			out.Write(b)
		} else {
			out.WriteString(line)
		}
		out.WriteByte('\n')
		count++
	}
	if scan.Err() != nil || int64(out.Len()) > adminLogExportLimit {
		if err := f.Close(); err != nil {
			fail(http.StatusInternalServerError, "INTERNAL_ERROR", "Log file could not be closed.")
			return
		}
		fail(http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "Export exceeds the 100 MiB limit; narrow the filter.")
		return
	}
	if err := f.Close(); err != nil {
		fail(http.StatusInternalServerError, "INTERNAL_ERROR", "Log file could not be closed.")
		return
	}
	ext := ".log"
	mime := "text/plain; charset=utf-8"
	if format == "json" {
		ext = ".ndjson"
		mime = "application/x-ndjson"
	}
	filename := fmt.Sprintf("usenexus-%s-%s%s", kind, time.Now().UTC().Format("20060102150405"), ext)
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out.Bytes())
	a.recordAudit(r, audit.Entry{Event: "log.exported", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: adminUsername}, Target: map[string]any{"type": kind, "format": format, "since": r.URL.Query().Get("since"), "until": r.URL.Query().Get("until"), "q": q, "limit": limit, "count": count}, Result: "success"})
}

func extractLogTimestamp(line string) time.Time {
	if len(line) > 20 {
		for _, n := range []int{20, 25, 30} {
			if len(line) >= n {
				if t, e := time.Parse(time.RFC3339, line[:n]); e == nil {
					return t
				}
			}
		}
	}
	var obj map[string]any
	if json.Unmarshal([]byte(line), &obj) == nil {
		if s, ok := obj["time"].(string); ok {
			t, _ := time.Parse(time.RFC3339, s)
			return t
		}
	}
	return time.Time{}
}

func renderLogFormatSample(kind, format, custom string) string {
	timestamp := time.Date(2025, 1, 15, 10, 30, 45, 0, time.UTC)
	fields := map[string]any{
		"remote_ip": "192.0.2.1", "method": "GET", "path": "/", "query": "", "status": 200,
		"bytes": 128, "latency": "12ms", "latency_ms": 12, "user_agent": "Example Browser",
		"referer": "-", "request_id": "sample-request", "fqdn": "example.test", "protocol": "HTTP/1.1",
		"tls_version": "TLSv1.3", "country": "ZZ", "asn": 64500, "event": "sample.event",
	}
	message := "Sample " + kind + " log entry"
	if kind == "security" {
		message = "Failed login attempt from 192.0.2.1 for user sample"
	}
	if format == "custom" {
		replacements := map[string]string{
			"time": timestamp.Format("15:04:05"), "date": timestamp.Format("2006-01-02"), "datetime": timestamp.Format(time.RFC3339),
			"remote_ip": "192.0.2.1", "method": "GET", "path": "/", "query": "", "status": "200", "bytes": "128",
			"latency": "12ms", "latency_ms": "12", "user_agent": "Example Browser", "referer": "-", "request_id": "sample-request",
			"fqdn": "example.test", "protocol": "HTTP/1.1", "tls_version": "TLSv1.3", "country": "ZZ", "asn": "64500",
		}
		for name, value := range replacements {
			custom = strings.ReplaceAll(custom, "{"+name+"}", value)
		}
		return custom
	}
	if format == "json" {
		encoded, _ := json.Marshal(map[string]any{"time": timestamp, "level": "INFO", "msg": message, "fields": fields})
		return string(encoded)
	}
	switch {
	case kind == "access" && format == "nginx":
		return "192.0.2.1 - - [15/Jan/2025:10:30:45 +0000] \"GET / HTTP/1.1\" 200 128"
	case kind == "access":
		return "192.0.2.1 - - [15/Jan/2025:10:30:45 +0000] \"GET / HTTP/1.1\" 200 128 \"-\" \"Example Browser\""
	case kind == "security" && format == "cef":
		return "CEF:0|usenexus|server|1|sample.event|INFO|5|msg=" + message
	case kind == "security" && format == "syslog":
		return "<134>1 2025-01-15T10:30:45Z example.test usenexus - - - " + message
	case kind == "security":
		return "2025-01-15T10:30:45Z [security] " + message
	default:
		return "2025-01-15T10:30:45Z [INFO] " + message
	}
}

func (a *App) adminLogToolsAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	path := r.URL.Path
	switch {
	case strings.HasSuffix(path, "/logs/settings"):
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": a.logSettingsResponse()})
			return
		}
		if r.Method != http.MethodPatch {
			w.Header().Set("Allow", "GET, PATCH")
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH for log settings.")
			return
		}
		var request struct {
			Log map[string]any `json:"log"`
		}
		if newRequestJSONDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&request) != nil || request.Log == nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "log must be an object.")
			return
		}
		patch := adminLogPatch(request.Log)
		if err := validateAdminLogPatch(patch); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		if a.ConfigPath == "" {
			writeAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Configuration path is unavailable.")
			return
		}
		logs := a.configSnapshot().Server.Logs
		applyAdminLogPatch(&logs, patch)
		if err := config.ValidateRemoteLogs(logs.Remote); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		if err := config.SaveServerLogSettings(a.ConfigPath, logs); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Log settings could not be saved.")
			return
		}
		if _, err := a.reloadConfiguration(r.Context(), a.ConfigPath); err != nil {
			writeAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Log settings were saved but could not be applied.")
			return
		}
		a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"changed_keys": patch.keys()}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": a.logSettingsResponse()})
		return
	case strings.HasSuffix(path, "/logs/security/fail2ban"):
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET to generate Fail2ban rules.")
			return
		}
		f, j, err := a.fail2banContents()
		if err != nil {
			writeAPIError(w, http.StatusConflict, "CONFLICT", err.Error())
			return
		}
		if part := r.URL.Query().Get("part"); part != "" {
			content, name := "", ""
			switch part {
			case "filter":
				content, name = f, "usenexus.conf"
			case "jail":
				content, name = j, "usenexus.local"
			default:
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "part must be filter or jail.")
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
			_, _ = io.WriteString(w, content)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"filter": map[string]string{"file": "usenexus.conf", "install_to": "/etc/fail2ban/filter.d/", "content": f}, "jail": map[string]string{"file": "usenexus.local", "install_to": "/etc/fail2ban/jail.d/", "content": j}})
	case strings.HasSuffix(path, "/logs/test-format"):
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use POST to render a sample.")
			return
		}
		var body struct {
			Kind   string `json:"kind"`
			Type   string `json:"type"`
			Custom string `json:"custom"`
		}
		if newRequestJSONDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body) != nil {
			writeAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Request body is invalid.")
			return
		}
		if err := config.ValidateLogFormatSelection(body.Kind, body.Type, body.Custom); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		line := renderLogFormatSample(body.Kind, body.Type, body.Custom)
		writeJSON(w, http.StatusOK, map[string]string{"kind": body.Kind, "type": body.Type, "line": line})
	default:
		if strings.Contains(path, "/logs/") && strings.HasSuffix(path, "/export") {
			a.exportAdminLog(w, r, a.LogDir, true)
			return
		}
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Log tool route was not found.")
	}
	_ = admin
}

func validateAdminLogPatch(patch adminLogPatch) error {
	for key, value := range patch {
		switch key {
		case "access", "server", "error", "audit", "security", "debug":
			obj, ok := value.(map[string]any)
			if !ok {
				return fmt.Errorf("log.%s must be an object", key)
			}
			for field, v := range obj {
				if field != "type" && (key != "access" || field != "custom") && (key != "audit" || field != "compress") {
					return fmt.Errorf("unknown key log.%s.%s", key, field)
				}
				if field == "type" {
					format, ok := v.(string)
					if !ok || !containsString(adminLogAllowedTypes[key], format) {
						return fmt.Errorf("log.%s.type is unsupported", key)
					}
				}
				if field == "custom" {
					if _, ok := v.(string); !ok {
						return fmt.Errorf("log.access.custom must be a string")
					}
				}
				if field == "compress" && v != nil {
					if _, ok := v.(bool); !ok {
						return fmt.Errorf("log.audit.compress must be a boolean or null")
					}
				}
			}
		case "custom":
			if _, ok := value.(string); !ok {
				return fmt.Errorf("log.custom must be a string")
			}
		case "compress":
			if _, ok := value.(bool); !ok {
				return fmt.Errorf("log.compress must be a boolean")
			}
		case "syslog":
			obj, ok := value.(map[string]any)
			if !ok {
				return fmt.Errorf("log.syslog must be an object")
			}
			for field, v := range obj {
				switch field {
				case "enabled", "forward_debug", "tls_verify_peer":
					if _, ok := v.(bool); !ok {
						return fmt.Errorf("log.syslog.%s must be a boolean", field)
					}
				case "address", "transport", "app_name", "facility", "tls_ca_file", "tls_client_cert_file", "tls_client_key_file":
					if _, ok := v.(string); !ok {
						return fmt.Errorf("log.syslog.%s must be a string", field)
					}
				default:
					return fmt.Errorf("unknown key log.syslog.%s", field)
				}
			}
		default:
			return fmt.Errorf("unknown key log.%s", key)
		}
	}
	return nil
}
