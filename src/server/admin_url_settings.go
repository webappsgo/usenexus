package server

import (
	"bytes"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

var adminURLSettingsTemplate = template.Must(template.New("url-settings").Parse(`<section class="section-card"><h2>URL detection</h2>{{if .Message}}<p role="status">{{.Message}}</p>{{end}}{{if .Error}}<p class="alert alert-error" role="alert">{{.Error}}</p>{{end}}<form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label><input type="hidden" name="learning" value="0"><input type="checkbox" name="learning" value="1"{{if .Settings.Learning}} checked{{end}}> Learn domains from trusted proxies</label><label for="url-min-samples">Minimum samples <input class="input" id="url-min-samples" type="number" min="1" max="10000" name="min_samples" value="{{.Settings.MinSamples}}" required></label><label for="url-sample-window">Sample window <input class="input" id="url-sample-window" name="sample_window" value="{{.Settings.SampleWindow}}" required></label><label><input type="hidden" name="log_changes" value="0"><input type="checkbox" name="log_changes" value="1"{{if .Settings.LogChanges}} checked{{end}}> Log domain changes</label><label><input type="hidden" name="live_reload" value="0"><input type="checkbox" name="live_reload" value="1"{{if .Settings.LiveReload}} checked{{end}}> Apply changes without restart</label><label for="public-origin">Public origin for activation links <input class="input" id="public-origin" name="public_origin" type="url" value="{{.PublicOrigin}}" placeholder="https://news.example.org"></label><p>Leave the origin empty to use the configured domain and detected scheme.</p><h3>Detected domains</h3>{{if .Domains}}<ul>{{range .Domains}}<li><code>{{.}}</code></li>{{end}}</ul>{{else}}<p>No domains have been detected.</p>{{end}}<p>Inferred wildcard: <code>{{if .Wildcard}}{{.Wildcard}}{{else}}none{{end}}</code></p>{{if .SchemeNotice}}<p class="alert alert-info">Links are built as http: set server.public_origin to your https origin if your proxy terminates TLS.</p>{{end}}<button class="btn btn-primary" type="submit">Save URL settings</button></form></section>`))

type adminURLSettingsPageData struct {
	Settings     config.URLDetectionConfig
	PublicOrigin string
	Domains      []string
	Wildcard     string
	SchemeNotice bool
	CSRF         string
	Action       string
	Message      string
	Error        string
}

func (a *App) adminURLSettingsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	cfg := a.configSnapshot()
	settings, publicOrigin := cfg.Server.URLDetection, cfg.Server.PublicOrigin
	if r.Method == http.MethodPost {
		previousSettings, previousOrigin := settings, publicOrigin
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
			a.renderAdminURLSettingsPage(w, r, session, settings, publicOrigin, "", "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		settings.Learning = formCheckbox(r, "learning")
		settings.LogChanges = formCheckbox(r, "log_changes")
		settings.LiveReload = formCheckbox(r, "live_reload")
		settings.MinSamples, _ = strconv.Atoi(strings.TrimSpace(r.FormValue("min_samples")))
		settings.SampleWindow = strings.TrimSpace(r.FormValue("sample_window"))
		publicOrigin = strings.TrimSpace(r.FormValue("public_origin"))
		if err := config.ValidateURLDetectionSettings(settings); err != nil {
			a.renderAdminURLSettingsPage(w, r, session, settings, publicOrigin, "", err.Error(), http.StatusUnprocessableEntity)
			return
		}
		if err := config.ValidatePublicOrigin(publicOrigin); err != nil {
			a.renderAdminURLSettingsPage(w, r, session, settings, publicOrigin, "", err.Error(), http.StatusUnprocessableEntity)
			return
		}
		if a.ConfigPath == "" {
			a.renderAdminURLSettingsPage(w, r, session, settings, publicOrigin, "", "Server configuration path is unavailable.", http.StatusServiceUnavailable)
			return
		}
		if err := config.SaveURLSettings(a.ConfigPath, settings, publicOrigin); err != nil {
			a.renderAdminURLSettingsPage(w, r, session, settings, publicOrigin, "", "URL settings could not be saved.", http.StatusServiceUnavailable)
			return
		}
		a.updateConfig(func(current *appConfig) {
			current.Server.URLDetection = settings
			current.Server.PublicOrigin = publicOrigin
		})
		a.learnedOriginsMu.Lock()
		a.learnedOriginsAt = time.Time{}
		a.learnedOriginsMu.Unlock()
		changedKeys := changedURLSettingKeys(previousSettings, previousOrigin, settings, publicOrigin)
		a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "config", "id": "server.url_detection"}, Details: map[string]any{"keys": changedKeys}, Result: "success"})
		http.Redirect(w, r, r.URL.Path+"?status="+url.QueryEscape("URL settings saved."), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	a.renderAdminURLSettingsPage(w, r, session, settings, publicOrigin, r.URL.Query().Get("status"), "", http.StatusOK)
}

func (a *App) renderAdminURLSettingsPage(w http.ResponseWriter, r *http.Request, session store.Session, settings config.URLDetectionConfig, publicOrigin, message, problem string, status int) {
	csrf := ""
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = cookie.Value
	}
	domains := a.detectedDomains(r)
	data := adminURLSettingsPageData{Settings: settings, PublicOrigin: publicOrigin, Domains: domains, Wildcard: inferredDomainWildcard(domainListForMode(os.Getenv("DOMAIN"), a.configSnapshot().Server.Mode)), SchemeNotice: a.needsHTTPSOriginNotice(r), CSRF: csrf, Action: "/server/" + a.configSnapshot().Server.AdminPath + "/url", Message: message, Error: problem}
	var body strings.Builder
	if err := adminURLSettingsTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "URL detection", Body: template.HTML(body.String())}, status)
}

func (a *App) detectedDomains(r *http.Request) []string {
	set := make(map[string]struct{})
	for _, host := range domainListForMode(os.Getenv("DOMAIN"), a.configSnapshot().Server.Mode) {
		set[host] = struct{}{}
	}
	for _, host := range a.learnedOriginHosts(r.Context()) {
		set[host] = struct{}{}
	}
	domains := make([]string, 0, len(set))
	for host := range set {
		domains = append(domains, host)
	}
	sort.Strings(domains)
	return domains
}

func inferredDomainWildcard(domains []string) string {
	if base := domainWildcardBase(domains); base != "" {
		return "*." + base
	}
	return ""
}

func (a *App) needsHTTPSOriginNotice(r *http.Request) bool {
	if strings.HasPrefix(strings.ToLower(a.configSnapshot().Server.PublicOrigin), "https://") {
		return false
	}
	return a.schemeWithoutRequest(r.Context()) == "http"
}

type urlSettingsPatch struct {
	Learning     *bool   `json:"learning"`
	MinSamples   *int    `json:"min_samples"`
	SampleWindow *string `json:"sample_window"`
	LogChanges   *bool   `json:"log_changes"`
	LiveReload   *bool   `json:"live_reload"`
}

func (a *App) adminURLSettingsAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	cfg := a.configSnapshot()
	settings, publicOrigin := cfg.Server.URLDetection, cfg.Server.PublicOrigin
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": urlSettingsResponse(settings, publicOrigin, a.detectedDomains(r), inferredDomainWildcard(domainListForMode(os.Getenv("DOMAIN"), cfg.Server.Mode)))}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not allowed.")
		return
	}
	if token.Scope == "read" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
		return
	}
	previousSettings, previousOrigin := settings, publicOrigin
	var body map[string]json.RawMessage
	if err := decodeAdminJSON(w, r, 8192, &body); err != nil || body == nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid URL settings object is required.")
		return
	}
	for key := range body {
		if key != "url_detection" && key != "public_origin" {
			writeAPIError(w, http.StatusBadRequest, "UNKNOWN_SETTING", "Unknown or readonly URL setting: "+key)
			return
		}
	}
	if raw, exists := body["url_detection"]; exists {
		var patch map[string]json.RawMessage
		if err := json.Unmarshal(raw, &patch); err != nil || patch == nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "url_detection must be an object.")
			return
		}
		var values urlSettingsPatch
		for key, value := range patch {
			if key != "learning" && key != "min_samples" && key != "sample_window" && key != "log_changes" && key != "live_reload" {
				writeAPIError(w, http.StatusBadRequest, "UNKNOWN_SETTING", "Unknown or readonly URL setting: url_detection."+key)
				return
			}
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid value for url_detection."+key)
				return
			}
			if err := json.Unmarshal(value, map[string]any{"learning": &values.Learning, "min_samples": &values.MinSamples, "sample_window": &values.SampleWindow, "log_changes": &values.LogChanges, "live_reload": &values.LiveReload}[key]); err != nil {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid value for url_detection."+key)
				return
			}
		}
		if values.Learning != nil {
			settings.Learning = *values.Learning
		}
		if values.MinSamples != nil {
			settings.MinSamples = *values.MinSamples
		}
		if values.SampleWindow != nil {
			settings.SampleWindow = strings.TrimSpace(*values.SampleWindow)
		}
		if values.LogChanges != nil {
			settings.LogChanges = *values.LogChanges
		}
		if values.LiveReload != nil {
			settings.LiveReload = *values.LiveReload
		}
	}
	if raw, exists := body["public_origin"]; exists {
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &publicOrigin) != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "public_origin must be a string.")
			return
		}
		publicOrigin = strings.TrimSpace(publicOrigin)
	}
	if err := config.ValidateURLDetectionSettings(settings); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}
	if err := config.ValidatePublicOrigin(publicOrigin); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}
	if a.ConfigPath == "" {
		writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Server configuration path is unavailable.")
		return
	}
	if err := config.SaveURLSettings(a.ConfigPath, settings, publicOrigin); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.updateConfig(func(current *appConfig) {
		current.Server.URLDetection = settings
		current.Server.PublicOrigin = publicOrigin
	})
	a.learnedOriginsMu.Lock()
	a.learnedOriginsAt = time.Time{}
	a.learnedOriginsMu.Unlock()
	changedKeys := changedURLSettingKeys(previousSettings, previousOrigin, settings, publicOrigin)
	a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "config", "id": "server.url_detection"}, Details: map[string]any{"keys": changedKeys}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": urlSettingsResponse(settings, publicOrigin, a.detectedDomains(r), inferredDomainWildcard(domainListForMode(os.Getenv("DOMAIN"), cfg.Server.Mode)))}})
}

func urlSettingsResponse(settings config.URLDetectionConfig, publicOrigin string, domains []string, wildcard string) map[string]any {
	return map[string]any{"url_detection": settings, "public_origin": publicOrigin, "detected_domains": domains, "inferred_wildcard": wildcard}
}

func changedURLSettingKeys(before config.URLDetectionConfig, beforeOrigin string, after config.URLDetectionConfig, afterOrigin string) []string {
	keys := make([]string, 0, 6)
	if before.Learning != after.Learning {
		keys = append(keys, "server.url_detection.learning")
	}
	if before.MinSamples != after.MinSamples {
		keys = append(keys, "server.url_detection.min_samples")
	}
	if before.SampleWindow != after.SampleWindow {
		keys = append(keys, "server.url_detection.sample_window")
	}
	if before.LogChanges != after.LogChanges {
		keys = append(keys, "server.url_detection.log_changes")
	}
	if before.LiveReload != after.LiveReload {
		keys = append(keys, "server.url_detection.live_reload")
	}
	if beforeOrigin != afterOrigin {
		keys = append(keys, "server.public_origin")
	}
	sort.Strings(keys)
	return keys
}
