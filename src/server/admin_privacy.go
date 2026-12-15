package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"gopkg.in/yaml.v3"
)

type adminPrivacyPageData struct {
	CSRF             string
	Action           string
	Message          string
	Settings         config.PrivacyConfig
	Sharing          string
	Services         string
	CookieCategories map[string]config.PrivacyCookieConfig
}

var adminPrivacyTemplate = template.Must(template.New("admin-privacy").Funcs(template.FuncMap{"privacyCheck": func(name, label string, checked bool) template.HTML {
	check := ""
	if checked {
		check = " checked"
	}
	return template.HTML(`<input type="hidden" name="` + template.HTMLEscapeString(name) + `" value="false"><label><input type="checkbox" name="` + template.HTMLEscapeString(name) + `" value="true"` + check + `> ` + template.HTMLEscapeString(label) + `</label>`)
}}).Parse(`<section class="section-card" aria-labelledby="privacy-heading"><h2 id="privacy-heading">Privacy and consent settings</h2><p>Configure the privacy disclosures and controls shown to visitors.</p>{{if .Message}}<p class="alert alert-info" role="status">{{.Message}}</p>{{end}}<form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}">
<fieldset><legend>Data practices</legend>{{privacyCheck "server.privacy.data.sold" "Data is sold" .Settings.Data.Sold}}<label for="privacy-sharing">Data sharing disclosures (JSON array)</label><textarea class="input long-string" id="privacy-sharing" name="server.privacy.data.sharing" rows="8" spellcheck="false">{{.Sharing}}</textarea><p>Each item has condition, when, and data fields.</p>{{privacyCheck "server.privacy.data.stored_on_server" "Data is stored on this server" .Settings.Data.StoredOnServer}}</fieldset>
<fieldset><legend>Retention and user rights</legend><label for="privacy-retention">Retention period</label><textarea class="input" id="privacy-retention" name="server.privacy.retention.period" rows="3">{{.Settings.Retention.Period}}</textarea>{{privacyCheck "server.privacy.retention.export_available" "Data export is available" .Settings.Retention.ExportAvailable}}{{privacyCheck "server.privacy.retention.deletion_available" "Data deletion is available" .Settings.Retention.DeletionAvailable}}</fieldset>
<fieldset><legend>Consent notice</legend>{{privacyCheck "server.privacy.consent.show_until_acknowledged" "Show notice until acknowledged" .Settings.Consent.ShowUntilAcknowledged}}<label for="privacy-message">Consent message</label><textarea class="input" id="privacy-message" name="server.privacy.consent.message" rows="4">{{.Settings.Consent.Message}}</textarea><label for="privacy-message-sold">Consent message when data is sold</label><textarea class="input" id="privacy-message-sold" name="server.privacy.consent.message_if_sold" rows="4">{{.Settings.Consent.MessageIfSold}}</textarea><label for="privacy-policy-text">Policy link label</label><input class="input" id="privacy-policy-text" name="server.privacy.consent.policy.text" value="{{.Settings.Consent.Policy.Text}}"><label for="privacy-policy-url">Policy URL (HTTPS or site path)</label><input class="input long-string" id="privacy-policy-url" name="server.privacy.consent.policy.url" value="{{.Settings.Consent.Policy.URL}}"><label for="privacy-policy-version">Policy version</label><input class="input" id="privacy-policy-version" name="server.privacy.consent.policy.version" value="{{.Settings.Consent.Policy.Version}}"><label for="privacy-decline">Decline button label</label><input class="input" id="privacy-decline" name="server.privacy.consent.buttons.decline" value="{{.Settings.Consent.Buttons.Decline}}"><label for="privacy-accept">Accept button label</label><input class="input" id="privacy-accept" name="server.privacy.consent.buttons.accept" value="{{.Settings.Consent.Buttons.Accept}}">{{privacyCheck "server.privacy.consent.show_preferences" "Show preferences control" .Settings.Consent.ShowPreferences}}<label for="privacy-preferences-text">Preferences control label</label><input class="input" id="privacy-preferences-text" name="server.privacy.consent.preferences_text" value="{{.Settings.Consent.PreferencesText}}"></fieldset>
<fieldset><legend>Cookie categories</legend><input type="hidden" name="server.privacy.cookies.essential.enabled" value="true"><label><input type="checkbox" checked disabled> Essential cookies (always enabled)</label><label for="privacy-essential-description">Essential cookie description</label><textarea class="input" id="privacy-essential-description" name="server.privacy.cookies.essential.description" rows="3">{{.Settings.Cookies.Essential.Description}}</textarea><label for="privacy-preferences-description">Preferences cookie description</label><textarea class="input" id="privacy-preferences-description" name="server.privacy.cookies.preferences.description" rows="3">{{.Settings.Cookies.Preferences.Description}}</textarea>{{privacyCheck "server.privacy.cookies.preferences.enabled" "Enable preferences cookies" .Settings.Cookies.Preferences.Enabled}}<label for="privacy-analytics-description">Analytics cookie description</label><textarea class="input" id="privacy-analytics-description" name="server.privacy.cookies.analytics.description" rows="3">{{.Settings.Cookies.Analytics.Description}}</textarea>{{privacyCheck "server.privacy.cookies.analytics.enabled" "Enable analytics cookies" .Settings.Cookies.Analytics.Enabled}}{{range $category, $cookie := .CookieCategories}}<label for="privacy-{{$category}}-not-sold">{{$category}} description suffix when data is not sold</label><textarea class="input" id="privacy-{{$category}}-not-sold" name="server.privacy.cookies.{{$category}}.description_suffix_not_sold" rows="2">{{$cookie.DescriptionSuffixNotSold}}</textarea><label for="privacy-{{$category}}-sold">{{$category}} description suffix when data is sold</label><textarea class="input" id="privacy-{{$category}}-sold" name="server.privacy.cookies.{{$category}}.description_suffix_sold" rows="2">{{$cookie.DescriptionSuffixSold}}</textarea>{{end}}</fieldset>
<fieldset><legend>Third-party services</legend><label for="privacy-services">Services (JSON array)</label><textarea class="input long-string" id="privacy-services" name="server.privacy.third_party.services" rows="8" spellcheck="false">{{.Services}}</textarea><p>Each item has name, purpose, data_sent, and policy_url.</p></fieldset>
<fieldset><legend>Report privacy</legend>{{privacyCheck "server.privacy.hash_report_ips" "Hash IP addresses in reports" .Settings.HashReportIPs}}</fieldset><button class="btn btn-primary" type="submit">Save privacy settings</button></form></section>`))

func (a *App) adminPrivacyPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	settings := a.configSnapshot().Server.Privacy
	message := r.URL.Query().Get("status")
	status := http.StatusOK
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 1<<20); err != nil || !a.validSessionCSRF(r, session) {
			a.renderAdminPrivacy(w, r, settings, "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		updated, err := parseAdminPrivacyForm(r, settings)
		if err == nil {
			err = config.ValidatePrivacySettings(updated)
		}
		if err != nil {
			a.renderAdminPrivacy(w, r, updated, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		if err = config.SavePrivacySettings(a.ConfigPath, updated); err != nil {
			a.renderAdminPrivacy(w, r, updated, "Privacy settings could not be saved.", http.StatusServiceUnavailable)
			return
		}
		keys := changedPrivacyKeys(settings, updated)
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Privacy = updated })
		a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"changed_keys": keys}})
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/privacy?status="+url.QueryEscape("Privacy settings saved."), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.renderAdminPrivacy(w, r, settings, message, status)
}

func (a *App) renderAdminPrivacy(w http.ResponseWriter, r *http.Request, settings config.PrivacyConfig, message string, status int) {
	csrf := ""
	if session, _, ok := a.currentAdmin(r); ok {
		if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
			csrf = cookie.Value
		}
	}
	sharingValues := settings.Data.Sharing
	if sharingValues == nil {
		sharingValues = []config.PrivacySharing{}
	}
	serviceValues := settings.ThirdParty.Services
	if serviceValues == nil {
		serviceValues = []config.PrivacyThirdPartyService{}
	}
	sharing, _ := json.MarshalIndent(sharingValues, "", "  ")
	services, _ := json.MarshalIndent(serviceValues, "", "  ")
	data := adminPrivacyPageData{CSRF: csrf, Action: "/server/" + a.configSnapshot().Server.AdminPath + "/privacy", Message: message, Settings: settings, Sharing: string(sharing), Services: string(services), CookieCategories: map[string]config.PrivacyCookieConfig{"essential": settings.Cookies.Essential, "preferences": settings.Cookies.Preferences, "analytics": settings.Cookies.Analytics}}
	var body bytes.Buffer
	if err := adminPrivacyTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	page := userPageData{Title: "Privacy and consent", Body: template.HTML(body.String())}
	a.writeAdminUserForm(w, r, page, status)
}

func parseAdminPrivacyForm(r *http.Request, current config.PrivacyConfig) (config.PrivacyConfig, error) {
	var update config.PrivacyConfig
	if err := decodeFormJSON(r.FormValue("server.privacy.data.sharing"), &update.Data.Sharing); err != nil {
		return update, errors.New("server.privacy.data.sharing must be a valid JSON array")
	}
	if err := decodeFormJSON(r.FormValue("server.privacy.third_party.services"), &update.ThirdParty.Services); err != nil {
		return update, errors.New("server.privacy.third_party.services must be a valid JSON array")
	}
	for name, target := range map[string]*bool{"server.privacy.data.sold": &update.Data.Sold, "server.privacy.data.stored_on_server": &update.Data.StoredOnServer, "server.privacy.retention.export_available": &update.Retention.ExportAvailable, "server.privacy.retention.deletion_available": &update.Retention.DeletionAvailable, "server.privacy.consent.show_until_acknowledged": &update.Consent.ShowUntilAcknowledged, "server.privacy.consent.show_preferences": &update.Consent.ShowPreferences, "server.privacy.cookies.preferences.enabled": &update.Cookies.Preferences.Enabled, "server.privacy.cookies.analytics.enabled": &update.Cookies.Analytics.Enabled, "server.privacy.hash_report_ips": &update.HashReportIPs} {
		value := r.Form[name]
		if len(value) == 0 {
			return update, errors.New(name + " is required")
		}
		parsed, err := strconvParseBool(value[len(value)-1])
		if err != nil {
			return update, errors.New(name + " must be true or false")
		}
		*target = parsed
	}
	update.Cookies.Essential.Enabled = true
	update.Retention.Period = r.FormValue("server.privacy.retention.period")
	update.Consent.Message = r.FormValue("server.privacy.consent.message")
	update.Consent.MessageIfSold = r.FormValue("server.privacy.consent.message_if_sold")
	update.Consent.Policy.Text = r.FormValue("server.privacy.consent.policy.text")
	update.Consent.Policy.URL = r.FormValue("server.privacy.consent.policy.url")
	update.Consent.Policy.Version = r.FormValue("server.privacy.consent.policy.version")
	update.Consent.Buttons.Decline = r.FormValue("server.privacy.consent.buttons.decline")
	update.Consent.Buttons.Accept = r.FormValue("server.privacy.consent.buttons.accept")
	update.Consent.PreferencesText = r.FormValue("server.privacy.consent.preferences_text")
	for category, cookie := range map[string]*config.PrivacyCookieConfig{"essential": &update.Cookies.Essential, "preferences": &update.Cookies.Preferences, "analytics": &update.Cookies.Analytics} {
		p := "server.privacy.cookies." + category + "."
		cookie.Description = r.FormValue(p + "description")
		cookie.DescriptionSuffixNotSold = r.FormValue(p + "description_suffix_not_sold")
		cookie.DescriptionSuffixSold = r.FormValue(p + "description_suffix_sold")
	}
	_ = current
	return update, nil
}

func decodeFormJSON(value string, target any) error {
	decoder := json.NewDecoder(strings.NewReader(value))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); errors.Is(err, io.EOF) {
		return nil
	} else if err != nil {
		return err
	}
	return errors.New("extra JSON content")
}
func strconvParseBool(value string) (bool, error) {
	if value == "true" || value == "1" || value == "on" {
		return true, nil
	}
	if value == "false" || value == "0" || value == "" {
		return false, nil
	}
	return false, errors.New("invalid boolean")
}

func (a *App) adminPrivacyAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": a.configSnapshot().Server.Privacy})
		return
	case http.MethodPatch:
		if token.Scope == "read" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
			return
		}
		var settings config.PrivacyConfig
		if err := decodeAdminJSON(w, r, 1<<20, &settings); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid privacy settings object is required.")
			return
		}
		if err := config.ValidatePrivacySettings(settings); err != nil {
			writeAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", err.Error())
			return
		}
		old := a.configSnapshot().Server.Privacy
		if err := config.SavePrivacySettings(a.ConfigPath, settings); err != nil {
			writeAPIError(w, http.StatusServiceUnavailable, "SAVE_FAILED", "Privacy settings could not be saved.")
			return
		}
		keys := changedPrivacyKeys(old, settings)
		a.updateConfig(func(cfg *appConfig) { cfg.Server.Privacy = settings })
		a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"changed_keys": keys}})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": settings})
		return
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func changedPrivacyKeys(before, after config.PrivacyConfig) []string {
	oldJSON, _ := yaml.Marshal(before)
	newJSON, _ := yaml.Marshal(after)
	var oldValue, newValue map[string]any
	_ = yaml.Unmarshal(oldJSON, &oldValue)
	_ = yaml.Unmarshal(newJSON, &newValue)
	keys := make([]string, 0)
	collectPrivacyChanges("server.privacy", oldValue, newValue, &keys)
	sort.Strings(keys)
	return keys
}

func collectPrivacyChanges(prefix string, before, after any, keys *[]string) {
	oldMap, oldOK := before.(map[string]any)
	newMap, newOK := after.(map[string]any)
	if oldOK && newOK {
		all := make(map[string]struct{}, len(oldMap)+len(newMap))
		for key := range oldMap {
			all[key] = struct{}{}
		}
		for key := range newMap {
			all[key] = struct{}{}
		}
		for key := range all {
			collectPrivacyChanges(prefix+"."+key, oldMap[key], newMap[key], keys)
		}
		return
	}
	oldJSON, _ := json.Marshal(before)
	newJSON, _ := json.Marshal(after)
	if string(oldJSON) != string(newJSON) {
		*keys = append(*keys, prefix)
	}
}
