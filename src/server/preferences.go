package server

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
)

const preferenceMaxAge = 31536000
const preferenceCookiePrefix = "usenexus_pref_"

var preferenceKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
var preferenceValuePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

type cookieConsent struct {
	Essential   bool  `json:"essential"`
	Preferences bool  `json:"preferences"`
	Analytics   bool  `json:"analytics"`
	Timestamp   int64 `json:"timestamp"`
}

type preferenceResult struct {
	Theme           string            `json:"theme"`
	Lang            string            `json:"lang"`
	Prefs           map[string]string `json:"prefs"`
	Applied         []string          `json:"applied"`
	Ignored         []string          `json:"ignored"`
	ConsentRequired bool              `json:"consent_required,omitempty"`
	URL             string            `json:"url,omitempty"`
	Code            string            `json:"code,omitempty"`
}

var preferencesPageTemplate = template.Must(template.New("preferences").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html><html lang="{{.PageLang}}" dir="{{.PageDir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><title>{{t .PageLang "Preferences · usenexus"}}</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/public.css">{{.Tracking}}</head><body><a class="skip-link" href="#main-content">{{t .PageLang "Skip to main content"}}</a><a class="skip-link" href="#main-navigation">{{t .PageLang "Skip to navigation"}}</a>{{.AnnouncementBanners}}<input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="{{t .PageLang "Toggle navigation"}}"><header class="site-header"><a href="/" class="site-brand">usenexus</a><nav id="main-navigation" class="nav-links" aria-label="{{t .PageLang "Main navigation"}}"><a class="nav-link" href="/">{{t .PageLang "Home"}}</a><a class="nav-link" href="/groups">{{t .PageLang "Groups"}}</a></nav><label for="nav-toggle" class="nav-toggle" aria-label="{{t .PageLang "Toggle navigation"}}">☰</label><div class="site-header-actions"><a href="/server/preferences" class="site-header-link" aria-current="page" aria-label="{{t .PageLang "common.preferences"}}">{{t .PageLang "common.preferences"}}</a></div>{{.HeaderHTML}}</header><div class="nav-panel" id="nav-panel"><label for="nav-toggle" class="nav-close" aria-label="{{t .PageLang "Close menu"}}">Close</label><a class="nav-link" href="/">{{t .PageLang "Home"}}</a><a class="nav-link" href="/groups">{{t .PageLang "Groups"}}</a></div><label for="nav-toggle" class="nav-overlay"></label><main id="main-content" class="site-main"><div class="container container-sm"><header class="page-header"><h1 class="page-title">{{t .PageLang "common.preferences"}}</h1><p class="page-lead">{{t .PageLang "Manage appearance, language, privacy, and this site's optional cookies."}}</p></header>{{if .Notice}}<p class="alert alert-info" role="status">{{tr .PageLang .Notice}}</p>{{end}}<form method="post" action="/server/preferences"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><section class="section-card" id="language" aria-labelledby="appearance-heading"><h2 id="appearance-heading">{{t .PageLang "Appearance"}}</h2><label for="theme">{{t .PageLang "Theme"}}</label><select id="theme" class="input" name="theme"><option value="dark"{{if eq .Theme "dark"}} selected{{end}}>{{t .PageLang "Dark"}}</option><option value="light"{{if eq .Theme "light"}} selected{{end}}>{{t .PageLang "Light"}}</option><option value="auto"{{if eq .Theme "auto"}} selected{{end}}>{{t .PageLang "Automatic"}}</option></select><label for="lang">{{t .PageLang "Language"}}</label><select id="lang" class="input" name="lang">{{range .Languages}}<option value="{{.Code}}" lang="{{.LanguageCode}}" dir="{{.Direction}}"{{if eq $.Lang .Code}} selected{{end}}>{{.Name}}</option>{{end}}</select></section><section class="section-card" aria-labelledby="cookies-heading"><h2 id="cookies-heading">{{t .PageLang "Cookie preferences"}}</h2><input type="hidden" name="consent_form" value="1"><fieldset><legend>{{t .PageLang "Optional cookie categories"}}</legend><label><input type="checkbox" name="consent_preferences" value="true"{{if .Consent.Preferences}} checked{{end}}> {{t .PageLang "Preferences cookies"}}</label><label><input type="checkbox" name="consent_analytics" value="true"{{if .Consent.Analytics}} checked{{end}}> {{t .PageLang "Analytics cookies"}}</label></fieldset>{{if .Sold}}<fieldset><legend>{{t .PageLang "Privacy choices"}}</legend><label><input type="checkbox" name="ccpa_opt_out" value="true"{{if .CCPAOptOut}} checked{{end}}> {{t .PageLang "Do Not Sell or Share My Personal Information"}}</label></fieldset>{{end}}</section><div class="form-actions"><button class="btn btn-primary" type="submit" name="action" value="save">{{t .PageLang "Save"}}</button><a class="btn btn-secondary" href="{{.CancelURL}}">{{t .PageLang "Cancel"}}</a><button class="btn btn-ghost" type="button" popovertarget="reset-popover">{{t .PageLang "Reset"}}</button></div><section id="reset-popover" class="modal" popover aria-labelledby="reset-heading"><h2 id="reset-heading">{{t .PageLang "Erase site preferences?"}}</h2><p>{{t .PageLang "This erases this site's theme, language, preference, cookie-consent, privacy-choice, build-stamp, and other noncredential site data, and clears this site's browser storage. Your sign-in, security, and other credential cookies are kept."}}</p><div class="modal-actions"><button class="btn btn-danger" type="submit" name="action" value="reset">{{t .PageLang "Erase everything"}}</button><button class="btn btn-secondary" type="button" popovertarget="reset-popover" popovertargetaction="hide">{{t .PageLang "Keep preferences"}}</button></div></section></form><section class="section-card" aria-labelledby="more-preferences-heading"><h2 id="more-preferences-heading">{{t .PageLang "More preferences"}}</h2><ul class="hub-list">{{range .PreferencePages}}<li class="hub-item"><a class="hub-link" href="{{.Path}}"><span class="hub-title">{{t $.PageLang .Title}}</span><span class="hub-desc">{{t $.PageLang .Description}}</span></a></li>{{end}}</ul></section></div></main><footer class="site-footer">{{.FooterHTML}}<nav aria-label="{{t .PageLang "Footer"}}"><a href="/server/about">{{t .PageLang "About"}}</a><a href="/server/help">{{t .PageLang "Help"}}</a><a href="/server/privacy">{{t .PageLang "Privacy"}}</a><a href="/server/terms">{{t .PageLang "Terms"}}</a><a href="/server/preferences">{{t .PageLang "common.preferences"}}</a></nav><a href="/server/preferences#language">{{.LanguageName}}</a><span>usenexus</span></footer>
{{.TrackingNoscript}}
</body></html>`))

var preferencesSyncTemplate = template.Must(template.New("preferences-sync").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html><html lang="{{.PageLang}}" dir="{{.PageDir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><title>{{t .PageLang "Sync preferences · usenexus"}}</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/public.css">{{.Tracking}}</head><body><a class="skip-link" href="#main-content">{{t .PageLang "Skip to main content"}}</a><a class="skip-link" href="#main-navigation">{{t .PageLang "Skip to navigation"}}</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="{{t .PageLang "Toggle navigation"}}"><header class="site-header"><a href="/" class="site-brand">usenexus</a><nav id="main-navigation" class="nav-links" aria-label="{{t .PageLang "Main navigation"}}"><a class="nav-link" href="/">{{t .PageLang "Home"}}</a><a class="nav-link" href="/groups">{{t .PageLang "Groups"}}</a></nav><label for="nav-toggle" class="nav-toggle" aria-label="{{t .PageLang "Toggle navigation"}}">☰</label><div class="site-header-actions"><a href="/server/preferences" class="site-header-link">{{t .PageLang "common.preferences"}}</a><form class="theme-toggle-form" action="/server/preferences" method="post"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><input type="hidden" name="theme" value="{{.NextTheme}}"><button class="theme-button" type="submit" aria-label="Switch theme (currently {{.Theme}})" title="Switch theme">{{.ThemeIcon}}</button></form></div></header><div class="nav-panel" id="nav-panel"><label for="nav-toggle" class="nav-close" aria-label="{{t .PageLang "Close menu"}}">Close</label><a class="nav-link" href="/">{{t .PageLang "Home"}}</a><a class="nav-link" href="/groups">{{t .PageLang "Groups"}}</a></div><label for="nav-toggle" class="nav-overlay"></label><main id="main-content" class="site-main"><div class="container container-sm"><header class="page-header"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="/server/preferences">{{t .PageLang "← Preferences"}}</a></nav><h1 class="page-title">{{t .PageLang "Sync preferences"}}</h1><p>{{t .PageLang "Move your preferences to another device using a private URL or code."}}</p></header><section class="section-card" aria-labelledby="export-preferences-heading"><h2 id="export-preferences-heading">{{t .PageLang "Export preferences"}}</h2><p>{{t .PageLang "Preference URL"}}</p><p class="copy-value">{{.URL}}</p><p>{{t .PageLang "Preference code"}}</p><p class="copy-value">{{.Code}}</p></section><form method="post" action="/server/preferences/sync"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><section class="section-card" aria-labelledby="import-preferences-heading"><h2 id="import-preferences-heading">{{t .PageLang "Import preferences"}}</h2><label for="code">{{t .PageLang "Import a link, query string, or code"}}</label><input id="code" class="input" name="code" maxlength="2048" autocomplete="off"><button class="btn btn-primary" type="submit">{{t .PageLang "Import"}}</button></section></form></div></main><footer class="site-footer"><nav aria-label="{{t .PageLang "Footer"}}"><a href="/server/about">{{t .PageLang "About"}}</a><a href="/server/help">{{t .PageLang "Help"}}</a><a href="/server/privacy">{{t .PageLang "Privacy"}}</a><a href="/server/preferences">{{t .PageLang "common.preferences"}}</a></nav><span>usenexus</span></footer>
{{.TrackingNoscript}}
</body></html>`))

type preferenceLanguage struct {
	Code         string
	LanguageCode string
	Name         string
	Direction    string
}

type preferenceHubPage struct {
	Path, Title, Description string
}

func (a *App) preferenceHubPages() []preferenceHubPage {
	registered := a.registeredHubPages("/server/preferences")
	result := make([]preferenceHubPage, 0, len(registered))
	for _, page := range registered {
		result = append(result, preferenceHubPage{Path: page.Path, Title: page.TitleKey, Description: page.DescriptionKey})
	}
	return result
}

type requestLanguageContextKey struct{}

func (a *App) preferencesPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		if err := r.ParseForm(); err != nil || !a.validPreferenceCSRF(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "CSRF_FAILED", "message": "CSRF token validation failed"})
			return
		}
		if err := validatePreferenceConsentInput(r); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "Consent values must be valid booleans"})
			return
		}
		if r.FormValue("action") == "reset" {
			clearPreferenceCookies(w, r, a.configSnapshot().Server.Privacy.Data.Sold, securePreferenceRequest(a, r))
			a.setClearSiteData(w, "reset", "storage")
			w.Header().Set("Cache-Control", "no-store")
			redirectPreferences(w, preferenceRedirectTarget(r, "/"))
			return
		}
		values := requestValues(r, true)
		delete(values, "code")
		result := a.applyPreferences(w, r, values, true)
		target := preferenceRedirectTarget(r, "/")
		if result.ConsentRequired {
			target = addQuery(target, "consent_required", "1")
		}
		redirectPreferences(w, target)
		return
	}
	csrf := ensurePreferenceCSRF(w, r)
	consent := readCookieConsent(r)
	notice := ""
	if r.URL.Query().Get("consent_required") == "1" {
		notice = "Accept the Preferences cookie category before saving theme or language settings."
	}
	selectedLanguage := a.explicitPreferenceLanguage(r)
	pageLanguage := a.effectivePreferenceLanguage(r)
	supportedLanguages := a.availablePreferenceLanguages()
	languageName := pageLanguage
	for _, supported := range supportedLanguages {
		if supported.Code == pageLanguage {
			languageName = supported.NativeName
			break
		}
	}
	automaticName := i18n.Translate(pageLanguage, "common.automatic") + " (" + languageName + ")"
	languages := []preferenceLanguage{{Code: "", LanguageCode: pageLanguage, Name: automaticName, Direction: i18n.Direction(pageLanguage)}}
	for _, supported := range supportedLanguages {
		languages = append(languages, preferenceLanguage{Code: supported.Code, LanguageCode: supported.Code, Name: supported.NativeName, Direction: supported.Direction})
	}
	data := map[string]any{"Tracking": a.trackingScriptMarkup(r), "TrackingNoscript": a.trackingNoscriptMarkup(r), "Theme": preferenceTheme(r), "NextTheme": nextPreferenceTheme(preferenceTheme(r)), "ThemeIcon": themeIcon(preferenceTheme(r)), "Lang": selectedLanguage, "PageLang": pageLanguage, "PageDir": i18n.Direction(pageLanguage), "LanguageName": languageName, "Languages": languages, "Consent": consent, "CCPAOptOut": config.IsTruthy(cookieValue(r, "ccpa_opt_out")), "Sold": a.configSnapshot().Server.Privacy.Data.Sold, "CSRFToken": csrf, "Notice": notice, "CancelURL": preferenceRedirectTarget(r, "/"), "PreferencePages": a.preferenceHubPages(), "AnnouncementBanners": announcementBannersHTML([]*App{a}, r, csrf), "HeaderHTML": infoOperatorHTML([]*App{a}, r, "header"), "FooterHTML": infoOperatorHTML([]*App{a}, r, "footer")}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := preferencesPageTemplate.Execute(w, data); err != nil {
		return
	}
}

func (a *App) cookieConsentAction(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil || !a.validPreferenceCSRF(r) {
		http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
		return
	}
	previous := readCookieConsent(r)
	consent := cookieConsent{Essential: true, Timestamp: time.Now().Unix()}
	switch r.FormValue("choice") {
	case "accept":
		consent.Preferences, consent.Analytics = true, true
	case "decline":
	case "save":
		consent.Preferences = r.FormValue("consent_preferences") == "on"
		consent.Analytics = r.FormValue("consent_analytics") == "on"
	default:
		http.Error(w, "Choose a valid consent option.", http.StatusBadRequest)
		return
	}
	encoded, err := json.Marshal(consent)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(encoded)), Path: "/", MaxAge: preferenceMaxAge, Secure: securePreferenceRequest(a, r), SameSite: http.SameSiteLaxMode})
	if previous.Preferences && !consent.Preferences {
		for _, name := range []string{"theme", "lang"} {
			http.SetCookie(w, preferenceCookie(r, name, "", -1, securePreferenceRequest(a, r)))
		}
		for _, cookie := range r.Cookies() {
			if strings.HasPrefix(cookie.Name, preferenceCookiePrefix) {
				http.SetCookie(w, preferenceCookie(r, cookie.Name, "", -1, securePreferenceRequest(a, r)))
			}
		}
	}
	if previous.Analytics && !consent.Analytics {
		a.clearAnalyticsCookies(w, r)
	}
	if (previous.Preferences && !consent.Preferences) || (previous.Analytics && !consent.Analytics) {
		a.setClearSiteData(w, "consent_withdrawal", "cache", "storage")
	}
	a.recordAudit(r, audit.Entry{Event: "compliance.consent_updated", Category: "privacy", Severity: "info", Details: map[string]any{"consent_type": "cookie_categories", "preferences": consent.Preferences, "analytics": consent.Analytics}, Result: "success"})
	http.Redirect(w, r, preferenceRedirectTarget(r, "/"), http.StatusSeeOther)
}

var announcementIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func (a *App) dismissAnnouncement(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil || !a.validPreferenceCSRF(r) {
		http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
		return
	}
	id := r.FormValue("id")
	if !announcementIDPattern.MatchString(id) {
		http.Error(w, "Invalid announcement id.", http.StatusBadRequest)
		return
	}
	ids := strings.FieldsFunc(cookieValue(r, "dismissed_announcements"), func(char rune) bool { return char == ',' })
	found := false
	for _, existing := range ids {
		if existing == id {
			found = true
			break
		}
	}
	if !found {
		if len(ids) >= 32 {
			ids = ids[1:]
		}
		ids = append(ids, id)
	}
	value := strings.Join(ids, ",")
	if len(value) > 2048 {
		http.Error(w, "Dismissal list is too large.", http.StatusBadRequest)
		return
	}
	http.SetCookie(w, preferenceCookie(r, "dismissed_announcements", value, preferenceMaxAge, securePreferenceRequest(a, r)))
	http.Redirect(w, r, preferenceRedirectTarget(r, "/"), http.StatusSeeOther)
}

func (a *App) clearAnalyticsCookies(w http.ResponseWriter, r *http.Request) {
	for _, cookie := range r.Cookies() {
		if strings.HasPrefix(cookie.Name, "_ga") || strings.HasPrefix(cookie.Name, "_gid") || strings.HasPrefix(cookie.Name, "_gat") {
			http.SetCookie(w, preferenceCookie(r, cookie.Name, "", -1, securePreferenceRequest(a, r)))
		}
	}
}

func validatePreferenceConsentInput(r *http.Request) error {
	for _, key := range []string{"consent_form", "consent_preferences", "consent_analytics", "ccpa_opt_out"} {
		if _, err := config.ParseBool(r.FormValue(key), false); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) preferencesSyncPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		if err := r.ParseForm(); err != nil || !a.validPreferenceCSRF(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "CSRF_FAILED", "message": "CSRF token validation failed"})
			return
		}
		result := a.applyPreferences(w, r, requestValues(r, true), false)
		target := preferenceRedirectTarget(r, "/server/preferences/sync")
		if result.ConsentRequired {
			target = addQuery(target, "consent_required", "1")
		}
		redirectPreferences(w, target)
		return
	}
	result := preferenceExport(a, r)
	switch {
	case strings.Contains(r.Header.Get("Accept"), "application/json"):
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"theme": result.Theme, "lang": result.Lang, "prefs": result.Prefs, "url": result.URL, "code": result.Code}})
	case strings.Contains(r.Header.Get("Accept"), "text/plain"):
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = fmt.Fprintf(w, "URL: %s\nCode: %s\n", result.URL, result.Code)
	default:
		language := a.effectivePreferenceLanguage(r)
		data := map[string]any{"Theme": preferenceTheme(r), "NextTheme": nextPreferenceTheme(preferenceTheme(r)), "ThemeIcon": themeIcon(preferenceTheme(r)), "PageLang": language, "PageDir": i18n.Direction(language), "URL": result.URL, "Code": result.Code, "CSRFToken": ensurePreferenceCSRF(w, r), "Tracking": a.trackingScriptMarkup(r), "TrackingNoscript": a.trackingNoscriptMarkup(r)}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = preferencesSyncTemplate.Execute(w, data)
	}
}

func (a *App) preferencesImport(w http.ResponseWriter, r *http.Request) {
	result := a.applyPreferences(w, r, requestValues(r, false), false)
	target := preferenceRedirectTarget(r, "/")
	if result.ConsentRequired {
		target = addQuery(target, "consent_required", "1")
	}
	redirectPreferences(w, target)
}

func (a *App) preferencesAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		state := a.preferenceState(r)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"theme": state.Theme, "lang": state.Lang, "prefs": state.Prefs}})
		return
	}
	values := url.Values{}
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var input map[string]any
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&input); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_REQUEST", "message": "Invalid preference request"})
			return
		}
		for key, value := range input {
			if text, ok := value.(string); ok {
				values.Add(key, text)
			}
		}
	} else if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_REQUEST", "message": "Invalid preference request"})
		return
	} else {
		values = r.PostForm
	}
	delete(values, "code")
	result := a.applyPreferences(w, r, values, false)
	if len(result.Applied) == 0 && !result.ConsentRequired {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "No preference values were valid"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result})
}

func (a *App) preferencesSyncAPI(w http.ResponseWriter, r *http.Request) {
	result := preferenceExport(a, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"theme": result.Theme, "lang": result.Lang, "prefs": result.Prefs, "url": result.URL, "code": result.Code}})
}

func (a *App) preferencesImportAPI(w http.ResponseWriter, r *http.Request) {
	result := a.applyPreferences(w, r, requestValues(r, false), false)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result})
}

func (a *App) applyPreferences(w http.ResponseWriter, r *http.Request, values url.Values, allowConsent bool) preferenceResult {
	validated := make(url.Values)
	ignored := make([]string, 0)
	applied := make([]string, 0)
	for _, key := range sortedKeys(values) {
		entries := values[key]
		if isPreferenceControl(key) {
			continue
		}
		if len(validated)+len(ignored) >= 32 {
			break
		}
		value := ""
		if len(entries) > 0 {
			value = entries[len(entries)-1]
		}
		if len(value) > 64 {
			ignored = append(ignored, key)
			continue
		}
		if canonical, ok := a.validatePreference(key, value); ok {
			validated.Set(key, canonical)
		} else {
			ignored = append(ignored, key)
		}
	}
	if values.Has("code") {
		decoded := decodePreferenceCode(values.Get("code"))
		for _, key := range sortedKeys(decoded) {
			entries := decoded[key]
			if values.Has(key) || len(validated)+len(ignored) >= 32 {
				continue
			}
			value := ""
			if len(entries) > 0 {
				value = entries[len(entries)-1]
			}
			if len(value) > 64 {
				ignored = append(ignored, key)
				continue
			}
			if canonical, ok := a.validatePreference(key, value); ok {
				validated.Set(key, canonical)
			} else {
				ignored = append(ignored, key)
			}
		}
	}
	consent := readCookieConsent(r)
	if allowConsent {
		consentForm, formErr := config.ParseBool(r.FormValue("consent_form"), false)
		preferencesConsent, preferencesErr := config.ParseBool(r.FormValue("consent_preferences"), false)
		analyticsConsent, analyticsErr := config.ParseBool(r.FormValue("consent_analytics"), false)
		optOut, optOutErr := config.ParseBool(r.FormValue("ccpa_opt_out"), false)
		if formErr != nil || preferencesErr != nil || analyticsErr != nil || optOutErr != nil {
			return preferenceResult{Ignored: []string{"consent"}}
		}
		if consentForm {
			consent.Preferences = preferencesConsent
			consent.Analytics = analyticsConsent
			consent.Essential = true
			consent.Timestamp = time.Now().Unix()
			encoded, _ := json.Marshal(consent)
			http.SetCookie(w, &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(encoded)), Path: "/", MaxAge: preferenceMaxAge, Secure: securePreferenceRequest(a, r), SameSite: http.SameSiteLaxMode})
			if a.configSnapshot().Server.Privacy.Data.Sold {
				if optOut {
					http.SetCookie(w, preferenceCookie(r, "ccpa_opt_out", "true", preferenceMaxAge, securePreferenceRequest(a, r)))
				} else {
					http.SetCookie(w, preferenceCookie(r, "ccpa_opt_out", "", -1, securePreferenceRequest(a, r)))
				}
			}
		}
	}
	resultTheme := preferenceTheme(r)
	resultLang := a.effectivePreferenceLanguage(r)
	if !consent.Preferences {
		if len(validated) > 0 {
			ignored = append(ignored, sortedKeys(validated)...)
			state := a.preferenceState(r)
			return preferenceResult{Theme: state.Theme, Lang: state.Lang, Prefs: state.Prefs, Applied: applied, Ignored: sortedUnique(ignored), ConsentRequired: true}
		}
	}
	for key, entries := range validated {
		if len(entries) == 0 {
			continue
		}
		if key == "lang" && entries[len(entries)-1] == "" {
			http.SetCookie(w, preferenceCookie(r, "lang", "", -1, securePreferenceRequest(a, r)))
			applied = append(applied, key)
			continue
		}
		cookieName := key
		if strings.HasPrefix(key, "usenexus_pref_") {
			cookieName = key
		}
		http.SetCookie(w, preferenceCookie(r, cookieName, entries[len(entries)-1], preferenceMaxAge, securePreferenceRequest(a, r)))
		applied = append(applied, key)
		if key == "theme" {
			resultTheme = entries[len(entries)-1]
		}
		if key == "lang" {
			resultLang = entries[len(entries)-1]
		}
	}
	sort.Strings(applied)
	prefs := preferenceCookiePrefs(r)
	for key, entries := range validated {
		if strings.HasPrefix(key, preferenceCookiePrefix) && len(entries) > 0 {
			prefs[strings.TrimPrefix(key, preferenceCookiePrefix)] = entries[len(entries)-1]
		}
	}
	return preferenceResult{Theme: resultTheme, Lang: resultLang, Prefs: prefs, Applied: sortedUnique(applied), Ignored: sortedUnique(ignored)}
}

func (a *App) preferenceState(r *http.Request) preferenceResult {
	return preferenceResult{Theme: preferenceTheme(r), Lang: a.effectivePreferenceLanguage(r), Prefs: preferenceCookiePrefs(r)}
}

func preferenceExport(a *App, r *http.Request) preferenceResult {
	values := url.Values{"theme": {preferenceTheme(r)}, "lang": {a.effectivePreferenceLanguage(r)}}
	for key, value := range preferenceCookiePrefs(r) {
		values.Set("usenexus_pref_"+key, value)
	}
	canonical := values.Encode()
	code := base64.RawURLEncoding.EncodeToString([]byte(canonical))
	path := "/server/preferences/sync/import?" + canonical
	return preferenceResult{Theme: preferenceTheme(r), Lang: a.effectivePreferenceLanguage(r), Prefs: preferenceCookiePrefs(r), URL: a.publicURL(r, path), Code: code, Applied: []string{}, Ignored: []string{}}
}

func preferenceCookiePrefs(r *http.Request) map[string]string {
	prefs := map[string]string{}
	for _, cookie := range r.Cookies() {
		if strings.HasPrefix(cookie.Name, preferenceCookiePrefix) && preferenceKeyPattern.MatchString(strings.TrimPrefix(cookie.Name, preferenceCookiePrefix)) && preferenceValuePattern.MatchString(cookie.Value) {
			prefs[strings.TrimPrefix(cookie.Name, preferenceCookiePrefix)] = cookie.Value
		}
	}
	return prefs
}

func (a *App) validatePreference(key, value string) (string, bool) {
	switch key {
	case "theme":
		return value, value == "dark" || value == "light" || value == "auto"
	case "lang":
		if value == "" {
			return "", true
		}
		return a.canonicalPreferenceLanguage(value)
	default:
		if !strings.HasPrefix(key, preferenceCookiePrefix) {
			return "", false
		}
		preferenceKey := strings.TrimPrefix(key, preferenceCookiePrefix)
		return value, preferenceKeyPattern.MatchString(preferenceKey) && preferenceValuePattern.MatchString(value)
	}
}

func (a *App) canonicalPreferenceLanguage(value string) (string, bool) {
	value = strings.ToLower(strings.TrimSpace(value))
	for _, language := range a.availablePreferenceLanguages() {
		if value == language.Code {
			return language.Code, true
		}
	}
	if parts := strings.Split(value, "-"); len(parts) > 1 {
		for _, language := range a.availablePreferenceLanguages() {
			if parts[0] == language.Code {
				return language.Code, true
			}
		}
	}
	return "", false
}

func (a *App) explicitPreferenceLanguage(r *http.Request) string {
	value := r.URL.Query().Get("lang")
	if value == "" {
		value = cookieValue(r, "lang")
	}
	language, _ := a.canonicalPreferenceLanguage(value)
	return language
}

func (a *App) effectivePreferenceLanguage(r *http.Request) string {
	if value := r.URL.Query().Get("lang"); value != "" {
		if language, ok := a.canonicalPreferenceLanguage(value); ok {
			return language
		}
		return a.configSnapshot().Server.I18N.DefaultLanguage
	}
	if value := cookieValue(r, "lang"); value != "" {
		if language, ok := a.canonicalPreferenceLanguage(value); ok {
			return language
		}
	}
	if language := a.acceptLanguagePreference(r.Header.Get("Accept-Language")); language != "" {
		return language
	}
	return a.configSnapshot().Server.I18N.DefaultLanguage
}

func (a *App) acceptLanguagePreference(header string) string {
	selected := ""
	selectedQuality := -1.0
	for _, part := range strings.Split(header, ",") {
		pieces := strings.Split(part, ";")
		language := strings.TrimSpace(pieces[0])
		quality := 1.0
		for _, parameter := range pieces[1:] {
			name, value, ok := strings.Cut(strings.TrimSpace(parameter), "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(name), "q") {
				continue
			}
			parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
			if err != nil || parsed < 0 || parsed > 1 {
				quality = 0
			} else {
				quality = parsed
			}
		}
		if quality <= selectedQuality || quality == 0 {
			continue
		}
		canonical, ok := a.canonicalPreferenceLanguage(language)
		if !ok {
			continue
		}
		selected = canonical
		selectedQuality = quality
	}
	return selected
}

func (a *App) availablePreferenceLanguages() []i18n.Language {
	enabled := make(map[string]bool, len(a.configSnapshot().Server.I18N.AvailableLanguages))
	for _, code := range a.configSnapshot().Server.I18N.AvailableLanguages {
		enabled[strings.ToLower(strings.TrimSpace(code))] = true
	}
	result := make([]i18n.Language, 0, len(enabled))
	for _, language := range i18n.Languages() {
		if enabled[language.Code] {
			result = append(result, language)
		}
	}
	return result
}

func (a *App) localeJSON(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/locales/"), ".json")
	if _, ok := a.canonicalPreferenceLanguage(code); !ok {
		http.NotFound(w, r)
		return
	}
	data, err := i18n.LocaleJSON(code)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	_, _ = w.Write(data)
}

func (a *App) languagePreferenceMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		language := a.effectivePreferenceLanguage(r)
		if requested := r.URL.Query().Get("lang"); requested != "" {
			if canonical, ok := a.canonicalPreferenceLanguage(requested); ok && readCookieConsent(r).Preferences {
				http.SetCookie(w, preferenceCookie(r, "lang", canonical, preferenceMaxAge, securePreferenceRequest(a, r)))
			}
		}
		ctx := context.WithValue(r.Context(), requestLanguageContextKey{}, language)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func requestLanguage(r *http.Request) string {
	if r != nil {
		if language, ok := r.Context().Value(requestLanguageContextKey{}).(string); ok && language != "" {
			return language
		}
	}
	return "en"
}

func readCookieConsent(r *http.Request) cookieConsent {
	value := cookieValue(r, "cookie_consent")
	decoded, err := url.PathUnescape(value)
	if err != nil {
		return cookieConsent{}
	}
	var consent cookieConsent
	if json.Unmarshal([]byte(decoded), &consent) != nil || !consent.Essential {
		return cookieConsent{}
	}
	return consent
}

func cookieValue(r *http.Request, name string) string {
	if r == nil {
		return ""
	}
	cookie, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func requestValues(r *http.Request, includeForm bool) url.Values {
	values := make(url.Values)
	for key, entries := range r.URL.Query() {
		values[key] = append([]string(nil), entries...)
	}
	if includeForm {
		if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
			var input map[string]string
			_ = json.NewDecoder(io.LimitReader(r.Body, 8193)).Decode(&input)
			for key, value := range input {
				values.Set(key, value)
			}
		} else {
			_ = r.ParseForm()
			for key, entries := range r.PostForm {
				values[key] = append([]string(nil), entries...)
			}
		}
	}
	return values
}

func decodePreferenceCode(code string) url.Values {
	code = strings.TrimSpace(code)
	if len(code) > 2048 {
		return make(url.Values)
	}
	if index := strings.IndexByte(code, '?'); index >= 0 {
		code = code[index+1:]
	}
	plain := strings.TrimRight(code, "=")
	if strings.Contains(plain, "=") {
		values, err := url.ParseQuery(code)
		if err != nil {
			return make(url.Values)
		}
		return values
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(code, "="))
	if err != nil {
		decoded, err = base64.URLEncoding.DecodeString(code)
	}
	if err != nil {
		return make(url.Values)
	}
	values, err := url.ParseQuery(string(decoded))
	if err != nil {
		return make(url.Values)
	}
	return values
}

func isPreferenceControl(key string) bool {
	switch key {
	case "csrf_token", "code", "redirect", "action", "consent_form", "consent_preferences", "consent_analytics", "ccpa_opt_out":
		return true
	default:
		return false
	}
}

func validPreferenceCSRF(r *http.Request) bool {
	cookie, err := r.Cookie("csrf_token")
	if err != nil || len(cookie.Value) != 64 {
		return false
	}
	provided := r.PostFormValue("csrf_token")
	if len(provided) != len(cookie.Value) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(cookie.Value)) == 1
}

func preferenceCookie(r *http.Request, name, value string, maxAge int, secure bool) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, Secure: secure, SameSite: http.SameSiteLaxMode}
}

func securePreferenceRequest(a *App, r *http.Request) bool {
	public := a.publicURL(r, "/")
	return strings.HasPrefix(public, "https://")
}

func preferenceRedirectTarget(r *http.Request, fallback string) string {
	if target := validPreferenceRedirect(r.FormValue("redirect")); target != "" && !isPreferencesRoute(target) {
		return target
	}
	if target := sameOriginPreferenceReferer(r); target != "" && !isPreferencesRoute(target) {
		return target
	}
	return fallback
}

func sameOriginPreferenceReferer(r *http.Request) string {
	parsed, err := url.Parse(r.Referer())
	if err != nil || parsed.Host == "" || !strings.EqualFold(parsed.Host, r.Host) || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return ""
	}
	return validPreferenceRedirect(parsed.RequestURI())
}

func validPreferenceRedirect(value string) string {
	if value == "" || strings.ContainsAny(value, "\r\n") || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.HasPrefix(value, "/\\") {
		return ""
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" {
		return ""
	}
	return parsed.RequestURI()
}

func isPreferencesRoute(target string) bool {
	path := strings.SplitN(target, "?", 2)[0]
	return path == "/server/preferences" || path == "/server/preferences/sync" || path == "/server/preferences/sync/import"
}

func addQuery(target, key, value string) string {
	parsed, err := url.Parse(target)
	if err != nil {
		return target
	}
	query := parsed.Query()
	query.Set(key, value)
	parsed.RawQuery = query.Encode()
	return parsed.RequestURI()
}

func redirectPreferences(w http.ResponseWriter, target string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusSeeOther)
}

func clearPreferenceCookies(w http.ResponseWriter, r *http.Request, sold, secure bool) {
	names := map[string]bool{"theme": true, "lang": true, "cookie_consent": true, "ccpa_opt_out": sold, "usenexus_build": true}
	for _, cookie := range r.Cookies() {
		if strings.HasPrefix(cookie.Name, preferenceCookiePrefix) {
			names[cookie.Name] = true
		}
	}
	for name, clear := range names {
		if !clear {
			continue
		}
		http.SetCookie(w, preferenceCookie(r, name, "", -1, secure))
	}
}

func sortedKeys(values url.Values) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func sortedUnique(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	sort.Strings(values)
	out := values[:0]
	for _, value := range values {
		if len(out) == 0 || out[len(out)-1] != value {
			out = append(out, value)
		}
	}
	return out
}
