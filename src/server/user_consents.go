package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type consentUpdateRequest struct {
	Consents map[string]json.RawMessage `json:"consents"`
}

type consentImportRequest struct {
	CookieConsent string `json:"cookie_consent"`
}

type consentCookieSnapshot struct {
	Essential   *bool  `json:"essential"`
	Preferences *bool  `json:"preferences"`
	Analytics   *bool  `json:"analytics"`
	Timestamp   *int64 `json:"timestamp"`
}

type consentResponse struct {
	Latest  map[string]bool     `json:"latest"`
	History []store.UserConsent `json:"history"`
}

func (a *App) userConsentPage(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
	if !ok || session.TokenHash == "" {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		a.updateUserConsentsPage(w, r, session, user)
		return
	}
	history, err := a.Store.UserConsentHistory(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	latest := map[string]bool{"essential": true, "preferences": false, "analytics": false}
	seen := make(map[string]bool)
	for _, entry := range history {
		if !seen[entry.Category] {
			latest[entry.Category] = entry.Granted
			seen[entry.Category] = true
		}
	}
	csrf := a.userConsentCSRF(w, r)
	var body strings.Builder
	body.WriteString(`<section class="section-card" aria-labelledby="consent-heading"><h2 id="consent-heading">Account consent choices</h2><p>Essential storage is always on. Other choices are recorded with the current policy version and can be changed later.</p>`)
	body.WriteString(`<form method="post" action="/users/consents"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrf) + `"><input type="hidden" name="consent_form" value="1"><fieldset><legend>Cookie categories</legend><label><input type="checkbox" checked disabled> Essential</label>`)
	privacy := a.configSnapshot().Server.Privacy
	if privacy.Cookies.Preferences.Enabled {
		body.WriteString(`<input type="hidden" name="preferences_present" value="1"><label><input type="checkbox" name="preferences" value="true"`)
		if latest["preferences"] {
			body.WriteString(` checked`)
		}
		body.WriteString(`> Preferences</label>`)
	}
	if privacy.Cookies.Analytics.Enabled {
		body.WriteString(`<input type="hidden" name="analytics_present" value="1"><label><input type="checkbox" name="analytics" value="true"`)
		if latest["analytics"] {
			body.WriteString(` checked`)
		}
		body.WriteString(`> Analytics</label>`)
	}
	body.WriteString(`<button type="submit">Save consent choices</button></fieldset></form></section>`)
	body.WriteString(`<section class="section-card" aria-labelledby="consent-history-heading"><h2 id="consent-history-heading">Consent history</h2>`)
	if len(history) == 0 {
		body.WriteString(`<p>No account consent changes have been recorded.</p>`)
	} else {
		body.WriteString(`<ol>`)
		for _, entry := range history {
			fmt.Fprintf(&body, `<li><strong>%s</strong>: %s; policy %s; source %s; <time datetime="%s">%s</time></li>`, template.HTMLEscapeString(entry.Category), consentGrantedLabel(entry.Granted), template.HTMLEscapeString(entry.PolicyVersion), template.HTMLEscapeString(entry.Source), entry.OccurredAt.UTC().Format(time.RFC3339), entry.OccurredAt.UTC().Format("2006-01-02 15:04:05 UTC"))
		}
		body.WriteString(`</ol>`)
	}
	body.WriteString(`</section>`)
	links := []struct{ URL, Label string }{{URL: "/server/privacy", Label: "Privacy policy"}}
	a.userForm(w, r, userPageData{Title: "Consent history", Message: consentUpdatedMessage(r), Body: template.HTML(body.String()), Links: links}, http.StatusOK)
}

func (a *App) updateUserConsentsPage(w http.ResponseWriter, r *http.Request, session store.UserSession, user store.User) {
	if err := parseLimitedForm(w, r, 4096); err != nil || !validUserConsentCSRF(r, session) {
		http.Error(w, "The consent form expired. Reload and try again.", http.StatusForbidden)
		return
	}
	allowed := map[string]bool{"csrf_token": true, "consent_form": true, "preferences_present": true, "preferences": true, "analytics_present": true, "analytics": true}
	for key := range r.PostForm {
		if !allowed[key] {
			http.Error(w, "The consent form contains an unsupported field.", http.StatusBadRequest)
			return
		}
	}
	if r.PostForm.Get("consent_form") != "1" {
		http.Error(w, "The consent form is invalid.", http.StatusBadRequest)
		return
	}
	var values []store.UserConsentInput
	privacy := a.configSnapshot().Server.Privacy
	for _, category := range []struct {
		name    string
		offered bool
	}{
		{name: "preferences", offered: privacy.Cookies.Preferences.Enabled},
		{name: "analytics", offered: privacy.Cookies.Analytics.Enabled},
	} {
		marker := category.name + "_present"
		if !category.offered {
			if r.PostForm.Has(marker) || r.PostForm.Has(category.name) {
				http.Error(w, "The consent form contains a disabled category.", http.StatusBadRequest)
				return
			}
			continue
		}
		if r.PostForm.Get(marker) != "1" {
			http.Error(w, "The consent form is missing a category.", http.StatusBadRequest)
			return
		}
		granted := false
		if selected := r.PostForm[category.name]; len(selected) > 0 {
			if len(selected) != 1 || selected[0] != "true" {
				http.Error(w, "A consent value is invalid.", http.StatusBadRequest)
				return
			}
			granted = true
		}
		values = append(values, store.UserConsentInput{Category: category.name, Granted: granted})
	}
	if len(values) == 0 {
		http.Error(w, "No consent categories are available to update.", http.StatusBadRequest)
		return
	}
	if err := a.Store.AppendUserConsents(r.Context(), user.ID, privacy.Consent.Policy.Version, "account_update", values); err != nil {
		a.internalError(w, r, err)
		return
	}
	for _, value := range values {
		a.recordAudit(r, audit.Entry{Event: "compliance.consent_updated", Category: "privacy", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Details: map[string]any{"consent_type": value.Category, "new_value": value.Granted, "policy_version": privacy.Consent.Policy.Version}, Result: "success"})
	}
	http.Redirect(w, r, "/users/consents?updated=1", http.StatusSeeOther)
}

func validUserConsentCSRF(r *http.Request, session store.UserSession) bool {
	cookie, err := r.Cookie(userCSRFCookie)
	if err != nil || session.CSRFHash == "" || !service.CSRFMatches(cookie.Value, session.CSRFHash) {
		return false
	}
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		token = r.FormValue("csrf_token")
	}
	return subtleCompare(cookie.Value, token) == 1
}

func (a *App) userConsentsAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	if r.Method == http.MethodGet {
		a.writeUserConsents(w, r, user)
		return
	}
	if r.Method != http.MethodPatch {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not allowed.")
		return
	}
	var input consentUpdateRequest
	if err := decodeConsentJSON(w, r, &input); err != nil || input.Consents == nil || len(input.Consents) == 0 || len(input.Consents) > 2 {
		writeAPIError(w, http.StatusBadRequest, "INVALID_CONSENT", "A valid consent map is required.")
		return
	}
	values, err := decodeConsentValues(input.Consents)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_CONSENT", err.Error())
		return
	}
	version := a.configSnapshot().Server.Privacy.Consent.Policy.Version
	if err := a.Store.AppendUserConsents(r.Context(), user.ID, version, "account_update", values); err != nil {
		a.internalError(w, r, err)
		return
	}
	for _, value := range values {
		a.recordAudit(r, audit.Entry{Event: "compliance.consent_updated", Category: "privacy", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Details: map[string]any{"consent_type": value.Category, "new_value": value.Granted, "policy_version": version}, Result: "success"})
	}
	a.writeUserConsents(w, r, user)
}

func (a *App) userConsentsImportAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	var input consentImportRequest
	if err := decodeConsentJSON(w, r, &input); err != nil || input.CookieConsent == "" {
		writeAPIError(w, http.StatusBadRequest, "INVALID_CONSENT", "A valid encoded cookie consent value is required.")
		return
	}
	values, err := parseConsentCookieSnapshot(input.CookieConsent)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "INVALID_CONSENT", "The cookie consent value is invalid.")
		return
	}
	version := a.configSnapshot().Server.Privacy.Consent.Policy.Version
	if err := a.Store.AppendUserConsents(r.Context(), user.ID, version, "user_import", values); err != nil {
		a.internalError(w, r, err)
		return
	}
	for _, value := range values {
		a.recordAudit(r, audit.Entry{Event: "compliance.consent_updated", Category: "privacy", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Details: map[string]any{"consent_type": value.Category, "new_value": value.Granted, "policy_version": version, "source": "user_import"}, Result: "success"})
	}
	a.writeUserConsents(w, r, user)
}

func (a *App) writeUserConsents(w http.ResponseWriter, r *http.Request, user store.User) {
	history, err := a.Store.UserConsentHistory(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	latest := map[string]bool{"essential": true, "preferences": false, "analytics": false}
	seen := make(map[string]bool)
	for _, entry := range history {
		if !seen[entry.Category] {
			latest[entry.Category] = entry.Granted
			seen[entry.Category] = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": consentResponse{Latest: latest, History: history}})
}

func decodeConsentJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values are not allowed")
		}
		return err
	}
	return nil
}

func decodeConsentValues(consents map[string]json.RawMessage) ([]store.UserConsentInput, error) {
	values := make([]store.UserConsentInput, 0, len(consents))
	for category, raw := range consents {
		if category != "preferences" && category != "analytics" {
			return nil, errors.New("only preferences and analytics consent may be changed")
		}
		var granted bool
		if err := json.Unmarshal(raw, &granted); err != nil {
			return nil, errors.New("consent values must be JSON booleans")
		}
		values = append(values, store.UserConsentInput{Category: category, Granted: granted})
	}
	sort.Slice(values, func(i, j int) bool { return values[i].Category < values[j].Category })
	return values, nil
}

func parseConsentCookieSnapshot(encoded string) ([]store.UserConsentInput, error) {
	decoded, err := url.PathUnescape(encoded)
	if err != nil {
		return nil, err
	}
	var snapshot consentCookieSnapshot
	decoder := json.NewDecoder(bytes.NewBufferString(decoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&snapshot); err != nil {
		return nil, err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("multiple JSON values are not allowed")
	}
	if snapshot.Essential == nil || !*snapshot.Essential || snapshot.Preferences == nil || snapshot.Analytics == nil || snapshot.Timestamp == nil || *snapshot.Timestamp <= 0 {
		return nil, errors.New("cookie consent must include essential, preferences, analytics, and timestamp")
	}
	return []store.UserConsentInput{{Category: "essential", Granted: true}, {Category: "preferences", Granted: *snapshot.Preferences}, {Category: "analytics", Granted: *snapshot.Analytics}}, nil
}

func consentGrantedLabel(granted bool) string {
	if granted {
		return "granted"
	}
	return "denied"
}

func (a *App) userConsentCSRF(w http.ResponseWriter, r *http.Request) string {
	if cookie, err := r.Cookie(userCSRFCookie); err == nil && cookie.Value != "" {
		return cookie.Value
	}
	token, err := service.NewSecret(32)
	if err != nil {
		a.internalError(w, r, err)
		return ""
	}
	a.setUserCSRFCookie(w, r, token, time.Now().Add(30*time.Minute))
	return token
}

func consentUpdatedMessage(r *http.Request) string {
	if r.URL.Query().Get("updated") == "1" {
		return "Consent choices were saved."
	}
	return "Review and update the consent choices associated with your account."
}
