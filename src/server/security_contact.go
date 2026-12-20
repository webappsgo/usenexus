package server

import (
	"bytes"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/server/service"
)

func sanitizeSecurityLogComponent(value string) string {
	value = strings.Map(func(character rune) rune {
		if unicode.IsControl(character) {
			return -1
		}
		return character
	}, value)
	value = strings.TrimSpace(value)
	if len([]rune(value)) > 100 {
		value = string([]rune(value)[:100])
	}
	return value
}

type securityContactEnvelope struct {
	securityReportSubmission
	SecurityID      string `json:"security_id"`
	FormToken       string `json:"form_token"`
	ReviewToken     string `json:"review_token"`
	Step            string `json:"step"`
	Confirmed       bool   `json:"confirmed"`
	Website         string `json:"website"`
	CaptchaID       string `json:"captcha_id"`
	CaptchaAnswer   string `json:"captcha_answer"`
	CaptchaResponse string `json:"captcha_response"`
}

type contactHidden struct{ Name, Value string }
type securityContactView struct {
	SecurityID, FormToken, ReviewToken, CaptchaID, CaptchaQuestion string
	Provider, SiteKey                                              string
	Review                                                         bool
	Input                                                          securityReportSubmission
	Fields                                                         []contactHidden
	Error                                                          string
	Lang, Dir, Theme, NextTheme, ThemeIcon, CSRFToken              string
	Tracking, TrackingNoscript                                     template.HTML
	ConsentBanner, AnnouncementBanners, HeaderHTML, FooterHTML     template.HTML
}

var securityContactTemplate = template.Must(template.New("security-contact").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex,nofollow">
  <meta name="color-scheme" content="dark light">
  <title>{{t .Lang "Security report"}} · usenexus</title>
  <link rel="stylesheet" href="/static/css/common.css">
  <link rel="stylesheet" href="/static/css/components.css">
  <link rel="stylesheet" href="/static/css/public.css">
  {{.Tracking}}
</head>
<body>
  
  <a class="skip-link" href="#main-content">{{t .Lang "Skip to main content"}}</a>
  <a class="skip-link" href="#navigation">{{t .Lang "Skip to navigation"}}</a>
  {{.ConsentBanner}}
  {{.AnnouncementBanners}}
  <input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="{{t .Lang "Toggle navigation"}}">
  <header class="site-header">
    <a href="/" class="site-brand">usenexus</a>
    <nav id="navigation" class="nav-links" aria-label="{{t .Lang "Main navigation"}}">
      <a class="nav-link" href="/">{{t .Lang "Home"}}</a>
      <a class="nav-link" href="/groups">{{t .Lang "Groups"}}</a>
    </nav>
    <label for="nav-toggle" class="nav-toggle" aria-label="{{t .Lang "Toggle navigation"}}">☰</label>
    <div class="site-header-actions">
      <a href="/server/preferences" class="site-header-link" aria-label="{{t .Lang "common.preferences"}}">{{t .Lang "common.preferences"}}</a>
      <form class="theme-toggle-form" action="/server/preferences" method="post">
        <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
        <input type="hidden" name="theme" value="{{.NextTheme}}">
        <button class="theme-button" type="submit" aria-label="{{t .Lang "Switch theme"}} ({{.Theme}})" title="{{t .Lang "Switch theme"}}">{{.ThemeIcon}}</button>
      </form>
    </div>
    {{.HeaderHTML}}
  </header>
  <div class="nav-panel" id="nav-panel">
    <label for="nav-toggle" class="nav-close" aria-label="{{t .Lang "Close menu"}}">{{t .Lang "Close menu"}}</label>
    <a class="nav-link" href="/">{{t .Lang "Home"}}</a>
    <a class="nav-link" href="/groups">{{t .Lang "Groups"}}</a>
  </div>
  <label for="nav-toggle" class="nav-overlay"></label>
  <main id="main-content" class="site-main">
    <div class="container container-sm">
      <header class="page-header">
        <h1 class="page-title">{{if .Review}}{{t .Lang "Review security report"}}{{else}}{{t .Lang "Submit a security report"}}{{end}}</h1>
        <p class="page-lead">{{t .Lang "Use this form to report a security vulnerability. For abuse, DMCA, privacy, or terms reports, visit the security information page."}}</p>
      </header>
      {{if .Error}}
      <section class="section-card" aria-labelledby="security-report-error-heading">
        <h2 id="security-report-error-heading">{{t .Lang "Review the form"}}</h2>
        <p class="alert alert-danger" role="alert">{{.Error}}</p>
      </section>
      {{end}}
      {{if .Review}}
      <section class="section-card" aria-labelledby="security-report-review-heading">
        <h2 id="security-report-review-heading">{{t .Lang "Review report details"}}</h2>
        <p>{{t .Lang "Email"}}: <strong>{{.Input.Email}}</strong></p>
        <p>{{t .Lang "Summary"}}: {{.Input.Summary}}</p>
        <form class="stack" method="post" action="/server/contact">
          <input type="hidden" name="security_id" value="{{.SecurityID}}">
          <input type="hidden" name="step" value="confirm">
          <input type="hidden" name="review_token" value="{{.ReviewToken}}">
          {{range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{end}}
          <label><input type="checkbox" name="confirmed" value="true" required> {{t .Lang "This email address is correct, and this is a genuine report, not an advertisement, a solicitation or spam"}}</label>
          <div class="form-actions"><button class="btn btn-primary" type="submit">{{t .Lang "Confirm report"}}</button></div>
        </form>
        <p><a href="/server/contact?security_id={{.SecurityID}}">{{t .Lang "Edit report"}}</a></p>
      </section>
      {{else}}
      <section class="section-card" aria-labelledby="security-report-details-heading">
        <h2 id="security-report-details-heading">{{t .Lang "Report details"}}</h2>
        <form class="stack" method="post" action="/server/contact">
          <input type="hidden" name="security_id" value="{{.SecurityID}}">
          <input type="hidden" name="form_token" value="{{.FormToken}}">
          <input type="hidden" name="captcha_id" value="{{.CaptchaID}}">
          <input type="hidden" name="step" value="submit">
          <div class="contact-honeypot" aria-hidden="true">
            <label for="website">{{t .Lang "Leave this field empty"}}</label>
            <input id="website" name="website" tabindex="-1" autocomplete="off">
          </div>
          <label>{{t .Lang "Name"}} <input name="name" maxlength="100" required autocomplete="name" value="{{.Input.Name}}"></label>
          <label>{{t .Lang "Email"}} <input name="email" type="email" maxlength="254" required autocomplete="email" value="{{.Input.Email}}"></label>
          <label>{{t .Lang "Researcher GPG key or HTTPS URL (optional)"}} <textarea name="researcher_gpg" maxlength="16384">{{.Input.ResearcherGPG}}</textarea></label>
          <label>{{t .Lang "Affected component"}} <input name="component" maxlength="255" required value="{{.Input.Component}}"></label>
          <label>{{t .Lang "Affected endpoint or URL (optional)"}} <input name="affected_url" type="url" maxlength="2048" value="{{.Input.AffectedURL}}"></label>
          <label>{{t .Lang "Severity"}} <select name="severity" required>
            <option value="critical">{{t .Lang "Critical"}}</option>
            <option value="high">{{t .Lang "High"}}</option>
            <option value="medium">{{t .Lang "Medium"}}</option>
            <option value="low">{{t .Lang "Low"}}</option>
            <option value="informational">{{t .Lang "Informational"}}</option>
          </select></label>
          <label>{{t .Lang "Vulnerability summary"}} <input name="summary" maxlength="200" required value="{{.Input.Summary}}"></label>
          <label>{{t .Lang "Steps to reproduce"}} <textarea name="steps" maxlength="10000" required>{{.Input.Steps}}</textarea></label>
          <label>{{t .Lang "Impact"}} <textarea name="impact" maxlength="5000" required>{{.Input.Impact}}</textarea></label>
          <label>{{t .Lang "Suggested fix (optional)"}} <textarea name="suggested_fix" maxlength="5000">{{.Input.SuggestedFix}}</textarea></label>
          <label><input type="checkbox" name="cve_requested" value="true"> {{t .Lang "I request a CVE"}}</label>
          <label>{{t .Lang "Disclosure timeline in days"}} <input type="number" name="timeline_days" min="1" max="365" value="{{if .Input.TimelineDays}}{{.Input.TimelineDays}}{{else}}90{{end}}"></label>
          <label>{{t .Lang "Credit preference"}} <select name="credit_preference" required>
            <option value="name">{{t .Lang "Yes, real name"}}</option>
            <option value="handle">{{t .Lang "Yes, handle"}}</option>
            <option value="no">{{t .Lang "No credit"}}</option>
            <option value="anon">{{t .Lang "Anonymous"}}</option>
          </select></label>
          <label>{{t .Lang "Credit handle (required for handle credit)"}} <input name="credit_handle" maxlength="100" value="{{.Input.CreditHandle}}"></label>
          <label><input type="checkbox" name="agreement" value="true" required> {{t .Lang "I agree to coordinated disclosure"}}</label>
          {{if eq .Provider "recaptcha"}}
          <div class="g-recaptcha" data-sitekey="{{.SiteKey}}"></div>
          <script src="https://www.google.com/recaptcha/api.js" async defer></script>
          <noscript><p>{{.CaptchaQuestion}}</p><label>{{t .Lang "Captcha answer"}} <input name="captcha_answer" inputmode="numeric" required></label></noscript>
          {{else if eq .Provider "hcaptcha"}}
          <div class="h-captcha" data-sitekey="{{.SiteKey}}"></div>
          <script src="https://js.hcaptcha.com/1/api.js" async defer></script>
          <noscript><p>{{.CaptchaQuestion}}</p><label>{{t .Lang "Captcha answer"}} <input name="captcha_answer" inputmode="numeric" required></label></noscript>
          {{else}}
          <p>{{.CaptchaQuestion}}</p>
          <label>{{t .Lang "Captcha answer"}} <input name="captcha_answer" inputmode="numeric" required></label>
          {{end}}
          <div class="form-actions"><button class="btn btn-primary" type="submit">{{t .Lang "Review report"}}</button></div>
        </form>
      </section>
      <section class="section-card" aria-labelledby="security-report-help-heading">
        <h2 id="security-report-help-heading">{{t .Lang "Other reports"}}</h2>
        <p>{{t .Lang "For abuse, DMCA, privacy, or terms reports, use the"}} <a href="/server/contact">{{t .Lang "reports page"}}</a>.</p>
      </section>
      {{end}}
    </div>
  </main>
  <footer class="site-footer">
    {{.FooterHTML}}
    <nav aria-label="{{t .Lang "Footer"}}">
      <a href="/server/about">{{t .Lang "About"}}</a>
      <a href="/server/help">{{t .Lang "Help"}}</a>
      <a href="/server/privacy">{{t .Lang "Privacy"}}</a>
      <a href="/server/terms">{{t .Lang "Terms"}}</a>
      <a href="/server/preferences">{{t .Lang "common.preferences"}}</a>
    </nav>
    <span>usenexus</span>
  </footer>
{{.TrackingNoscript}}
</body>
</html>`))

var securityContactFields = []map[string]any{
	{"name": "name", "type": "text", "required": true, "max_length": 100}, {"name": "email", "type": "email", "required": true, "max_length": 254},
	{"name": "researcher_gpg", "type": "text", "required": false, "max_length": 16384, "max_length_when": []map[string]any{{"prefix": "https://", "max_length": 2048}}},
	{"name": "component", "type": "text", "required": true, "max_length": 255}, {"name": "affected_url", "type": "url", "required": false, "max_length": 2048},
	{"name": "severity", "type": "enum", "required": true, "max_length": nil}, {"name": "summary", "type": "text", "required": true, "max_length": 200},
	{"name": "steps", "type": "textarea", "required": true, "max_length": 10000}, {"name": "impact", "type": "textarea", "required": true, "max_length": 5000},
	{"name": "suggested_fix", "type": "textarea", "required": false, "max_length": 5000}, {"name": "cve_requested", "type": "checkbox", "required": false, "max_length": nil},
	{"name": "timeline_days", "type": "number", "required": false, "max_length": nil}, {"name": "credit_preference", "type": "enum", "required": true, "max_length": nil},
	{"name": "credit_handle", "type": "text", "required": false, "max_length": 100, "required_when": map[string]string{"field": "credit_preference", "equals": "handle"}},
	{"name": "agreement", "type": "checkbox", "required": true, "max_length": nil},
}

func (a *App) securityContactPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if !a.configSnapshot().Server.Pages.Contact.Enabled {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 256<<10); err != nil {
			http.Error(w, "The report form is invalid.", 400)
			return
		}
		id := r.FormValue("security_id")
		if _, ok := a.validSecurityID(id, time.Now()); ok {
			a.handleSecurityContact(w, r, false)
			return
		}
		if id != "" {
			a.logInvalidSecurityID(r, id)
		}
		a.handleGeneralContact(w, r, false, generalContactRequest{})
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := r.URL.Query().Get("security_id")
	if _, ok := a.validSecurityID(id, time.Now()); !ok {
		if id != "" {
			a.logInvalidSecurityID(r, id)
		}
		a.generalContactPage(w, r)
		return
	}
	formToken, err := a.issueContactToken(time.Now(), "contact-form")
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	captchaID, question, err := a.newContactCaptcha(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	data := securityContactView{
		SecurityID: id, FormToken: formToken, CaptchaID: captchaID,
		CaptchaQuestion: question, Provider: a.contactCaptchaProvider(r),
		SiteKey: a.configSnapshot().Server.Pages.Contact.CaptchaSiteKey,
	}
	a.renderSecurityContact(w, r, data)
}

func (a *App) renderSecurityContact(w http.ResponseWriter, r *http.Request, data securityContactView) {
	lang := requestLanguage(r)
	theme := preferenceTheme(r)
	csrf := ensurePreferenceCSRF(w, r, a)
	data.Lang, data.Dir, data.Theme = lang, i18n.Direction(lang), theme
	data.NextTheme, data.ThemeIcon, data.CSRFToken = nextPreferenceTheme(theme), themeIcon(theme), csrf
	data.Tracking, data.TrackingNoscript = a.trackingScriptMarkup(r), a.trackingNoscriptMarkup(r)
	data.ConsentBanner = consentBannerHTML([]*App{a}, r, csrf)
	data.AnnouncementBanners = announcementBannersHTML([]*App{a}, r, csrf)
	data.HeaderHTML = infoOperatorHTML([]*App{a}, r, "header")
	data.FooterHTML = infoOperatorHTML([]*App{a}, r, "footer")
	if err := securityContactTemplate.Execute(w, data); err != nil {
		return
	}
}

func (a *App) securityContactAPI(w http.ResponseWriter, r *http.Request) {
	if !a.configSnapshot().Server.Pages.Contact.Enabled {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "The contact form is disabled.")
		return
	}
	if r.Method == http.MethodGet {
		id := r.URL.Query().Get("security_id")
		if _, ok := a.validSecurityID(id, time.Now()); !ok {
			if id != "" {
				a.logInvalidSecurityID(r, id)
			}
			a.generalContactAPI(w, r)
			return
		}
	}
	switch r.Method {
	case http.MethodGet:
		formToken, err := a.issueContactToken(time.Now(), "contact-form")
		if err != nil {
			writeAPIError(w, 500, "INTERNAL_ERROR", "The form could not be prepared.")
			return
		}
		captchaID, question, err := a.newContactCaptcha(r.Context())
		if err != nil {
			writeAPIError(w, 503, "SERVICE_UNAVAILABLE", "The captcha could not be prepared.")
			return
		}
		provider := a.contactCaptchaProvider(r)
		captcha := map[string]any{"provider": "simple", "captcha_id": captchaID, "question": question}
		if provider != "simple" {
			captcha = map[string]any{"provider": provider, "site_key": a.configSnapshot().Server.Pages.Contact.CaptchaSiteKey, "fallback": map[string]any{"provider": "simple", "captcha_id": captchaID, "question": question}}
		}
		writeJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"type": "security", "fields": securityContactFields, "form_token": formToken, "captcha": captcha, "security_url": a.BuildURL(r, "/server/contact?security_id="+a.currentSecurityID(time.Now()))}})
	case http.MethodPost:
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
		if err != nil {
			writeAPIError(w, 400, "BAD_REQUEST", "The report form is invalid.")
			return
		}
		var token struct {
			SecurityID string `json:"security_id"`
		}
		_ = json.Unmarshal(body, &token)
		r.Body = io.NopCloser(bytes.NewReader(body))
		if _, ok := a.validSecurityID(token.SecurityID, time.Now()); !ok {
			if token.SecurityID != "" {
				a.logInvalidSecurityID(r, token.SecurityID)
			}
			a.generalContactAPI(w, r)
			return
		}
		a.handleSecurityContact(w, r, true)
	default:
		w.Header().Set("Allow", "GET, POST")
		writeAPIError(w, 405, "METHOD_NOT_ALLOWED", "Use GET or POST.")
	}
}

func (a *App) handleSecurityContact(w http.ResponseWriter, r *http.Request, api bool) {
	var request securityContactEnvelope
	if api {
		decoder := newRequestJSONDecoder(http.MaxBytesReader(w, r.Body, 256<<10))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			writeAPIError(w, 400, "BAD_REQUEST", "The security report form is invalid.")
			return
		}
	} else {
		if err := parseLimitedForm(w, r, 256<<10); err != nil {
			http.Error(w, "The security report form is invalid.", 400)
			return
		}
		if !contactOriginAllowed(a, r) {
			contactStrike(w, r, false, a, "origin")
			if w.Header().Get("Retry-After") == "" {
				http.Error(w, "Please submit the form from this site.", 400)
			}
			return
		}
		request.SecurityID, request.FormToken, request.ReviewToken, request.Step = r.FormValue("security_id"), r.FormValue("form_token"), r.FormValue("review_token"), r.FormValue("step")
		request.Confirmed = r.FormValue("confirmed") == "true" || r.FormValue("confirmed") == "on"
		request.Website, request.CaptchaID, request.CaptchaAnswer = r.FormValue("website"), r.FormValue("captcha_id"), r.FormValue("captcha_answer")
		request.CaptchaResponse = contactCaptchaResponse(r)
		request.Name, request.Email, request.ResearcherGPG = r.FormValue("name"), r.FormValue("email"), r.FormValue("researcher_gpg")
		request.Component, request.AffectedURL, request.Severity = r.FormValue("component"), r.FormValue("affected_url"), r.FormValue("severity")
		request.Summary, request.Steps, request.Impact, request.SuggestedFix = r.FormValue("summary"), r.FormValue("steps"), r.FormValue("impact"), r.FormValue("suggested_fix")
		request.CVERequested = r.FormValue("cve_requested") == "true" || r.FormValue("cve_requested") == "on"
		request.CreditPreference, request.CreditHandle = r.FormValue("credit_preference"), r.FormValue("credit_handle")
		request.Agreement = r.FormValue("agreement") == "true" || r.FormValue("agreement") == "on"
		if days, err := strconv.Atoi(r.FormValue("timeline_days")); err == nil {
			request.TimelineDays = days
		}
	}
	if request.Step == "" {
		request.Step = "submit"
	}
	idWindow, ok := a.validSecurityID(request.SecurityID, time.Now())
	if !ok {
		if request.SecurityID != "" {
			a.logInvalidSecurityID(r, request.SecurityID)
		}
		a.securityContactError(w, r, api, 400, "security_id", "Please reload the security report form.")
		return
	}
	request.AppVersion, request.CommitHash = a.version, a.commitID
	request.Timestamp, request.RequestUserAgent = time.Now().UTC().Format(time.RFC3339), r.UserAgent()
	input := normalizeSecurityReportSubmission(request.securityReportSubmission)
	if err := validateSecurityReportSubmission(input); err != nil {
		a.securityContactError(w, r, api, 400, "validation", err.Error())
		return
	}
	if reason, retry := a.contactRateLimit(r, input.Email, false); reason != "" {
		rejectContactRateLimit(w, r, api, a, reason, retry)
		return
	}
	now := time.Now()
	if request.Step == "submit" {
		if reason := a.validateContactTokenReason(request.FormToken, "contact-form", now, 3*time.Second, 24*time.Hour, true); reason != "" {
			a.securityContactErrorWithStrike(w, r, api, 400, "form_token", "Please wait a moment and submit again.", reason)
			return
		}
		if !a.verifyContactCaptcha(r.Context(), r, request.CaptchaID, request.CaptchaAnswer, request.CaptchaResponse) {
			a.securityContactError(w, r, api, 400, "captcha", "The captcha answer was not accepted.")
			return
		}
		flags := ""
		if strings.TrimSpace(request.Website) != "" {
			flags = "d"
			contactStrike(w, r, api, a, "honeypot")
		}
		reviewToken, err := a.issueSecurityReviewToken(input, flags, now)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if api {
			writeJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"review": map[string]string{"type": "security", "email": input.Email, "subject": input.Summary}, "review_token": reviewToken, "confirm_after_seconds": 2}})
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		a.renderSecurityContact(w, r, securityContactView{Review: true, SecurityID: request.SecurityID, ReviewToken: reviewToken, Input: input, Fields: securitySubmissionHidden(input)})
		return
	}
	if request.Step != "confirm" || !request.Confirmed {
		a.securityContactError(w, r, api, 400, "review_token", "Please read the details and confirm.")
		return
	}
	flags, ok := a.consumeSecurityReviewToken(request.ReviewToken, input, now)
	if !ok {
		a.securityContactError(w, r, api, 400, "review_token", "Please read the details and confirm.")
		return
	}
	if reason, retry := a.contactRateLimit(r, input.Email, true); reason != "" {
		rejectContactRateLimit(w, r, api, a, reason, retry)
		return
	}
	if flags == "d" {
		fakeID, err := securityReportTrackingID()
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		a.securityContactSuccess(w, api, fakeID, false, r)
		return
	}
	trackingID, statusToken, err := a.createSecurityReport(r.Context(), idWindow, input)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	summary := "A security report was received for component " + sanitizeSecurityLogComponent(input.Component) + ". Severity: " + input.Severity + ". Tracking ID: " + trackingID + "."
	for _, role := range []string{"security", "admin"} {
		if role == "security" && !contactRoleHasWebhook(a.configSnapshot().Server.Contact, "security") {
			continue
		}
		if err := a.queueContactRoleWebhooks(r.Context(), role, "security.report_received", "Security report received", summary, "warning", trackingID, false); err != nil && a.Logger != nil {
			a.Logger.Warn("queue security report webhook", "role", role, "tracking_id", trackingID, "error", err)
		}
	}
	notified := a.notifySecurityReport(r, trackingID, statusToken, input.Email)
	if a.Logger != nil {
		a.Logger.Info("security.report_received", "tracking_id", trackingID, "notified", notified, "severity", input.Severity, "component", sanitizeSecurityLogComponent(input.Component))
	}
	a.securityContactSuccess(w, api, trackingID, notified, r)
}

func securitySubmissionHidden(input securityReportSubmission) []contactHidden {
	return []contactHidden{{"name", input.Name}, {"email", input.Email}, {"researcher_gpg", input.ResearcherGPG}, {"component", input.Component}, {"affected_url", input.AffectedURL}, {"severity", input.Severity}, {"summary", input.Summary}, {"steps", input.Steps}, {"impact", input.Impact}, {"suggested_fix", input.SuggestedFix}, {"cve_requested", strconv.FormatBool(input.CVERequested)}, {"timeline_days", strconv.Itoa(input.TimelineDays)}, {"credit_preference", input.CreditPreference}, {"credit_handle", input.CreditHandle}, {"agreement", strconv.FormatBool(input.Agreement)}, {"app_version", input.AppVersion}, {"commit_hash", input.CommitHash}, {"timestamp", input.Timestamp}, {"request_user_agent", input.RequestUserAgent}}
}

func (a *App) securityContactError(w http.ResponseWriter, r *http.Request, api bool, status int, field, message string) {
	a.securityContactErrorWithStrike(w, r, api, status, field, message, contactStrikeReason(field))
}

func (a *App) securityContactErrorWithStrike(w http.ResponseWriter, r *http.Request, api bool, status int, field, message, strikeReason string) {
	if strikeReason != "" {
		if contactStrike(w, r, api, a, strikeReason) {
			return
		}
	}
	if api {
		token, tokenErr := a.issueContactToken(time.Now(), "contact-form")
		id, question, captchaErr := a.newContactCaptcha(r.Context())
		if tokenErr != nil || captchaErr != nil {
			writeAPIError(w, 503, "SERVICE_UNAVAILABLE", "A fresh challenge could not be issued.")
			return
		}
		provider := a.contactCaptchaProvider(r)
		captcha := map[string]any{"provider": "simple", "captcha_id": id, "question": question}
		if provider != "simple" {
			captcha = map[string]any{"provider": provider, "site_key": a.configSnapshot().Server.Pages.Contact.CaptchaSiteKey, "fallback": map[string]any{"provider": "simple", "captcha_id": id, "question": question}}
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": map[string]string{"code": "VALIDATION_FAILED", "field": field, "message": message}, "data": map[string]any{"form_token": token, "captcha": captcha}})
		return
	}
	if r.Form == nil {
		_ = r.ParseForm()
	}
	input := securityReportSubmission{Name: r.FormValue("name"), Email: r.FormValue("email"), ResearcherGPG: r.FormValue("researcher_gpg"), Component: r.FormValue("component"), AffectedURL: r.FormValue("affected_url"), Severity: r.FormValue("severity"), Summary: r.FormValue("summary"), Steps: r.FormValue("steps"), Impact: r.FormValue("impact"), SuggestedFix: r.FormValue("suggested_fix"), CVERequested: r.FormValue("cve_requested") == "true" || r.FormValue("cve_requested") == "on", CreditPreference: r.FormValue("credit_preference"), CreditHandle: r.FormValue("credit_handle"), Agreement: r.FormValue("agreement") == "true" || r.FormValue("agreement") == "on"}
	if days, err := strconv.Atoi(r.FormValue("timeline_days")); err == nil {
		input.TimelineDays = days
	}
	token, tokenErr := a.issueContactToken(time.Now(), "contact-form")
	id, question, captchaErr := a.newContactCaptcha(r.Context())
	if tokenErr != nil || captchaErr != nil {
		http.Error(w, "A fresh challenge could not be issued.", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	a.renderSecurityContact(w, r, securityContactView{SecurityID: a.currentSecurityID(time.Now()), FormToken: token, CaptchaID: id, CaptchaQuestion: question, Provider: a.contactCaptchaProvider(r), SiteKey: a.configSnapshot().Server.Pages.Contact.CaptchaSiteKey, Input: input, Error: message})
}

func (a *App) securityContactSuccess(w http.ResponseWriter, api bool, trackingID string, notified bool, r *http.Request) {
	message := "We received your report. Your tracking ID is " + trackingID + "."
	if notified {
		message += " A confirmation email is on its way."
	}
	if api {
		writeJSON(w, 200, map[string]any{"ok": true, "data": map[string]string{"tracking_id": trackingID, "message": message}})
		return
	}
	writeInfoPage(w, r, infoPageData{Title: "Security report received", Description: "Report receipt status", Sections: []infoPageSection{{Title: "Security report", Text: message}}}, a)
}

func (a *App) notifySecurityReport(r *http.Request, trackingID, token, email string) bool {
	if !a.emailConfigured() {
		return false
	}
	statusURL, absolute := a.BuildAbsoluteURL(r, "/server/security/report/"+trackingID)
	if !absolute {
		a.warnMissingPublicOrigin(r, "security report acknowledgment email")
		return false
	}
	statusURL += "?token=" + url.QueryEscape(token)
	msg := service.EmailMessage{To: email, Subject: "Security report received", Text: "We received your security report. Tracking ID: " + trackingID + "\nStatus: " + statusURL + "\nThis message contains no vulnerability details."}
	if err := a.sendEmail(r.Context(), msg); err != nil {
		if a.Logger != nil {
			a.Logger.Warn("send security report acknowledgment", "tracking_id", trackingID, "error", err)
		}
		return false
	}
	return true
}

func contactOriginAllowed(a *App, r *http.Request) bool {
	fetchSite := strings.TrimSpace(strings.ToLower(r.Header.Get("Sec-Fetch-Site")))
	if fetchSite != "" && fetchSite != "same-origin" {
		return false
	}
	actual := r.Header.Get("Origin")
	if actual == "" {
		if ref, err := url.Parse(r.Referer()); err == nil {
			actual = ref.Scheme + "://" + ref.Host
		}
	}
	if actual == "" {
		return fetchSite == "same-origin"
	}
	want, err := url.Parse(a.BuildURL(r, "/"))
	if err != nil {
		return false
	}
	got, err := url.Parse(actual)
	return err == nil && strings.EqualFold(got.Scheme, want.Scheme) && strings.EqualFold(got.Host, want.Host)
}

func (a *App) wellKnownChangePassword(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	destination := "/server/auth/password/forgot"
	if _, _, authenticated := a.currentUser(r); authenticated {
		destination = "/users/security/password"
	}
	http.Redirect(w, r, destination, http.StatusFound)
}
