package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/server/service"
)

type generalContactRequest struct {
	Type            string `json:"type"`
	Name            string `json:"name"`
	Email           string `json:"email"`
	ReportedURL     string `json:"reported_url"`
	Reason          string `json:"reason"`
	CopyrightedWork string `json:"copyrighted_work"`
	GoodFaith       bool   `json:"good_faith"`
	Accuracy        bool   `json:"accuracy"`
	Signature       string `json:"signature"`
	RequestKind     string `json:"request_kind"`
	Subject         string `json:"subject"`
	Message         string `json:"message"`
	FormToken       string `json:"form_token"`
	ReviewToken     string `json:"review_token"`
	CaptchaID       string `json:"captcha_id"`
	CaptchaAnswer   string `json:"captcha_answer"`
	CaptchaResponse string `json:"captcha_response"`
	Website         string `json:"website"`
	Step            string `json:"step"`
	Confirmed       bool   `json:"confirmed"`
}

type generalContactPageData struct {
	Type                                                       string
	Chooser                                                    bool
	Review                                                     bool
	Request                                                    generalContactRequest
	FormToken, ReviewToken, CaptchaID, CaptchaQuestion         string
	Fields                                                     []contactHidden
	AbuseEmail                                                 string
	ExampleURL                                                 string
	Provider, SiteKey                                          string
	Error                                                      string
	Tracking, TrackingNoscript                                 template.HTML
	Theme, NextTheme, ThemeIcon, CSRFToken, Lang, Dir          string
	ConsentBanner, AnnouncementBanners, HeaderHTML, FooterHTML template.HTML
}

var generalContactTemplate = template.Must(template.New("general-contact").Parse(`<!doctype html><html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><meta name="color-scheme" content="dark light"><title>Reports · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/public.css">{{.Tracking}}</head><body><a class="skip-link" href="#main-content">Skip to main content</a><a class="skip-link" href="#navigation">Skip to navigation</a>{{.ConsentBanner}}{{.AnnouncementBanners}}<input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="Toggle navigation"><header class="site-header"><a href="/" class="site-brand">usenexus</a><nav id="navigation" class="nav-links" aria-label="Main navigation"><a class="nav-link" href="/">Home</a><a class="nav-link" href="/groups">Groups</a></nav><label for="nav-toggle" class="nav-toggle" aria-label="Toggle navigation">☰</label><div class="site-header-actions"><a href="/server/preferences" class="site-header-link">Preferences</a><form class="theme-toggle-form" action="/server/preferences" method="post"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><input type="hidden" name="theme" value="{{.NextTheme}}"><button class="theme-button" type="submit" aria-label="Switch theme" title="Switch theme">{{.ThemeIcon}}</button></form></div>{{.HeaderHTML}}</header><div class="nav-panel" id="nav-panel"><label for="nav-toggle" class="nav-close" aria-label="Close menu">Close</label><a class="nav-link" href="/">Home</a><a class="nav-link" href="/groups">Groups</a></div><label for="nav-toggle" class="nav-overlay"></label><main id="main-content" class="site-main"><div class="container container-sm">{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}<p class="page-lead">This form is only for security reports, terms violations at a URL on this site, DMCA notices and privacy requests. It cannot be used for support, bug reports, feature requests or general questions.</p>{{if .Chooser}}<header class="page-header"><h1 class="page-title">Choose a report type.</h1></header><section class="section-card" aria-labelledby="report-type-heading"><h2 id="report-type-heading">Available report types</h2><ul><li><a href="/server/contact?type=abuse">Report abuse</a></li><li><a href="/server/contact?type=dmca">Send a DMCA notice</a></li><li><a href="/server/contact?type=privacy">Make a privacy request</a></li></ul></section><section class="section-card" aria-labelledby="security-issues-heading"><h2 id="security-issues-heading">Security Issues</h2><p>To report a security vulnerability, consult our <a href="/server/security">security policy</a>.</p></section><section class="section-card" aria-labelledby="abuse-reports-heading"><h2 id="abuse-reports-heading">Abuse Reports</h2><p>To report abusive content or a terms violation, choose the type Abuse above. To send a DMCA notice, choose the type DMCA.</p>{{if .AbuseEmail}}<p><span>Or email</span> {{.AbuseEmail}}.</p>{{end}}</section>{{else if .Review}}<header class="page-header"><h1 class="page-title">Review {{.Type}} report</h1></header><section class="section-card" aria-labelledby="review-report-heading"><h2 id="review-report-heading">Review report details</h2><p>Email: <strong>{{.Request.Email}}</strong></p><p>Subject: {{.Request.Subject}}</p><form method="post" action="/server/contact"><input type="hidden" name="step" value="confirm"><input type="hidden" name="type" value="{{.Type}}"><input type="hidden" name="review_token" value="{{.ReviewToken}}">{{range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{end}}<label><input type="checkbox" name="confirmed" value="true" required> This email address is correct, and this is a genuine report, not an advertisement, a solicitation or spam</label><button type="submit">Confirm report</button></form><form method="post" action="/server/contact"><input type="hidden" name="type" value="{{.Type}}"><input type="hidden" name="step" value="edit">{{range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">{{end}}<button type="submit">Edit report</button></form></section>{{else}}<header class="page-header"><h1 class="page-title">{{if eq .Type "abuse"}}Report abuse{{else if eq .Type "dmca"}}Send a DMCA notice{{else}}Make a privacy request{{end}}</h1></header><section class="section-card" aria-labelledby="report-details-heading"><h2 id="report-details-heading">Report details</h2><form method="post" action="/server/contact"><input type="hidden" name="type" value="{{.Type}}"><input type="hidden" name="form_token" value="{{.FormToken}}"><input type="hidden" name="captcha_id" value="{{.CaptchaID}}"><input type="hidden" name="step" value="submit"><div hidden><label for="website">Leave this field empty</label><input id="website" name="website" tabindex="-1" autocomplete="off"></div><label>Name (required) <input name="name" maxlength="100" required value="{{.Request.Name}}"></label><label>Email (required) <input name="email" type="email" maxlength="254" required value="{{.Request.Email}}"></label>{{if or (eq .Type "abuse") (eq .Type "dmca")}}<label>Reported URL (required) <input name="reported_url" type="url" maxlength="2048" required aria-describedby="reported-url-help" value="{{.Request.ReportedURL}}"></label><small id="reported-url-help"><span>A page on this site, for example</span> <code>{{if .ExampleURL}}{{.ExampleURL}}{{else}}this site{{end}}/...</code></small>{{end}}{{if eq .Type "abuse"}}<label>Reason (required) <select name="reason" required><option value="illegal_content">Illegal content</option><option value="terms_violation">Terms violation</option><option value="harassment">Harassment</option><option value="malware_phishing">Malware or phishing</option><option value="other">Other</option></select></label>{{end}}{{if eq .Type "dmca"}}<label>Copyrighted work (required) <textarea name="copyrighted_work" maxlength="2000" required>{{.Request.CopyrightedWork}}</textarea></label><label><input type="checkbox" name="good_faith" value="true" required> I have a good-faith belief that this use is not authorized by the copyright owner, its agent or the law</label><label><input type="checkbox" name="accuracy" value="true" required> The information is accurate and, under penalty of perjury, I am the owner or authorized to act for the owner</label><label>Signature (required) <input name="signature" maxlength="100" required value="{{.Request.Signature}}"></label>{{end}}{{if eq .Type "privacy"}}<label>Request kind (required) <select name="request_kind" required><option value="access">Access</option><option value="export">Export</option><option value="deletion">Deletion</option><option value="correction">Correction</option><option value="opt_out">Opt out</option><option value="other">Other</option></select></label>{{end}}<label>Subject (required) <input name="subject" maxlength="200" required value="{{.Request.Subject}}"></label><label>Message (required) <textarea name="message" maxlength="5000" required>{{.Request.Message}}</textarea></label>{{if eq .Provider "recaptcha"}}<div class="g-recaptcha" data-sitekey="{{.SiteKey}}"></div><script src="https://www.google.com/recaptcha/api.js" async defer></script><noscript><p>{{.CaptchaQuestion}}</p><label>Captcha answer <input name="captcha_answer" inputmode="numeric" required></label></noscript>{{else if eq .Provider "hcaptcha"}}<div class="h-captcha" data-sitekey="{{.SiteKey}}"></div><script src="https://js.hcaptcha.com/1/api.js" async defer></script><noscript><p>{{.CaptchaQuestion}}</p><label>Captcha answer <input name="captcha_answer" inputmode="numeric" required></label></noscript>{{else}}<p>{{.CaptchaQuestion}}</p><label>Captcha answer (required) <input name="captcha_answer" inputmode="numeric" required></label>{{end}}<button type="submit">Review report</button></form></section><p>To report a security vulnerability, see <a href="/server/security">/server/security</a>.</p>{{end}}</div></main><footer class="site-footer">{{.FooterHTML}}<nav aria-label="Footer"><a href="/server/about">About</a><a href="/server/help">Help</a><a href="/server/privacy">Privacy</a><a href="/server/terms">Terms</a><a href="/server/preferences">Preferences</a></nav><span>usenexus</span></footer>
{{.TrackingNoscript}}
</body></html>`))

func (a *App) generalContactPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodPost {
		a.handleGeneralContact(w, r, false, generalContactRequest{})
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	typeName := r.URL.Query().Get("type")
	if typeName != "abuse" && typeName != "dmca" && typeName != "privacy" {
		a.renderGeneralContact(w, r, generalContactPageData{Chooser: true, AbuseEmail: a.publicAbuseEmail(r)})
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
	provider := a.contactCaptchaProvider(r)
	a.renderGeneralContact(w, r, generalContactPageData{Type: typeName, FormToken: formToken, CaptchaID: captchaID, CaptchaQuestion: question, ExampleURL: a.BuildURL(r, ""), Provider: provider, SiteKey: a.configSnapshot().Server.Pages.Contact.CaptchaSiteKey})
}

func (a *App) renderGeneralContact(w http.ResponseWriter, r *http.Request, data generalContactPageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	data.Tracking = a.trackingScriptMarkup(r)
	data.TrackingNoscript = a.trackingNoscriptMarkup(r)
	data.Theme = preferenceTheme(r)
	data.NextTheme = nextPreferenceTheme(data.Theme)
	data.ThemeIcon = themeIcon(data.Theme)
	data.CSRFToken = ensurePreferenceCSRF(w, r, a)
	data.Lang = requestLanguage(r)
	data.Dir = i18n.Direction(data.Lang)
	data.CaptchaQuestion = translateGeneralContactCaptchaQuestion(data.Lang, data.CaptchaQuestion)
	data.ConsentBanner = consentBannerHTML([]*App{a}, r, data.CSRFToken)
	data.AnnouncementBanners = announcementBannersHTML([]*App{a}, r, data.CSRFToken)
	data.HeaderHTML = infoOperatorHTML([]*App{a}, r, "header")
	data.FooterHTML = infoOperatorHTML([]*App{a}, r, "footer")
	if err := executeGeneralContactTemplate(w, data); err != nil {
		return
	}
}

var contactCaptchaQuestionPattern = regexp.MustCompile(`^What is ([0-9]+) ([+-]) ([0-9]+)\?$`)

func translateGeneralContactCaptchaQuestion(lang, question string) string {
	parts := contactCaptchaQuestionPattern.FindStringSubmatch(question)
	if len(parts) != 4 {
		return question
	}
	return i18n.TranslateFormat(lang, "server_pages.contact_captcha_question", map[string]string{
		"left": parts[1], "operator": parts[2], "right": parts[3],
	})
}

func executeGeneralContactTemplate(w io.Writer, data generalContactPageData) error {
	var body strings.Builder
	if err := generalContactTemplate.Execute(&body, data); err != nil {
		return err
	}
	_, err := io.WriteString(w, string(translateServerPageHTML(data.Lang, body.String())))
	return err
}

func (a *App) publicAbuseEmail(requests ...*http.Request) string {
	var request *http.Request
	if len(requests) > 0 {
		request = requests[0]
	}
	fqdn := a.requestFQDN(request)
	for _, value := range []string{a.configSnapshot().Server.Contact.Abuse.Email, a.configSnapshot().Server.Contact.General.Email} {
		value = strings.TrimSpace(strings.ReplaceAll(value, "{fqdn}", fqdn))
		if value != "" {
			return value
		}
	}
	return ""
}

func (a *App) generalContactAPI(w http.ResponseWriter, r *http.Request) {
	if !a.configSnapshot().Server.Pages.Contact.Enabled {
		writeGeneralContactAPIError(w, r, 404, "NOT_FOUND", "The contact form is disabled.")
		return
	}
	if r.Method == http.MethodPost {
		a.handleGeneralContact(w, r, true, generalContactRequest{})
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		writeGeneralContactAPIError(w, r, 405, "METHOD_NOT_ALLOWED", "Use GET or POST.")
		return
	}
	token, err := a.issueContactToken(time.Now(), "contact-form")
	if err != nil {
		writeGeneralContactAPIError(w, r, 500, "INTERNAL_ERROR", "The form could not be prepared.")
		return
	}
	id, question, err := a.newContactCaptcha(r.Context())
	if err != nil {
		writeGeneralContactAPIError(w, r, 503, "SERVICE_UNAVAILABLE", "The captcha could not be prepared.")
		return
	}
	fields := []map[string]any{{"name": "name", "type": "text", "required": true, "max_length": 100}, {"name": "email", "type": "email", "required": true, "max_length": 254}, {"name": "reported_url", "type": "url", "required": false, "max_length": 2048, "required_when": map[string]any{"field": "type", "in": []string{"abuse", "dmca"}}}, {"name": "reason", "type": "enum", "required": false, "max_length": nil, "required_when": map[string]string{"field": "type", "equals": "abuse"}}, {"name": "copyrighted_work", "type": "textarea", "required": false, "max_length": 2000, "required_when": map[string]string{"field": "type", "equals": "dmca"}}, {"name": "good_faith", "type": "checkbox", "required": false, "max_length": nil, "required_when": map[string]string{"field": "type", "equals": "dmca"}}, {"name": "accuracy", "type": "checkbox", "required": false, "max_length": nil, "required_when": map[string]string{"field": "type", "equals": "dmca"}}, {"name": "signature", "type": "text", "required": false, "max_length": 100, "required_when": map[string]string{"field": "type", "equals": "dmca"}}, {"name": "request_kind", "type": "enum", "required": false, "max_length": nil, "required_when": map[string]string{"field": "type", "equals": "privacy"}}, {"name": "subject", "type": "text", "required": true, "max_length": 200}, {"name": "message", "type": "textarea", "required": true, "max_length": 5000}}
	provider := a.contactCaptchaProvider(r)
	question = translateGeneralContactCaptchaQuestion(requestLanguage(r), question)
	captcha := map[string]any{"provider": "simple", "captcha_id": id, "question": question}
	if provider != "simple" {
		captcha = map[string]any{"provider": provider, "site_key": a.configSnapshot().Server.Pages.Contact.CaptchaSiteKey, "fallback": map[string]any{"provider": "simple", "captcha_id": id, "question": question}}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"fields": fields, "captcha": captcha, "form_token": token, "types": []string{"abuse", "dmca", "privacy"}, "security_url": a.BuildURL(r, "/server/security"), "abuse_email": a.publicAbuseEmail(r)}})
}

func writeGeneralContactAPIError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	writeAPIError(w, status, code, translateServerPageText(requestLanguage(r), message))
}

func (a *App) handleGeneralContact(w http.ResponseWriter, r *http.Request, api bool, request generalContactRequest) {
	var apiFields map[string]json.RawMessage
	if api {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
		if err != nil {
			writeGeneralContactAPIError(w, r, 400, "BAD_REQUEST", "The report form is invalid.")
			return
		}
		if err := json.Unmarshal(body, &apiFields); err != nil || apiFields == nil {
			writeGeneralContactAPIError(w, r, 400, "BAD_REQUEST", "The report form is invalid.")
			return
		}
		decoder := newRequestJSONDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			writeGeneralContactAPIError(w, r, 400, "BAD_REQUEST", "The report form is invalid.")
			return
		}
	} else {
		if err := parseLimitedForm(w, r, 256<<10); err != nil {
			http.Error(w, "The report form is invalid.", 400)
			return
		}
		if !contactOriginAllowed(a, r) {
			contactStrike(w, r, false, a, "origin")
			if w.Header().Get("Retry-After") == "" {
				http.Error(w, "Please submit the form from this site.", 400)
			}
			return
		}
		if !generalContactFormShape(r.Form, r.FormValue("type")) {
			a.generalContactError(w, r, false, 400, "form", "The report form is invalid.")
			return
		}
		request = generalContactRequest{Type: r.FormValue("type"), Name: r.FormValue("name"), Email: r.FormValue("email"), ReportedURL: r.FormValue("reported_url"), Reason: r.FormValue("reason"), CopyrightedWork: r.FormValue("copyrighted_work"), GoodFaith: r.FormValue("good_faith") == "true" || r.FormValue("good_faith") == "on", Accuracy: r.FormValue("accuracy") == "true" || r.FormValue("accuracy") == "on", Signature: r.FormValue("signature"), RequestKind: r.FormValue("request_kind"), Subject: r.FormValue("subject"), Message: r.FormValue("message"), FormToken: r.FormValue("form_token"), ReviewToken: r.FormValue("review_token"), CaptchaID: r.FormValue("captcha_id"), CaptchaAnswer: r.FormValue("captcha_answer"), CaptchaResponse: contactCaptchaResponse(r), Website: r.FormValue("website"), Step: r.FormValue("step"), Confirmed: r.FormValue("confirmed") == "true" || r.FormValue("confirmed") == "on"}
	}
	if request.Type != "abuse" && request.Type != "dmca" && request.Type != "privacy" {
		a.generalContactError(w, r, api, 400, "type", "Choose a report type.")
		return
	}
	if api {
		if !generalContactJSONShape(apiFields, request.Type) {
			a.generalContactError(w, r, true, 400, "form", "The report form is invalid.")
			return
		}
	}
	if request.Step == "" {
		request.Step = "submit"
	}
	request = normalizeGeneralContact(request)
	if request.Step == "edit" {
		token, err := a.issueContactToken(time.Now(), "contact-form")
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		id, question, err := a.newContactCaptcha(r.Context())
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		a.renderGeneralContact(w, r, generalContactPageData{Type: request.Type, Request: request, FormToken: token, CaptchaID: id, CaptchaQuestion: question})
		return
	}
	if err := a.validateGeneralContact(request, r); err != nil {
		a.generalContactError(w, r, api, 400, "content", "Your message could not be sent")
		return
	}
	if reason, retry := a.contactRateLimit(r, request.Email, false); reason != "" {
		rejectContactRateLimit(w, r, api, a, reason, retry)
		return
	}
	now := time.Now()
	if request.Step == "submit" {
		if reason := a.validateContactTokenReason(request.FormToken, "contact-form", now, time.Duration(a.configSnapshot().Server.Pages.Contact.Antispam.MinFillSeconds)*time.Second, time.Duration(a.configSnapshot().Server.Pages.Contact.Antispam.MaxAgeSeconds)*time.Second, true); reason != "" {
			a.generalContactErrorWithStrike(w, r, api, 400, "form_token", "Please wait a moment and submit again.", reason)
			return
		}
		if !a.verifyContactCaptcha(r.Context(), r, request.CaptchaID, request.CaptchaAnswer, request.CaptchaResponse) {
			a.generalContactError(w, r, api, 400, "captcha", "The captcha answer was not accepted.")
			return
		}
		if strings.TrimSpace(request.Website) != "" {
			contactStrike(w, r, api, a, "honeypot")
			request.Website = "d"
		}
		token, err := a.generalContactReviewToken(request, now)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if api {
			writeJSON(w, 200, map[string]any{"ok": true, "data": map[string]any{"review": map[string]string{"type": request.Type, "email": request.Email, "subject": request.Subject}, "review_token": token, "confirm_after_seconds": a.configSnapshot().Server.Pages.Contact.Antispam.ReviewMinSeconds}})
			return
		}
		a.renderGeneralContact(w, r, generalContactPageData{Type: request.Type, Review: true, Request: request, ReviewToken: token, Fields: generalContactHidden(request)})
		return
	}
	if request.Step != "confirm" || !request.Confirmed {
		a.generalContactError(w, r, api, 400, "review_token", "Please read the details and confirm.")
		return
	}
	if !a.validateGeneralContactReviewToken(request, now) {
		a.generalContactError(w, r, api, 400, "review_token", "Please read the details and confirm.")
		return
	}
	if request.Website == "d" {
		a.generalContactSuccess(w, api, "", false, r)
		return
	}
	if reason, retry := a.contactRateLimit(r, request.Email, true); reason != "" {
		rejectContactRateLimit(w, r, api, a, reason, retry)
		return
	}
	if a.isDuplicateContact(request) {
		logContactBlocked(a, r, "duplicate")
		a.generalContactSuccess(w, api, "", false, r)
		return
	}
	to := a.generalContactRecipient(request.Type, r)
	if to == "" {
		a.generalContactError(w, r, api, 503, "delivery", "The report could not be delivered.")
		return
	}
	if !a.emailConfigured() {
		a.generalContactError(w, r, api, 503, "delivery", "The report could not be delivered.")
		return
	}
	body := fmt.Sprintf("Type: %s\nName: %s\nEmail: %s\n", request.Type, request.Name, request.Email)
	if request.ReportedURL != "" {
		body += "Reported URL: " + request.ReportedURL + "\n"
	}
	if request.Reason != "" {
		body += "Reason: " + request.Reason + "\n"
	}
	if request.CopyrightedWork != "" {
		body += "Copyrighted work: " + request.CopyrightedWork + "\nGood-faith statement: " + fmt.Sprint(request.GoodFaith) + "\nAccuracy statement: " + fmt.Sprint(request.Accuracy) + "\nSignature: " + request.Signature + "\n"
	}
	if request.RequestKind != "" {
		body += "Request kind: " + request.RequestKind + "\n"
	}
	body += "\n" + request.Message
	if err := a.sendEmail(r.Context(), service.EmailMessage{To: to, ReplyTo: request.Email, Subject: "[usenexus contact] " + request.Subject, Text: body}); err != nil {
		a.generalContactError(w, r, api, 503, "delivery", "The report could not be delivered.")
		return
	}
	a.queueContactReportWebhooks(r.Context(), request.Type, request)
	a.generalContactSuccess(w, api, "", true, r)
}

func normalizeGeneralContact(value generalContactRequest) generalContactRequest {
	value.Type = strings.TrimSpace(strings.ToLower(value.Type))
	value.Name, value.Email = strings.TrimSpace(value.Name), strings.TrimSpace(value.Email)
	value.ReportedURL, value.Subject, value.Message = strings.TrimSpace(value.ReportedURL), strings.TrimSpace(value.Subject), strings.TrimSpace(value.Message)
	value.Reason, value.CopyrightedWork = strings.TrimSpace(value.Reason), strings.TrimSpace(value.CopyrightedWork)
	value.Signature, value.RequestKind = strings.TrimSpace(value.Signature), strings.TrimSpace(value.RequestKind)
	return value
}

var contactLinkPattern = regexp.MustCompile(`(?i)(https?://[^\s]+|www\.[^\s]+|\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s]*)?)`)

func (a *App) validateGeneralContact(value generalContactRequest, r *http.Request) error {
	address, err := mail.ParseAddress(value.Email)
	if strings.TrimSpace(value.Name) == "" || len([]rune(value.Name)) > 100 {
		return errors.New("name is required and must be at most 100 characters")
	}
	if err != nil || address.Address != value.Email || strings.ContainsAny(value.Email, ",;<>\r\n") || len([]rune(value.Email)) > 254 {
		return errors.New("email must contain one valid address")
	}
	if value.Subject == "" || len([]rune(value.Subject)) > 200 || value.Message == "" || len([]rune(value.Message)) > 5000 {
		return errors.New("subject or message is invalid")
	}
	fields := []string{value.Name, value.Email, value.Subject, value.Message, value.ReportedURL, value.Reason, value.CopyrightedWork, value.Signature, value.RequestKind}
	policy := a.configSnapshot().Server.Pages.Contact.Antispam
	for _, field := range fields {
		if !utf8.ValidString(field) {
			return errors.New("a field is not valid UTF-8")
		}
		for _, char := range field {
			if (char >= 0x202a && char <= 0x202e) || (char >= 0x2066 && char <= 0x2069) || char == 0x200b || char == 0x200c || char == 0x200d || char == 0xfeff {
				return errors.New("formatting characters are prohibited")
			}
			if unicode.IsControl(char) && (value.Name == field || value.Email == field || value.Subject == field) {
				return errors.New("control characters are prohibited")
			}
		}
		if policy.RejectMarkup {
			decoded := html.UnescapeString(strings.ToLower(field))
			if strings.ContainsAny(decoded, "<>") || strings.Contains(decoded, "[url") || strings.Contains(decoded, "[img") || strings.Contains(decoded, "[b]") || strings.Contains(decoded, "[/") {
				return errors.New("markup is prohibited")
			}
		}
	}
	if _, err := mail.ParseAddress(value.Email); err != nil {
		return errors.New("email is invalid")
	}
	_, emailDomain, found := strings.Cut(value.Email, "@")
	if found {
		for _, blocked := range policy.BlockedEmailDomains {
			if strings.EqualFold(strings.TrimPrefix(blocked, "@"), emailDomain) {
				return errors.New("email domain is blocked")
			}
		}
	}
	allText := strings.Join(fields, "\n")
	for _, word := range policy.BlockedWords {
		if word != "" && strings.Contains(strings.ToLower(allText), strings.ToLower(word)) {
			return errors.New("blocked content")
		}
	}
	allowedHosts := map[string]bool{}
	if current, parseErr := url.Parse(a.BuildURL(r, "/")); parseErr == nil {
		allowedHosts[strings.ToLower(current.Hostname())] = true
	}
	for _, host := range domainListForMode(os.Getenv("DOMAIN"), a.configSnapshot().Server.Mode) {
		allowedHosts[strings.ToLower(host)] = true
	}
	if value.Name != "" && len(contactLinkPattern.FindAllString(value.Name, -1)) > 0 {
		return errors.New("links are prohibited in names")
	}
	if value.Subject != "" && len(contactLinkPattern.FindAllString(value.Subject, -1)) > 0 {
		return errors.New("links are prohibited in subjects")
	}
	linkCount := 0
	linkText := strings.ReplaceAll(strings.Join(fields[3:], "\n"), value.Email, "")
	for _, match := range contactLinkPattern.FindAllString(linkText, -1) {
		if strings.Contains(match, "@") {
			continue
		}
		linkCount++
		candidate := match
		if strings.HasPrefix(strings.ToLower(candidate), "www.") {
			candidate = "https://" + candidate
		}
		if !strings.Contains(candidate, "://") {
			candidate = "https://" + candidate
		}
		parsed, parseErr := url.Parse(candidate)
		if parseErr != nil || !allowedHosts[strings.ToLower(parsed.Hostname())] {
			return errors.New("external links are prohibited")
		}
	}
	if policy.MaxLinks >= 0 && linkCount > policy.MaxLinks {
		return errors.New("too many links")
	}
	if value.Type == "abuse" {
		switch value.Reason {
		case "illegal_content", "terms_violation", "harassment", "malware_phishing", "other":
		default:
			return errors.New("reason is required")
		}
	}
	if value.Type == "dmca" {
		if value.CopyrightedWork == "" || len([]rune(value.CopyrightedWork)) > 2000 || !value.GoodFaith || !value.Accuracy || value.Signature == "" || len([]rune(value.Signature)) > 100 {
			return errors.New("required DMCA information is missing")
		}
	}
	if value.Type == "privacy" {
		switch value.RequestKind {
		case "access", "export", "deletion", "correction", "opt_out", "other":
		default:
			return errors.New("request kind is required")
		}
	}
	if value.Type == "abuse" || value.Type == "dmca" {
		u, parseErr := url.ParseRequestURI(value.ReportedURL)
		if parseErr != nil || u.Host == "" || !allowedHosts[strings.ToLower(u.Hostname())] {
			return errors.New("reported_url must name a page on this site")
		}
		path := strings.TrimSuffix(u.Path, "/")
		if path == "" || path == "/server/contact" || strings.HasPrefix(path, "/api/") || strings.HasPrefix(path, "/server/"+a.configSnapshot().Server.AdminPath) {
			return errors.New("reported_url does not identify a reportable location")
		}
	}
	return nil
}

func (a *App) generalContactReviewToken(value generalContactRequest, now time.Time) (string, error) {
	value.FormToken, value.ReviewToken, value.CaptchaID, value.CaptchaAnswer, value.Step = "", "", "", "", ""
	value.CaptchaResponse = ""
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	return a.issueContactToken(now, "contact-review:"+hex.EncodeToString(digest[:]))
}

func (a *App) validateGeneralContactReviewToken(value generalContactRequest, now time.Time) bool {
	token := value.ReviewToken
	value.FormToken, value.ReviewToken, value.CaptchaID, value.CaptchaAnswer, value.Step, value.Confirmed, value.CaptchaResponse = "", "", "", "", "", false, ""
	data, err := json.Marshal(value)
	if err != nil {
		return false
	}
	digest := sha256.Sum256(data)
	return a.validateContactToken(token, "contact-review:"+hex.EncodeToString(digest[:]), now, time.Duration(a.configSnapshot().Server.Pages.Contact.Antispam.ReviewMinSeconds)*time.Second, time.Duration(a.configSnapshot().Server.Pages.Contact.Antispam.ReviewMaxSeconds)*time.Second, true)
}

func generalContactHidden(value generalContactRequest) []contactHidden {
	fields := []contactHidden{{"name", value.Name}, {"email", value.Email}}
	switch value.Type {
	case "abuse":
		fields = append(fields, contactHidden{"reported_url", value.ReportedURL}, contactHidden{"reason", value.Reason})
	case "dmca":
		fields = append(fields, contactHidden{"reported_url", value.ReportedURL}, contactHidden{"copyrighted_work", value.CopyrightedWork}, contactHidden{"good_faith", fmt.Sprint(value.GoodFaith)}, contactHidden{"accuracy", fmt.Sprint(value.Accuracy)}, contactHidden{"signature", value.Signature})
	case "privacy":
		fields = append(fields, contactHidden{"request_kind", value.RequestKind})
	}
	return append(fields, contactHidden{"subject", value.Subject}, contactHidden{"message", value.Message}, contactHidden{"website", value.Website})
}

func generalContactFormShape(values map[string][]string, kind string) bool {
	allowed := map[string]bool{"type": true, "name": true, "email": true, "subject": true, "message": true, "form_token": true, "captcha_id": true, "captcha_answer": true, "captcha_response": true, "g-recaptcha-response": true, "h-captcha-response": true, "website": true, "step": true, "review_token": true, "confirmed": true}
	if kind == "abuse" {
		allowed["reported_url"], allowed["reason"] = true, true
	}
	if kind == "dmca" {
		allowed["reported_url"], allowed["copyrighted_work"], allowed["good_faith"], allowed["accuracy"], allowed["signature"] = true, true, true, true, true
	}
	if kind == "privacy" {
		allowed["request_kind"] = true
	}
	for key := range values {
		if !allowed[key] {
			return false
		}
	}
	return true
}

func generalContactJSONShape(values map[string]json.RawMessage, kind string) bool {
	if _, exists := values["website"]; exists {
		return false
	}
	form := make(map[string][]string, len(values))
	for key := range values {
		form[key] = nil
	}
	form["captcha_response"] = nil
	return generalContactFormShape(form, kind)
}

func contactCaptchaResponse(r *http.Request) string {
	if value := r.FormValue("g-recaptcha-response"); value != "" {
		return value
	}
	if value := r.FormValue("h-captcha-response"); value != "" {
		return value
	}
	return r.FormValue("captcha_response")
}

func (a *App) generalContactError(w http.ResponseWriter, r *http.Request, api bool, status int, field, message string) {
	a.generalContactErrorWithStrike(w, r, api, status, field, message, contactStrikeReason(field))
}

func (a *App) generalContactErrorWithStrike(w http.ResponseWriter, r *http.Request, api bool, status int, field, message, strikeReason string) {
	if strikeReason != "" {
		if contactStrike(w, r, api, a, strikeReason) {
			return
		}
	}
	if api {
		token, tokenErr := a.issueContactToken(time.Now(), "contact-form")
		id, question, captchaErr := a.newContactCaptcha(r.Context())
		if tokenErr != nil || captchaErr != nil {
			writeGeneralContactAPIError(w, r, 503, "SERVICE_UNAVAILABLE", "A fresh challenge could not be issued.")
			return
		}
		question = translateGeneralContactCaptchaQuestion(requestLanguage(r), question)
		provider := a.contactCaptchaProvider(r)
		captcha := map[string]any{"provider": "simple", "captcha_id": id, "question": question}
		if provider != "simple" {
			captcha = map[string]any{"provider": provider, "site_key": a.configSnapshot().Server.Pages.Contact.CaptchaSiteKey, "fallback": map[string]any{"provider": "simple", "captcha_id": id, "question": question}}
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": map[string]string{"code": "VALIDATION_FAILED", "field": field, "message": translateServerPageText(requestLanguage(r), message)}, "data": map[string]any{"form_token": token, "captcha": captcha}})
		return
	}
	if r.Form == nil {
		_ = r.ParseForm()
	}
	value := generalContactRequest{Type: r.FormValue("type"), Name: r.FormValue("name"), Email: r.FormValue("email"), ReportedURL: r.FormValue("reported_url"), Reason: r.FormValue("reason"), CopyrightedWork: r.FormValue("copyrighted_work"), GoodFaith: r.FormValue("good_faith") == "true" || r.FormValue("good_faith") == "on", Accuracy: r.FormValue("accuracy") == "true" || r.FormValue("accuracy") == "on", Signature: r.FormValue("signature"), RequestKind: r.FormValue("request_kind"), Subject: r.FormValue("subject"), Message: r.FormValue("message")}
	data := generalContactPageData{Chooser: true, AbuseEmail: a.publicAbuseEmail(r), Error: message}
	if value.Type == "abuse" || value.Type == "dmca" || value.Type == "privacy" {
		token, tokenErr := a.issueContactToken(time.Now(), "contact-form")
		id, question, captchaErr := a.newContactCaptcha(r.Context())
		if tokenErr != nil || captchaErr != nil {
			http.Error(w, "A fresh challenge could not be issued.", http.StatusServiceUnavailable)
			return
		}
		question = translateGeneralContactCaptchaQuestion(requestLanguage(r), question)
		data = generalContactPageData{Type: value.Type, Request: value, FormToken: token, CaptchaID: id, CaptchaQuestion: question, ExampleURL: a.BuildURL(r, ""), Provider: a.contactCaptchaProvider(r), SiteKey: a.configSnapshot().Server.Pages.Contact.CaptchaSiteKey, Error: message}
	}
	data.Lang = requestLanguage(r)
	data.Dir = i18n.Direction(data.Lang)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = executeGeneralContactTemplate(w, data)
}

func contactStrikeReason(field string) string {
	switch field {
	case "captcha":
		return "captcha"
	case "content":
		return "content"
	case "form_token":
		return "fill_time"
	case "review_token":
		return "review"
	default:
		return ""
	}
}

func (a *App) generalContactSuccess(w http.ResponseWriter, api bool, _ string, _ bool, r *http.Request) {
	message := "Thank you for your message. We'll respond soon."
	if api {
		writeJSON(w, 200, map[string]any{"ok": true, "data": map[string]string{"message": translateServerPageText(requestLanguage(r), message)}})
		return
	}
	writeInfoPage(w, r, infoPageData{Title: "Report received", Description: "Report receipt status", Sections: []infoPageSection{{Title: "Report received", Text: message}}}, a)
}

func (a *App) generalContactRecipient(kind string, requests ...*http.Request) string {
	var request *http.Request
	if len(requests) > 0 {
		request = requests[0]
	}
	fqdn := a.requestFQDN(request)
	var candidates []string
	if kind == "privacy" {
		candidates = []string{a.configSnapshot().Server.Contact.DPO.Email, a.configSnapshot().Server.Contact.General.Email, a.configSnapshot().Server.Contact.Admin.Email}
	} else {
		candidates = []string{a.configSnapshot().Server.Contact.Abuse.Email, a.configSnapshot().Server.Contact.General.Email, a.configSnapshot().Server.Contact.Admin.Email}
	}
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(strings.ReplaceAll(candidate, "{fqdn}", fqdn))
		if parsed, err := mail.ParseAddress(candidate); err == nil && parsed.Address == candidate {
			return candidate
		}
	}
	return ""
}
