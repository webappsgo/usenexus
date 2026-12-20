package server

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) adminEmailTemplates(w http.ResponseWriter, r *http.Request) {
	templates := emailTemplates{directory: a.EmailTemplateDir}
	_, ok := a.adminBearerAPIRequest(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	name := chi.URLParam(r, "name")
	if name == "" {
		names, err := templates.names()
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		result := make([]map[string]any, 0, len(names))
		for _, item := range names {
			_, custom, err := templates.content(item)
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			result = append(result, map[string]any{"name": item, "custom": custom})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result, "count": len(result)})
		return
	}
	content, custom, err := templates.content(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Email template not found.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	switch r.Method {
	case http.MethodGet:
		subject, body, err := splitEmailTemplate(content)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"name": name, "custom": custom, "subject": subject, "body": body}})
	case http.MethodPut:
		var request struct {
			Subject string `json:"subject"`
			Body    string `json:"body"`
		}
		if err := decodeEmailAdminRequest(w, r, &request); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Template subject and body are required.")
			return
		}
		updated := composeEmailTemplate(request.Subject, request.Body)
		if err := templates.save(name, updated); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Template subject or body is invalid.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"name": name, "custom": true, "subject": strings.TrimSpace(request.Subject), "body": strings.TrimSpace(request.Body)}})
	case http.MethodPost:
		if err := templates.reset(name); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Email template not found.")
				return
			}
			a.internalError(w, r, err)
			return
		}
		defaultContent, _, err := templates.content(name)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		subject, body, err := splitEmailTemplate(defaultContent)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"name": name, "custom": false, "subject": subject, "body": body}})
	default:
		w.Header().Set("Allow", "GET, PUT, POST")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func (a *App) adminEmailSettingsAPI(w http.ResponseWriter, r *http.Request) {
	_, ok := a.adminBearerAPIRequest(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		settings := a.configSnapshot().Server.Notifications.Email
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": safeEmailSettings(settings.SMTP, settings.From, a.emailConfigured())})
		return
	}
	var request struct {
		SMTP          config.SMTPOutConfig   `json:"smtp"`
		From          config.EmailFromConfig `json:"from"`
		ClearPassword bool                   `json:"clear_password"`
	}
	if err := decodeEmailAdminRequest(w, r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid email settings request.")
		return
	}
	if request.SMTP.Password == "" && !request.ClearPassword {
		request.SMTP.Password = a.configSnapshot().Server.Notifications.Email.SMTP.Password
	}
	if request.From.Name == "" {
		request.From.Name = a.configSnapshot().Server.Notifications.Email.From.Name
	}
	if request.From.Email == "" {
		request.From.Email = a.configSnapshot().Server.Notifications.Email.From.Email
	}
	enabled, err := a.UpdateOutboundEmail(r.Context(), request.SMTP, request.From, a.requestFQDN(r))
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Email settings are invalid.")
		return
	}
	response := map[string]any{"ok": true, "data": safeEmailSettings(a.configSnapshot().Server.Notifications.Email.SMTP, a.configSnapshot().Server.Notifications.Email.From, enabled)}
	if request.SMTP.Host != "" && !enabled {
		response["data"].(map[string]any)["warning"] = "SMTP settings were saved, but the relay handshake failed. Email features remain disabled until the relay is reachable."
	}
	writeJSON(w, http.StatusOK, response)
}

func (a *App) adminEmailTestAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminBearerAPIRequest(w, r, true)
	if !ok {
		return
	}
	var request struct {
		Recipient string `json:"recipient"`
	}
	if err := decodeEmailAdminRequest(w, r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid test email request.")
		return
	}
	recipient := strings.TrimSpace(request.Recipient)
	if recipient == "" {
		recipient = strings.TrimSpace(admin.NotificationEmail)
		if recipient == "" {
			recipient = strings.TrimSpace(admin.Email)
		}
	}
	if recipient == "" {
		writeAPIError(w, http.StatusUnprocessableEntity, "RECIPIENT_REQUIRED", "A test recipient email is required.")
		return
	}
	if err := validateEmailRecipient(recipient); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Test recipient email is invalid.")
		return
	}
	if !a.emailConfigured() {
		writeAPIError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "SMTP is not configured.")
		return
	}
	appURL, absolute := a.BuildAbsoluteURL(r, "/")
	if !absolute {
		a.warnMissingPublicOrigin(r, "test email")
		writeAPIError(w, http.StatusServiceUnavailable, "PUBLIC_URL_UNAVAILABLE", "A public server address is required for email links.")
		return
	}
	if err := a.deliverTestEmail(r.Context(), recipient, a.requestFQDN(r), appURL); err != nil {
		writeAPIError(w, http.StatusBadGateway, "EMAIL_DELIVERY_FAILED", "The test email could not be delivered.")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"queued": true, "recipient": maskModerationEmail(recipient)}})
}

func (a *App) adminEmailTemplatePreview(w http.ResponseWriter, r *http.Request) {
	templates := emailTemplates{directory: a.EmailTemplateDir}
	_, ok := a.adminBearerAPIRequest(w, r, true)
	if !ok {
		return
	}
	name := chi.URLParam(r, "name")
	_, _, err := templates.content(name)
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Email template not found.")
		return
	}
	var request struct {
		Subject string `json:"subject"`
		Body    string `json:"body"`
	}
	if err := decodeEmailAdminRequest(w, r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid preview request.")
		return
	}
	content := composeEmailTemplate(request.Subject, request.Body)
	linkPath := "/server/auth/verify/sample-token"
	if name == "password_reset" {
		linkPath = "/server/auth/password/reset/sample-token"
	}
	appURL, absolute := a.BuildAbsoluteURL(r, "/")
	fqdn := a.requestFQDN(r)
	if !absolute || fqdn == "" {
		a.warnMissingPublicOrigin(r, "email template preview")
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "A valid public server address is required for the template preview.")
		return
	}
	link, absolute := a.BuildAbsoluteURL(r, linkPath)
	if !absolute {
		a.warnMissingPublicOrigin(r, "email template preview")
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "A valid public server address is required for the template preview.")
		return
	}
	expiry := emailExpiryLabel(a.configSnapshot().Users.Registration.EmailVerifyTTL)
	if name == "password_reset" {
		expiry = emailExpiryLabel(a.configSnapshot().Users.PasswordResetTTL)
	}
	message, err := renderEmailTemplate(name, content, link, "preview@example.test", "sampleuser", a.configSnapshot().Server.Branding.Title, appURL, fqdn, expiry, "192.0.2.1")
	if err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Template content is invalid.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"subject": message.Subject, "text": message.Text, "html": message.HTML}})
}

func (a *App) adminEmailTemplateTestAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminBearerAPIRequest(w, r, true)
	if !ok {
		return
	}
	var request struct {
		To      string `json:"to"`
		Subject string `json:"subject"`
		Body    string `json:"body"`
	}
	if err := decodeEmailAdminRequest(w, r, &request); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Test email values are invalid.")
		return
	}
	if status, subject, err := a.sendAdminEmailTemplateTest(r, admin, chi.URLParam(r, "name"), request.To, request.Subject, request.Body); err != nil {
		writeAPIError(w, status, "EMAIL_TEMPLATE_TEST_FAILED", "The template test could not be sent.")
		return
	} else {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"sent_to": strings.TrimSpace(request.To), "template": chi.URLParam(r, "name"), "subject": subject}})
	}
}

func (a *App) adminEmailTemplateTestPageAction(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if parseLimitedForm(w, r, 65536) != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
		return
	}
	if !a.emailConfigured() {
		http.Error(w, "SMTP is not configured.", http.StatusServiceUnavailable)
		return
	}
	recipient := strings.TrimSpace(r.FormValue("to"))
	templateName := chi.URLParam(r, "name")
	status, subject, err := a.sendAdminEmailTemplateTest(r, admin, templateName, recipient, r.FormValue("subject"), r.FormValue("body"))
	if err != nil {
		http.Error(w, "The template test could not be sent.", status)
		return
	}
	a.putAdminEmailTestFlash(session.TokenHash, adminEmailTestFlash{recipient: recipient, template: templateName, subject: subject})
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/email/templates/"+url.PathEscape(templateName), http.StatusSeeOther)
}

type adminEmailTestFlash struct {
	recipient string
	template  string
	subject   string
	expiresAt time.Time
}

func (a *App) putAdminEmailTestFlash(sessionHash string, flash adminEmailTestFlash) {
	if sessionHash == "" || flash.recipient == "" || flash.template == "" || flash.subject == "" {
		return
	}
	now := time.Now()
	flash.expiresAt = now.Add(2 * time.Minute)
	a.emailTestFlashMu.Lock()
	defer a.emailTestFlashMu.Unlock()
	for key, current := range a.emailTestFlashes {
		if !current.expiresAt.After(now) {
			delete(a.emailTestFlashes, key)
		}
	}
	if a.emailTestFlashes == nil {
		a.emailTestFlashes = make(map[string]adminEmailTestFlash)
	}
	const maximumFlashes = 512
	if len(a.emailTestFlashes) >= maximumFlashes {
		var oldestKey string
		var oldest time.Time
		for key, current := range a.emailTestFlashes {
			if oldestKey == "" || current.expiresAt.Before(oldest) {
				oldestKey, oldest = key, current.expiresAt
			}
		}
		delete(a.emailTestFlashes, oldestKey)
	}
	a.emailTestFlashes[sessionHash] = flash
}

func (a *App) consumeAdminEmailTestFlash(sessionHash string) (adminEmailTestFlash, bool) {
	if sessionHash == "" {
		return adminEmailTestFlash{}, false
	}
	now := time.Now()
	a.emailTestFlashMu.Lock()
	defer a.emailTestFlashMu.Unlock()
	for key, flash := range a.emailTestFlashes {
		if !flash.expiresAt.After(now) {
			delete(a.emailTestFlashes, key)
		}
	}
	flash, ok := a.emailTestFlashes[sessionHash]
	delete(a.emailTestFlashes, sessionHash)
	if !ok || !flash.expiresAt.After(now) {
		return adminEmailTestFlash{}, false
	}
	return flash, true
}

func (a *App) sendAdminEmailTemplateTest(r *http.Request, admin store.Admin, name, recipient, subject, body string) (int, string, error) {
	if !a.emailConfigured() {
		return http.StatusServiceUnavailable, "", errors.New("SMTP is not configured")
	}
	recipient = strings.TrimSpace(recipient)
	if err := validateEmailRecipient(recipient); err != nil || len(subject) > 255 || strings.ContainsAny(subject, "\r\n") || len(body) > 32768 {
		return http.StatusUnprocessableEntity, "", errors.New("template test values are invalid")
	}
	content, _, err := (emailTemplates{directory: a.EmailTemplateDir}).content(name)
	if err != nil {
		return http.StatusNotFound, "", err
	}
	if subject != "" || body != "" {
		parts := strings.SplitN(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n---\n", 2)
		if len(parts) != 2 {
			return http.StatusUnprocessableEntity, "", errors.New("email template format is invalid")
		}
		if subject != "" {
			parts[0] = "Subject: " + subject
		}
		if body != "" {
			parts[1] = body
		}
		content = []byte(parts[0] + "\n---\n" + parts[1])
	}
	linkPath := "/server/auth/verify/sample-token"
	if name == "password_reset" {
		linkPath = "/server/auth/password/reset/sample-token"
	}
	appURL, absolute := a.BuildAbsoluteURL(r, "/")
	fqdn := a.requestFQDN(r)
	if !absolute || fqdn == "" {
		a.warnMissingPublicOrigin(r, "test email")
		return http.StatusUnprocessableEntity, "", errors.New("a valid public server address is required")
	}
	link, absolute := a.BuildAbsoluteURL(r, linkPath)
	if !absolute {
		a.warnMissingPublicOrigin(r, "test email")
		return http.StatusUnprocessableEntity, "", errors.New("a valid public server address is required")
	}
	message, err := renderEmailTemplate(name, content, link, recipient, admin.Username, "usenexus", appURL, fqdn, emailExpiryLabel(a.configSnapshot().Users.Registration.EmailVerifyTTL), a.clientIP(r))
	if err != nil {
		return http.StatusUnprocessableEntity, "", err
	}
	message.To = recipient
	message.Subject = "[TEST] " + message.Subject
	if err := a.sendEmail(r.Context(), message); err != nil {
		a.recordAudit(r, audit.Entry{Event: "email.template_test", Category: "email", Severity: "error", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "email_template", "name": name}, Result: "failure"})
		return http.StatusBadGateway, "", err
	}
	a.recordAudit(r, audit.Entry{Event: "email.template_test", Category: "email", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.ID}, Target: map[string]any{"type": "email_template", "name": name}, Details: map[string]any{"sent_to": recipient, "subject": message.Subject}, Result: "success"})
	return http.StatusOK, message.Subject, nil
}

func decodeEmailAdminRequest(w http.ResponseWriter, r *http.Request, destination any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 32768)
	decoder := newRequestJSONDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("request contains trailing JSON data")
	}
	return nil
}
