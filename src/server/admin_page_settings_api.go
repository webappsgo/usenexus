package server

import (
	"encoding/json"
	"net/http"
	"net/mail"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) adminPageSettingsAPI(w http.ResponseWriter, r *http.Request) {
	a.serveAdminPageSettingsAPI(w, r, chi.URLParam(r, "page"))
}

func (a *App) adminStaticPageSettingsAPI(page string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a.serveAdminPageSettingsAPI(w, r, page)
	}
}

func (a *App) serveAdminPageSettingsAPI(w http.ResponseWriter, r *http.Request, page string) {
	mutating := r.Method != http.MethodGet
	admin, ok := a.adminAPIRequest(w, r, mutating)
	if !ok {
		return
	}
	settings := a.configSnapshot().Server.Pages
	if r.Method == http.MethodGet && page == "" {
		branding := a.configSnapshot().Server.Branding.Content
		contact := contactPageSettingsResponse(a.configSnapshot().Server.Pages.Contact, a.configSnapshot().Server.Contact.General.Email)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"about": branding.About, "privacy": branding.Privacy, "terms": branding.Terms, "contact": contact, "help": settings.Help}})
		return
	}
	if page != "about" && page != "privacy" && page != "terms" && page != "contact" && page != "help" {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "The requested page is not available.")
		return
	}
	if r.Method == http.MethodGet {
		snapshot := a.configSnapshot()
		switch page {
		case "contact":
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": contactPageSettingsResponse(snapshot.Server.Pages.Contact, snapshot.Server.Contact.General.Email)})
		case "help":
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": settings.Help})
		default:
			var content config.BrandingPageContentConfig
			switch page {
			case "about":
				content = snapshot.Server.Branding.Content.About
			case "privacy":
				content = snapshot.Server.Branding.Content.Privacy
			case "terms":
				content = snapshot.Server.Branding.Content.Terms
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": content})
		}
		return
	}
	if r.Method == http.MethodPost && page != "" {
		if page == "contact" {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The contact page has no custom content preview.")
			return
		}
		input, err := decodePageContentPreview(w, r)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid page content preview is required.")
			return
		}
		if err := config.ValidateBrandingPageContent(page, input); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		body := config.LocalizedBrandingPageBody(input, requestLanguage(r))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"html": string(renderOperatorContent(page, input.Format, body))}})
		return
	}
	if r.Method == http.MethodDelete {
		if page == "contact" {
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "The contact page cannot be reset through this endpoint.")
			return
		}
		var err error
		if page == "help" {
			err = config.ResetPublicPageMarkdown(a.ConfigPath, page)
		} else {
			err = config.ResetBrandingPageContent(a.ConfigPath, page)
		}
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "PERSISTENCE_FAILED", "The page override could not be reset.")
			return
		}
		a.updateConfig(func(cfg *appConfig) {
			if page == "help" {
				cfg.Server.Pages.Help = config.Default().Server.Pages.Help
			} else {
				setBrandingPageContent(&cfg.Server.Branding.Content, page, config.BrandingPageContentConfig{})
			}
		})
		a.auditPageUpdate(r, admin, page, "reset")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"page": page, "reset": true}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH, DELETE, POST")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use the documented page settings method.")
		return
	}
	if page == "contact" {
		var fields map[string]json.RawMessage
		if err := decodeAdminJSON(w, r, 64<<10, &fields); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid contact page settings object is required.")
			return
		}
		if fields == nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A contact page settings object is required.")
			return
		}
		for field := range fields {
			if field != "enabled" && field != "recipient_email" && field != "captcha" && field != "success_message" {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Only enabled, recipient_email, captcha, and success_message are accepted.")
				return
			}
		}
		input := settings.Contact
		if raw, ok := fields["enabled"]; ok {
			if string(raw) != "true" && string(raw) != "false" {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "enabled must be a boolean.")
				return
			}
			input.Enabled = string(raw) == "true"
		}
		if raw, ok := fields["captcha"]; ok {
			if len(raw) < 2 || raw[0] != '"' {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "captcha must be a string.")
				return
			}
			if err := json.Unmarshal(raw, &input.Captcha); err != nil {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "captcha must be a string.")
				return
			}
		}
		if raw, ok := fields["success_message"]; ok {
			if len(raw) < 2 || raw[0] != '"' {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "success_message must be a string.")
				return
			}
			if err := json.Unmarshal(raw, &input.SuccessMessage); err != nil {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "success_message must be a string.")
				return
			}
		}
		input.CaptchaSecretKey = settings.Contact.CaptchaSecretKey
		recipientEmail := a.configSnapshot().Server.Contact.General.Email
		if raw, ok := fields["recipient_email"]; ok {
			if len(raw) < 2 || raw[0] != '"' || json.Unmarshal(raw, &recipientEmail) != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", translateServerPageText(requestLanguage(r), "Recipient email is invalid."))
				return
			}
			recipientEmail = strings.TrimSpace(recipientEmail)
			if !validContactRecipientEmail(recipientEmail) {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", translateServerPageText(requestLanguage(r), "Recipient email is invalid."))
				return
			}
		}
		if err := config.SaveContactPageSettings(a.ConfigPath, input); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		if _, ok := fields["recipient_email"]; ok {
			if err := config.SaveContactGeneralEmail(a.ConfigPath, recipientEmail); err != nil {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
				return
			}
		}
		a.updateConfig(func(cfg *appConfig) {
			cfg.Server.Pages.Contact = input
			if _, ok := fields["recipient_email"]; ok {
				cfg.Server.Contact.General.Email = recipientEmail
			}
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": contactPageSettingsResponse(input, recipientEmail)})
		a.auditPageUpdate(r, admin, page, "updated")
		return
	}
	input, err := decodePageContentPreview(w, r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid page content entry is required.")
		return
	}
	if err := config.SaveBrandingPageContent(a.ConfigPath, page, input); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
		return
	}
	a.updateConfig(func(cfg *appConfig) { setBrandingPageContent(&cfg.Server.Branding.Content, page, input) })
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": input})
	a.auditPageUpdate(r, admin, page, "updated")
}

func validContactRecipientEmail(email string) bool {
	if email == "" || strings.Contains(email, "{fqdn}") {
		return true
	}
	address, err := mail.ParseAddress(email)
	return err == nil && address.Address == email && !strings.ContainsAny(email, ",;<>\r\n")
}

func contactPageSettingsResponse(settings config.ContactPageConfig, recipientEmail string) map[string]any {
	return map[string]any{
		"enabled":         settings.Enabled,
		"recipient_email": recipientEmail,
		"captcha":         settings.Captcha,
		"success_message": settings.SuccessMessage,
	}
}

func decodePageContentPreview(w http.ResponseWriter, r *http.Request) (config.BrandingPageContentConfig, error) {
	var request struct {
		Format  string            `json:"format"`
		Body    map[string]string `json:"body"`
		Content string            `json:"content"`
	}
	if err := decodeAdminJSON(w, r, 256<<10, &request); err != nil {
		return config.BrandingPageContentConfig{}, err
	}
	input := config.BrandingPageContentConfig{Format: request.Format, Body: request.Body}
	if input.Format == "" && len(input.Body) == 0 {
		input = config.BrandingPageContentConfig{Format: "md", Body: map[string]string{"default": request.Content}}
	}
	return input, nil
}

func setBrandingPageContent(content *config.BrandingContentConfig, page string, value config.BrandingPageContentConfig) {
	switch page {
	case "about":
		content.About = value
	case "privacy":
		content.Privacy = value
	case "terms":
		content.Terms = value
	}
}

func (a *App) auditPageUpdate(r *http.Request, admin store.Admin, page, action string) {
	a.recordAudit(r, audit.Entry{Event: "admin.page_" + action, Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "page", "id": page}, Source: "api", Result: "success"})
}
