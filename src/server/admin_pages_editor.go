package server

import (
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type adminPagesEditorData struct {
	CSRF, Base, Error, Message string
	RecipientEmail             string
	SelectedPage               string
	ContactVisible             bool
	Pages                      []adminPageEditorEntry
	Contact                    config.ContactPageConfig
}

type adminPageEditorEntry struct {
	Name, Title, Format string
	Bodies              []adminPageEditorBody
}

type adminPageEditorBody struct {
	Language, Content string
}

var adminPagesEditorTemplate = template.Must(template.New("admin-pages-editor").Funcs(serverPageTemplateFuncs()).Parse(`<section class="section-card"><h2>{{tr .Lang "Public page content"}}</h2>{{if .Message}}<p role="status" class="alert alert-info">{{.Message}}</p>{{end}}{{if .Error}}<p role="alert" class="alert alert-error">{{.Error}}</p>{{end}}{{range .Pages}}{{$page := .}}<section><h3>{{$page.Title}}</h3><form method="post" action="{{$.Base}}/{{$page.Name}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><label for="format-{{$page.Name}}">{{tr $.Lang "Content format"}}</label><select class="input" id="format-{{$page.Name}}" name="format"><option value="md" {{if eq $page.Format "md"}}selected{{end}}>Markdown</option><option value="html" {{if eq $page.Format "html"}}selected{{end}}>HTML</option><option value="txt" {{if eq $page.Format "txt"}}selected{{end}}>Plain text</option></select>{{range $page.Bodies}}<label for="body-{{$page.Name}}-{{.Language}}">{{tr $.Lang "Content language"}}: {{.Language}}</label><textarea class="input" id="body-{{$page.Name}}-{{.Language}}" name="body[{{.Language}}]" rows="12">{{.Content}}</textarea>{{end}}<label for="language-{{$page.Name}}">{{tr $.Lang "Add language"}}</label><input class="input" id="language-{{$page.Name}}" name="language_code" maxlength="35" autocomplete="off"><label for="translation-{{$page.Name}}">{{tr $.Lang "Translation content"}}</label><textarea class="input" id="translation-{{$page.Name}}" name="language_body" rows="6"></textarea><button class="btn btn-primary" type="submit">{{tr $.Lang "Save page content"}}</button></form>{{if ne $page.Name "about"}}<form method="post" action="{{$.Base}}/{{$page.Name}}/delete"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><label for="confirm-{{$page.Name}}">{{tr $.Lang "Type the page name to reset it"}}: {{$page.Name}}</label><input class="input" id="confirm-{{$page.Name}}" name="confirm" required autocomplete="off"><button class="btn btn-secondary" type="submit">{{tr $.Lang "Reset page"}}</button></form>{{end}}</section>{{end}}</section>{{if .ContactVisible}}<section class="section-card"><h2>{{tr .Lang "Contact page"}}</h2><form method="post" action="{{.Base}}/contact"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="enabled" value="0"><label><input type="checkbox" name="enabled" value="1" {{if .Contact.Enabled}}checked{{end}}> {{tr .Lang "Enable contact form"}}</label><label for="contact-recipient-email">{{t .Lang "server_pages.recipient_email"}}</label><input class="input" id="contact-recipient-email" name="recipient_email" type="text" inputmode="email" maxlength="254" autocomplete="email" value="{{.RecipientEmail}}"><label for="contact-captcha">{{tr .Lang "Captcha type"}}</label><select class="input" id="contact-captcha" name="captcha"><option value="simple" {{if eq .Contact.Captcha "simple"}}selected{{end}}>simple</option><option value="recaptcha" {{if eq .Contact.Captcha "recaptcha"}}selected{{end}}>reCAPTCHA</option><option value="hcaptcha" {{if eq .Contact.Captcha "hcaptcha"}}selected{{end}}>hCaptcha</option></select><label for="contact-success">{{tr .Lang "Success message"}}</label><textarea class="input" id="contact-success" name="success_message" rows="4" required>{{.Contact.SuccessMessage}}</textarea><button class="btn btn-primary" type="submit">{{tr .Lang "Save contact settings"}}</button></form><p><a href="{{.Base}}/help">{{tr .Lang "Edit help page content"}}</a></p></section>{{end}}`))

func (a *App) adminPagesEditorPage(w http.ResponseWriter, r *http.Request) {
	session, _, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Query().Get("error") != "" {
		a.renderAdminPagesEditor(w, r, session, "The page settings could not be saved.", "", http.StatusUnprocessableEntity)
		return
	}
	a.renderAdminPagesEditor(w, r, session, "", r.URL.Query().Get("status"), http.StatusOK)
}

func (a *App) adminPageContentPage(w http.ResponseWriter, r *http.Request) {
	session, _, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	page := chi.URLParam(r, "page")
	if page == "help" {
		a.adminHelpPagesPage(w, r)
		return
	}
	if page != "about" && page != "privacy" && page != "contact" && page != "terms" {
		http.NotFound(w, r)
		return
	}
	a.renderAdminPagesEditorSelection(w, r, session, page, "", r.URL.Query().Get("status"), http.StatusOK)
}

func (a *App) adminPageContentAction(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := parseLimitedForm(w, r, 300<<10); err != nil || !a.validSessionCSRF(r, session) {
		a.renderAdminPagesEditorSelection(w, r, session, chi.URLParam(r, "page"), "The form expired or could not be read.", "", http.StatusForbidden)
		return
	}
	page := chi.URLParam(r, "page")
	if page == "contact" {
		current := a.configSnapshot().Server.Pages.Contact
		recipientEmail := strings.TrimSpace(r.FormValue("recipient_email"))
		if !validContactRecipientEmail(recipientEmail) {
			a.renderAdminPagesEditorSelection(w, r, session, page, translateServerPageText(requestLanguage(r), "Recipient email is invalid."), "", http.StatusUnprocessableEntity)
			return
		}
		current.Enabled = hasFormValue(r.Form["enabled"], "1")
		current.Captcha = strings.TrimSpace(r.FormValue("captcha"))
		current.SuccessMessage = strings.TrimSpace(r.FormValue("success_message"))
		if err := config.SaveContactPageSettings(a.ConfigPath, current); err != nil {
			a.renderAdminPagesEditorSelection(w, r, session, page, err.Error(), "", http.StatusUnprocessableEntity)
			return
		}
		if err := config.SaveContactGeneralEmail(a.ConfigPath, recipientEmail); err != nil {
			a.renderAdminPagesEditorSelection(w, r, session, page, err.Error(), "", http.StatusUnprocessableEntity)
			return
		}
		a.updateConfig(func(cfg *appConfig) {
			cfg.Server.Pages.Contact = current
			cfg.Server.Contact.General.Email = recipientEmail
		})
	} else {
		entry, err := brandingPageContentFromForm(r)
		if err != nil || config.ValidateBrandingPageContent(page, entry) != nil {
			a.renderAdminPagesEditorSelection(w, r, session, page, "The page content or format is invalid.", "", http.StatusUnprocessableEntity)
			return
		}
		if err := config.SaveBrandingPageContent(a.ConfigPath, page, entry); err != nil {
			a.renderAdminPagesEditorSelection(w, r, session, page, err.Error(), "", http.StatusUnprocessableEntity)
			return
		}
		a.updateConfig(func(cfg *appConfig) { setBrandingPageContent(&cfg.Server.Branding.Content, page, entry) })
	}
	a.recordAudit(r, audit.Entry{Event: "admin.page_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "page", "id": page}, Source: "web", Result: "success"})
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/pages/"+url.PathEscape(page)+"?status="+url.QueryEscape("Page settings saved."), http.StatusSeeOther)
}

func hasFormValue(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func (a *App) adminPageContentResetAction(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := parseLimitedForm(w, r, 8<<10); err != nil || !a.validSessionCSRF(r, session) {
		a.renderAdminPagesEditorSelection(w, r, session, chi.URLParam(r, "page"), "The form expired or could not be read.", "", http.StatusForbidden)
		return
	}
	page := chi.URLParam(r, "page")
	if page != "about" && page != "privacy" && page != "terms" && page != "help" || r.FormValue("confirm") != page {
		a.renderAdminPagesEditorSelection(w, r, session, page, "Type the page name exactly to reset it.", "", http.StatusUnprocessableEntity)
		return
	}
	var err error
	if page == "help" {
		err = config.ResetPublicPageMarkdown(a.ConfigPath, page)
	} else {
		err = config.ResetBrandingPageContent(a.ConfigPath, page)
	}
	if err != nil {
		a.renderAdminPagesEditorSelection(w, r, session, page, err.Error(), "", http.StatusUnprocessableEntity)
		return
	}
	a.updateConfig(func(cfg *appConfig) {
		if page == "help" {
			cfg.Server.Pages.Help = config.Default().Server.Pages.Help
		} else {
			setBrandingPageContent(&cfg.Server.Branding.Content, page, config.BrandingPageContentConfig{})
		}
	})
	a.recordAudit(r, audit.Entry{Event: "admin.page_reset", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "page", "id": page}, Source: "web", Result: "success"})
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/pages/"+url.PathEscape(page)+"?status="+url.QueryEscape("Page reset to its built-in content."), http.StatusSeeOther)
}

func brandingPageContentFromForm(r *http.Request) (config.BrandingPageContentConfig, error) {
	if err := r.ParseForm(); err != nil {
		return config.BrandingPageContentConfig{}, err
	}
	entry := config.BrandingPageContentConfig{Format: strings.TrimSpace(r.FormValue("format")), Body: map[string]string{}}
	for key, values := range r.Form {
		if strings.HasPrefix(key, "body[") && strings.HasSuffix(key, "]") && len(values) > 0 {
			language := strings.TrimSuffix(strings.TrimPrefix(key, "body["), "]")
			entry.Body[language] = values[0]
		}
	}
	language := strings.TrimSpace(r.FormValue("language_code"))
	translation := r.FormValue("language_body")
	if language != "" || strings.TrimSpace(translation) != "" {
		if language == "" || strings.TrimSpace(translation) == "" {
			return config.BrandingPageContentConfig{}, errors.New("a language code and translation body must be provided together")
		}
		entry.Body[language] = translation
	}
	return entry, nil
}

func (a *App) renderAdminPagesEditor(w http.ResponseWriter, r *http.Request, session store.Session, problem, message string, status int) {
	a.renderAdminPagesEditorSelection(w, r, session, "", problem, message, status)
}

func (a *App) renderAdminPagesEditorSelection(w http.ResponseWriter, r *http.Request, session store.Session, selectedPage, problem, message string, status int) {
	if selectedPage == "help" {
		a.renderAdminHelpPages(w, r, a.configSnapshot().Server.Pages.Help, problem, message, status)
		return
	}
	settings := a.configSnapshot().Server
	csrf := ""
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = cookie.Value
	}
	entries := []struct {
		name, title string
		content     config.BrandingPageContentConfig
	}{
		{"about", "About page", settings.Branding.Content.About},
		{"privacy", "Privacy policy", settings.Branding.Content.Privacy},
		{"terms", "Terms of service", settings.Branding.Content.Terms},
	}
	pages := make([]adminPageEditorEntry, 0, len(entries))
	for _, entry := range entries {
		if selectedPage != "" && entry.name != selectedPage {
			continue
		}
		languages := make([]string, 0, len(entry.content.Body))
		for language := range entry.content.Body {
			languages = append(languages, language)
		}
		sort.Strings(languages)
		bodies := make([]adminPageEditorBody, 0, len(languages)+1)
		if _, ok := entry.content.Body["default"]; !ok {
			bodies = append(bodies, adminPageEditorBody{Language: "default"})
		}
		for _, language := range languages {
			bodies = append(bodies, adminPageEditorBody{Language: language, Content: entry.content.Body[language]})
		}
		pages = append(pages, adminPageEditorEntry{Name: entry.name, Title: entry.title, Format: entry.content.Format, Bodies: bodies})
	}
	var body strings.Builder
	if err := adminPagesEditorTemplate.Execute(&body, struct {
		adminPagesEditorData
		Lang string
	}{adminPagesEditorData{CSRF: csrf, Base: "/server/" + settings.AdminPath + "/pages", Error: problem, Message: message, RecipientEmail: settings.Contact.General.Email, SelectedPage: selectedPage, ContactVisible: selectedPage == "" || selectedPage == "contact", Pages: pages, Contact: settings.Pages.Contact}, requestLanguage(r)}); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Public pages", Body: template.HTML(body.String())}, status)
}
