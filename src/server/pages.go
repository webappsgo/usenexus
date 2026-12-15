package server

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/server/store"
)

func serverPageTemplateFuncs() template.FuncMap {
	return template.FuncMap{
		"t": func(lang, key string) string {
			return translateServerPageText(lang, key)
		},
		"tf": func(lang, key string, values ...any) string {
			args := make(map[string]string, len(values)/2)
			for index := 0; index+1 < len(values); index += 2 {
				args[fmt.Sprint(values[index])] = fmt.Sprint(values[index+1])
			}
			return i18n.TranslateFormat(lang, serverPageTranslationKey(key), args)
		},
		"tp": func(lang, key string, count int) string {
			return i18n.TranslatePlural(lang, key, count)
		},
		"formatDateTime": func(value *time.Time, lang string) string {
			if value == nil {
				return ""
			}
			return i18n.FormatDateTime(*value, lang)
		},
		"tr": translateServerPageText,
		"homepageItemID": func(name string) string {
			return hex.EncodeToString([]byte(name))
		},
	}
}

func serverPageTranslationKey(text string) string {
	var key strings.Builder
	previousSeparator := false
	for _, character := range strings.ToLower(text) {
		if unicode.IsLetter(character) || unicode.IsDigit(character) {
			key.WriteRune(character)
			previousSeparator = false
		} else if key.Len() > 0 && !previousSeparator {
			key.WriteByte('_')
			previousSeparator = true
		}
	}
	return "server_pages." + strings.Trim(key.String(), "_")
}

func translateServerPageText(lang, text string) string {
	if strings.Contains(text, ".") {
		if translated := i18n.Translate(lang, text); translated != text {
			return translated
		}
	}
	key := serverPageTranslationKey(text)
	if i18n.Translate("en", key) != text {
		commonKey := "common." + strings.TrimPrefix(key, "server_pages.")
		if i18n.Translate("en", commonKey) != text {
			return text
		}
		return i18n.Translate(lang, commonKey)
	}
	if translated := i18n.Translate(lang, key); translated != key {
		return translated
	}
	return text
}

var serverPageHTMLTextNode = regexp.MustCompile(`>([^<>]+)<`)
var serverPageHTMLAttribute = regexp.MustCompile(`\b(aria-label|alt|title|placeholder)="([^"]*)"`)

func translateServerPageHTML(lang, content string) template.HTML {
	content = serverPageHTMLAttribute.ReplaceAllStringFunc(content, func(attribute string) string {
		parts := serverPageHTMLAttribute.FindStringSubmatch(attribute)
		translated := translateServerPageText(lang, parts[2])
		if translated == parts[2] {
			return attribute
		}
		return parts[1] + `="` + html.EscapeString(translated) + `"`
	})
	content = serverPageHTMLTextNode.ReplaceAllStringFunc(content, func(node string) string {
		text := node[1 : len(node)-1]
		leading := text[:len(text)-len(strings.TrimLeft(text, " \t\n\r"))]
		trailing := text[len(strings.TrimRight(text, " \t\n\r")):]
		phrase := strings.TrimSpace(text)
		translated := translateServerPageText(lang, phrase)
		if translated == phrase {
			return node
		}
		return ">" + leading + html.EscapeString(translated) + trailing + "<"
	})
	return template.HTML(content)
}

var pageTemplate = template.Must(template.New("page").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark light">
<meta name="description" content="{{.Description}}">
<title>{{.Title}} · usenexus</title>

<link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/public.css">{{.Tracking}}</head>
<body>

<a class="skip-link" href="#main-content">{{t .Lang "Skip to main content"}}</a><a class="skip-link" href="#main-navigation">{{t .Lang "Skip to navigation"}}</a>
{{.ConsentBanner}}{{.AnnouncementBanners}}
<input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="{{t .Lang "Toggle navigation"}}">
<header class="site-header"><a href="/" class="site-brand">usenexus</a><nav id="main-navigation" class="nav-links" aria-label="{{t .Lang "Main navigation"}}"><a class="nav-link" href="/"{{if .IsHome}} aria-current="page"{{end}}>{{t .Lang "Home"}}</a><a class="nav-link" href="/groups"{{if .IsGroupList}} aria-current="page"{{end}}>{{t .Lang "Groups"}}</a></nav><label for="nav-toggle" class="nav-toggle" aria-label="{{t .Lang "Toggle navigation"}}">☰</label><div class="site-header-actions"><a href="/server/preferences" class="site-header-link" aria-label="{{t .Lang "common.preferences"}}">{{t .Lang "common.preferences"}}</a><form class="theme-toggle-form" action="/server/preferences" method="post"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><input type="hidden" name="theme" value="{{.NextTheme}}"><button class="theme-button" type="submit" aria-label="Switch theme (currently {{.Theme}})" title="Switch theme">{{.ThemeIcon}}</button></form></div>{{.HeaderHTML}}</header><div class="nav-panel" id="nav-panel"><label for="nav-toggle" class="nav-close" aria-label="{{t .Lang "Close menu"}}">Close</label><a class="nav-link" href="/"{{if .IsHome}} aria-current="page"{{end}}>{{t .Lang "Home"}}</a><a class="nav-link" href="/groups"{{if .IsGroupList}} aria-current="page"{{end}}>{{t .Lang "Groups"}}</a></div><label for="nav-toggle" class="nav-overlay"></label>
<main id="main-content" class="site-main{{if .IsHome}} page-home{{end}}"><div class="container{{if .IsHome}} stack{{else}} container-md{{end}}"><header class="page-header{{if .IsHome}} page-header--hero text-center stack{{end}}"><h1 class="page-title">{{.Title}}</h1><p class="page-lead">{{.Description}}</p></header>{{if .Notice}}<section class="{{if .IsHome}}stack{{else}}section-card{{end}}" aria-labelledby="notice-heading"><h2 id="notice-heading">{{t .Lang "Notice"}}</h2><p class="alert alert-info" role="status">{{.Notice}} <a href="/server/preferences">{{t .Lang "Manage preferences"}}</a></p></section>{{end}}
<section class="{{if .IsHome}}stack{{else}}section-card stack{{end}}" id="{{if .IsHome}}homepage-section-groups{{else}}groups-list{{end}}" aria-labelledby="{{if .IsHome}}homepage-section-title-groups{{else}}groups-heading{{end}}"><h2{{if .IsHome}} class="text-center"{{end}} id="{{if .IsHome}}homepage-section-title-groups{{else}}groups-heading{{end}}">{{t .Lang "Public groups"}}</h2><p class="text-muted">{{t .Lang "Browse public groups at /groups."}}</p>{{if .Groups}}<ul class="hub-list grid">{{range .Groups}}<li class="hub-item"><a class="hub-link"{{if $.IsHome}} id="homepage-item-groups-{{homepageItemID .Name}}"{{end}} href="/groups/{{.Name}}"><span class="hub-title">{{.Name}}</span><span class="hub-desc">{{if .Description}}{{.Description}}{{else}}{{t $.Lang "Browse this group and its articles."}}{{end}}</span></a></li>{{end}}</ul>{{else}}<div class="empty-state"><p>{{t .Lang "No public groups are available."}}</p><a class="btn btn-secondary" href="/server/about">{{t .Lang "Learn about usenexus"}}</a></div>{{end}}</section></div>
</main>
<footer class="site-footer">{{.FooterHTML}}<nav aria-label="{{t .Lang "Footer"}}"><a href="/server/about">{{t .Lang "About"}}</a><a href="/server/help">{{t .Lang "Help"}}</a><a href="/server/privacy">{{t .Lang "Privacy"}}</a><a href="/server/preferences">{{t .Lang "common.preferences"}}</a></nav><span>usenexus · {{t .Lang "Self-hosted Usenet and mailing-list bridge"}}</span></footer>
{{.TrackingNoscript}}
</body></html>`))

var infoPageTemplate = template.Must(template.New("info-page").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html><html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><meta name="description" content="{{tr .Lang .Description}}"><title>{{tr .Lang .Title}} · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/public.css">{{.Tracking}}</head><body><a class="skip-link" href="#main-content">{{t .Lang "Skip to main content"}}</a><a class="skip-link" href="#main-navigation">{{t .Lang "Skip to navigation"}}</a>{{.ConsentBanner}}{{.AnnouncementBanners}}<input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="{{t .Lang "Toggle navigation"}}"><header class="site-header"><a href="/" class="site-brand">usenexus</a><nav id="main-navigation" class="nav-links" aria-label="{{t .Lang "Main navigation"}}"><a class="nav-link" href="/">{{t .Lang "Home"}}</a><a class="nav-link" href="/groups">{{t .Lang "Groups"}}</a></nav><label for="nav-toggle" class="nav-toggle" aria-label="{{t .Lang "Toggle navigation"}}">☰</label><div class="site-header-actions"><a href="/server/preferences" class="site-header-link" aria-label="{{t .Lang "common.preferences"}}">{{t .Lang "common.preferences"}}</a><form class="theme-toggle-form" action="/server/preferences" method="post"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><input type="hidden" name="theme" value="{{.NextTheme}}"><button class="theme-button" type="submit" aria-label="Switch theme (currently {{.Theme}})" title="Switch theme">{{.ThemeIcon}}</button></form></div>{{.HeaderHTML}}</header><div class="nav-panel" id="nav-panel"><label for="nav-toggle" class="nav-close" aria-label="{{t .Lang "Close menu"}}">Close</label><a class="nav-link" href="/">{{t .Lang "Home"}}</a><a class="nav-link" href="/groups">{{t .Lang "Groups"}}</a></div><label for="nav-toggle" class="nav-overlay"></label><main id="main-content" class="site-main"><div class="container container-md"><header class="page-header"><h1 class="page-title">{{tr .Lang .Title}}</h1><p class="page-lead">{{tr .Lang .Description}}</p></header>{{range $index, $section := .Sections}}<section class="section-card{{if $section.Class}} {{$section.Class}}{{end}}" {{if $section.ID}}id="{{$section.ID}}" aria-labelledby="{{$section.HeadingID}}"{{else}}aria-labelledby="page-section-{{$index}}"{{end}}><h2 id="{{if $section.HeadingID}}{{$section.HeadingID}}{{else}}page-section-{{$index}}{{end}}">{{tr $.Lang $section.Title}}</h2>{{if $section.HTML}}{{$section.HTML}}{{else if $section.Text}}<p>{{tr $.Lang $section.Text}}</p>{{end}}{{if $section.Items}}<ul>{{range $section.Items}}<li>{{tr $.Lang .}}</li>{{end}}</ul>{{end}}{{if $section.Links}}<ul>{{range $section.Links}}<li><a href="{{.URL}}">{{tr $.Lang .Text}}</a></li>{{end}}</ul>{{end}}</section>{{end}}</div></main><footer class="site-footer">{{.FooterHTML}}<nav aria-label="{{t .Lang "Footer"}}"><a href="/server/about">{{t .Lang "About"}}</a><a href="/server/help">{{t .Lang "Help"}}</a><a href="/server/privacy">{{t .Lang "Privacy"}}</a><a href="/server/terms">{{t .Lang "Terms"}}</a><a href="/server/preferences">{{t .Lang "common.preferences"}}</a></nav><span>usenexus · {{t .Lang "Self-hosted Usenet and mailing-list bridge"}}</span></footer>
{{.TrackingNoscript}}
</body></html>`))

type infoPageSection struct {
	Title     string         `json:"title"`
	ID        string         `json:"-"`
	Class     string         `json:"-"`
	HeadingID string         `json:"-"`
	Text      string         `json:"text,omitempty"`
	HTML      template.HTML  `json:"-"`
	Items     []string       `json:"items,omitempty"`
	Links     []infoPageLink `json:"links,omitempty"`
}

func pwaFeaturesSection(language string) infoPageSection {
	return infoPageSection{
		Title: i18n.Translate(language, "pwa.features.title"),
		Items: []string{
			i18n.Translate(language, "pwa.features.archive"),
			i18n.Translate(language, "pwa.features.protocols"),
			i18n.Translate(language, "pwa.features.subscriptions"),
		},
	}
}

func pwaInstallSection(language string) infoPageSection {
	translate := func(key string) string {
		return html.EscapeString(i18n.Translate(language, key))
	}
	var content strings.Builder
	content.WriteString(`<p>` + translate("pwa.install.why") + `</p><ul>`)
	for _, key := range []string{"pwa.install.window", "pwa.install.speed", "pwa.install.offline"} {
		content.WriteString(`<li>` + translate(key) + `</li>`)
	}
	content.WriteString(`</ul><p>` + translate("pwa.install.no_requirements") + `</p><h3>` + translate("pwa.install.how") + `</h3><ul class="install-steps">`)
	for _, browser := range []string{"chrome_edge", "safari_ios", "safari_macos", "firefox_android", "firefox_desktop"} {
		content.WriteString(`<li><strong>` + translate("pwa.install."+browser+"_label") + `:</strong> ` + translate("pwa.install."+browser) + `</li>`)
	}
	content.WriteString(`</ul><button type="button" class="btn btn-primary" data-install-action hidden>` + translate("pwa.install.button") + `</button>`)
	return infoPageSection{
		Title: i18n.Translate(language, "pwa.install.title"),
		ID:    "install", Class: "install-card hide-when-installed", HeadingID: "install-heading",
		HTML: template.HTML(content.String()),
	}
}

type infoPageLink struct {
	Text string `json:"text"`
	URL  string `json:"url"`
}

type infoPageData struct {
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Sections    []infoPageSection `json:"sections"`
}

func writeInfoPage(w http.ResponseWriter, r *http.Request, data infoPageData, apps ...*App) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	csrfToken := ensurePreferenceCSRF(w, r)
	if err := infoPageTemplate.Execute(w, struct {
		Title, Description                     string
		Sections                               []infoPageSection
		Theme, NextTheme, ThemeIcon, CSRFToken string
		Lang, Dir                              string
		Tracking, TrackingNoscript             template.HTML
		ConsentBanner                          template.HTML
		AnnouncementBanners                    template.HTML
		HeaderHTML, FooterHTML                 template.HTML
	}{data.Title, data.Description, data.Sections, preferenceTheme(r), nextPreferenceTheme(preferenceTheme(r)), themeIcon(preferenceTheme(r)), csrfToken, requestLanguage(r), i18n.Direction(requestLanguage(r)), infoTracking(apps, r), infoTrackingNoscript(apps, r), consentBannerHTML(apps, r, csrfToken), announcementBannersHTML(apps, r, csrfToken), infoOperatorHTML(apps, r, "header"), infoOperatorHTML(apps, r, "footer")}); err != nil {
		return
	}
}

func infoTracking(apps []*App, r *http.Request) template.HTML {
	if len(apps) == 0 || apps[0] == nil {
		return ""
	}
	return apps[0].trackingScriptMarkup(r)
}
func infoOperatorHTML(apps []*App, r *http.Request, name string) template.HTML {
	if len(apps) == 0 || apps[0] == nil {
		return ""
	}
	return apps[0].operatorHTML(r, name)
}

func infoTrackingNoscript(apps []*App, r *http.Request) template.HTML {
	if len(apps) == 0 || apps[0] == nil {
		return ""
	}
	return apps[0].trackingNoscriptMarkup(r)
}

func writePageWithTracking(w http.ResponseWriter, r *http.Request, status int, title, description string, groups []store.Group, tracking, noscript template.HTML, apps ...*App) {
	theme := preferenceTheme(r)
	language := requestLanguage(r)
	isHome := r.URL.Path == "/"
	if isHome {
		title = translateServerPageText(language, title)
		description = translateServerPageText(language, description)
	}
	csrfToken := ensurePreferenceCSRF(w, r)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = pageTemplate.Execute(w, struct {
		Title               string
		Description         string
		Groups              []store.Group
		IsHome              bool
		IsGroupList         bool
		Theme               string
		Lang                string
		Dir                 string
		NextTheme           string
		ThemeIcon           string
		CSRFToken           string
		Notice              string
		Tracking            template.HTML
		TrackingNoscript    template.HTML
		ConsentBanner       template.HTML
		AnnouncementBanners template.HTML
		HeaderHTML          template.HTML
		FooterHTML          template.HTML
	}{Title: title, Description: description, Groups: groups, IsHome: isHome, IsGroupList: r.URL.Path == "/groups", Theme: theme, Lang: language, Dir: i18n.Direction(language), NextTheme: nextPreferenceTheme(theme), ThemeIcon: themeIcon(theme), CSRFToken: csrfToken, Notice: translateServerPageText(language, preferenceNotice(r)), Tracking: tracking, TrackingNoscript: noscript, ConsentBanner: consentBannerHTML(apps, r, csrfToken), AnnouncementBanners: announcementBannersHTML(apps, r, csrfToken), HeaderHTML: infoOperatorHTML(apps, r, "header"), FooterHTML: infoOperatorHTML(apps, r, "footer")})
}

func consentBannerHTML(apps []*App, r *http.Request, csrf string) template.HTML {
	if len(apps) == 0 || apps[0] == nil || r == nil || r.URL == nil {
		return ""
	}
	app := apps[0]
	privacy := app.configSnapshot().Server.Privacy
	adminRoot := "/server/" + app.configSnapshot().Server.AdminPath
	adminPage := r.URL.Path == adminRoot || strings.HasPrefix(r.URL.Path, adminRoot+"/")
	if !privacy.Consent.ShowUntilAcknowledged || readCookieConsent(r).Essential || strings.HasPrefix(r.URL.Path, "/server/preferences") || adminPage {
		return ""
	}
	policyURL := safeConsentPolicyURL(privacy.Consent.Policy.URL)
	policyText := privacy.Consent.Policy.Text
	if policyText == "" {
		policyText = "Privacy Policy"
	}
	declineText := privacy.Consent.Buttons.Decline
	if declineText == "" {
		declineText = "Decline"
	}
	acceptText := privacy.Consent.Buttons.Accept
	if acceptText == "" {
		acceptText = "I Agree"
	}
	message := privacy.GetConsentMessage()
	if strings.TrimSpace(message) == "" {
		message = "We use cookies for essential site functionality and, with your consent, for preferences and analytics."
	}
	sold := "false"
	if privacy.Data.Sold {
		sold = "true"
	}
	var banner strings.Builder
	banner.WriteString(`<section id="cookie-consent" class="cookie-banner" role="region" aria-label="` + html.EscapeString(translateServerPageText(requestLanguage(r), "Cookie consent")) + `" data-sold="` + sold + `"><div class="cookie-banner-content"><span class="cookie-message">`)
	banner.WriteString(html.EscapeString(message))
	banner.WriteString(` - <a href="` + html.EscapeString(policyURL) + `" class="policy-link">` + html.EscapeString(policyText) + `</a></span><div class="cookie-buttons">`)
	if privacy.Consent.ShowPreferences {
		preferencesText := privacy.Consent.PreferencesText
		if preferencesText == "" {
			preferencesText = "Manage Preferences"
		}
		banner.WriteString(`<a class="btn-decline" href="/server/preferences">` + html.EscapeString(preferencesText) + `</a>`)
	}
	for _, action := range []struct{ choice, label, class string }{{"decline", declineText, "btn-decline"}, {"accept", acceptText, "btn-accept"}} {
		banner.WriteString(`<form method="post" action="/server/consent"><input type="hidden" name="csrf_token" value="` + html.EscapeString(csrf) + `"><input type="hidden" name="choice" value="` + action.choice + `"><button class="` + action.class + `" type="submit">` + html.EscapeString(action.label) + `</button></form>`)
	}
	banner.WriteString(`</div></div></section>`)
	return template.HTML(banner.String())
}

func safeConsentPolicyURL(raw string) string {
	raw = strings.TrimSpace(raw)
	parsed, err := url.Parse(raw)
	if err != nil || strings.ContainsAny(raw, "\r\n") {
		return "/server/privacy"
	}
	if strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") && !strings.HasPrefix(raw, "/\\") && !parsed.IsAbs() && parsed.Host == "" {
		return parsed.RequestURI()
	}
	if parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil {
		return parsed.String()
	}
	return "/server/privacy"
}

func announcementBannersHTML(apps []*App, r *http.Request, csrf string) template.HTML {
	if len(apps) == 0 || apps[0] == nil || r == nil {
		return ""
	}
	settings := apps[0].configSnapshot().Web.Announcements
	if !settings.Enabled || len(settings.Messages) == 0 {
		return ""
	}
	dismissed := make(map[string]bool)
	dismissedCookie := cookieValue(r, "dismissed_announcements")
	if len(dismissedCookie) <= 2048 {
		for _, id := range strings.Split(dismissedCookie, ",") {
			if announcementIDPattern.MatchString(id) {
				dismissed[id] = true
			}
		}
	}
	now := time.Now()
	var banners strings.Builder
	for _, announcement := range settings.Messages {
		if dismissed[announcement.ID] || !announcementIDPattern.MatchString(announcement.ID) {
			continue
		}
		role, icon := "", ""
		switch announcement.Type {
		case "info":
			role, icon = "status", "ℹ"
		case "warning":
			role, icon = "alert", "⚠"
		case "error":
			role, icon = "alert", "!"
		case "success":
			role, icon = "status", "✓"
		default:
			continue
		}
		if announcement.Start != "" {
			start, err := time.Parse(time.RFC3339, announcement.Start)
			if err != nil || now.Before(start) {
				continue
			}
		}
		if announcement.End != "" {
			end, err := time.Parse(time.RFC3339, announcement.End)
			if err != nil || !now.Before(end) {
				continue
			}
		}
		banners.WriteString(`<div class="site-banner site-banner-` + announcement.Type + `" role="` + role + `" data-announcement-id="` + html.EscapeString(announcement.ID) + `"><span class="site-banner-icon" aria-hidden="true">` + icon + `</span><span class="site-banner-text"><strong>` + html.EscapeString(announcement.Title) + `</strong>: ` + html.EscapeString(announcement.Message) + `</span>`)
		if announcement.Dismissible {
			ariaLabel := translateServerPageText(requestLanguage(r), "Dismiss announcement")
			banners.WriteString(`<form method="post" action="/server/announcements/dismiss" class="site-banner-dismiss"><input type="hidden" name="csrf_token" value="` + html.EscapeString(csrf) + `"><input type="hidden" name="id" value="` + html.EscapeString(announcement.ID) + `"><button type="submit" class="site-banner-close" aria-label="` + html.EscapeString(ariaLabel) + `">&times;</button></form>`)
		}
		banners.WriteString(`</div>`)
	}
	return template.HTML(banners.String())
}

func preferenceNotice(r *http.Request) string {
	if r != nil && r.URL.Query().Get("consent_required") == "1" {
		return "Preferences were not applied because this browser has not consented to preference cookies."
	}
	return ""
}

func (a *App) writePage(w http.ResponseWriter, r *http.Request, status int, title, description string, groups []store.Group) {
	writePageWithTracking(w, r, status, title, description, groups, a.trackingScriptMarkup(r), a.trackingNoscriptMarkup(r), a)
}

type articleArchiveItem struct {
	Subject string
	From    string
	Date    time.Time
	Number  int64
	Link    string
}

var articleListTemplate = template.Must(template.New("article-list").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html><html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><title>{{.Group.Name}} archive · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/public.css">{{.Tracking}}</head><body><a class="skip-link" href="#main-content">{{t .Lang "Skip to main content"}}</a><a class="skip-link" href="#main-navigation">{{t .Lang "Skip to navigation"}}</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="{{t .Lang "Toggle navigation"}}"><header class="site-header"><a href="/" class="site-brand">usenexus</a><nav id="main-navigation" class="nav-links" aria-label="{{t .Lang "Main navigation"}}"><a class="nav-link" href="/">{{t .Lang "Home"}}</a><a class="nav-link" href="/groups">{{t .Lang "Groups"}}</a></nav><label for="nav-toggle" class="nav-toggle" aria-label="{{t .Lang "Toggle navigation"}}">☰</label><div class="site-header-actions"><a href="/server/preferences" class="site-header-link" aria-label="{{t .Lang "common.preferences"}}">{{t .Lang "common.preferences"}}</a><form class="theme-toggle-form" action="/server/preferences" method="post"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><input type="hidden" name="theme" value="{{.NextTheme}}"><button class="theme-button" type="submit" aria-label="Switch theme (currently {{.Theme}})" title="Switch theme">{{.ThemeIcon}}</button></form></div>{{.HeaderHTML}}</header><div class="nav-panel" id="nav-panel"><label for="nav-toggle" class="nav-close" aria-label="{{t .Lang "Close menu"}}">Close</label><a class="nav-link" href="/">{{t .Lang "Home"}}</a><a class="nav-link" href="/groups">{{t .Lang "Groups"}}</a></div><label for="nav-toggle" class="nav-overlay"></label><main id="main-content" class="site-main"><div class="container container-lg"><header class="page-header"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="/groups">← Groups</a></nav><h1 class="page-title">{{.Group.Name}} {{t .Lang "archive"}}</h1>{{if .Group.Description}}<p>{{.Group.Description}}</p>{{end}}</header><section class="section-card" aria-labelledby="archive-heading"><h2 id="archive-heading">{{t .Lang "Articles"}}</h2>{{if .Articles}}<ol reversed>{{range .Articles}}<li><strong><a href="{{.Link}}">{{.Subject}}</a></strong><p class="text-muted">{{.From}} · {{.Date.Format "2006-01-02 15:04 UTC"}} · #{{.Number}}</p></li>{{end}}</ol>{{else}}<p class="empty-state">{{t .Lang "No articles are available in this group yet."}}</p>{{end}}</section></div></main><footer class="site-footer">{{.FooterHTML}}<nav aria-label="{{t .Lang "Footer"}}"><a href="/server/about">{{t .Lang "About"}}</a><a href="/server/help">{{t .Lang "Help"}}</a><a href="/server/privacy">{{t .Lang "Privacy"}}</a><a href="/server/preferences">{{t .Lang "common.preferences"}}</a></nav><a href="/groups/{{.Group.Name}}">{{t .Lang "About this group"}}</a></footer>
{{.TrackingNoscript}}
</body></html>`))

func writeArticleListPage(w http.ResponseWriter, r *http.Request, group store.Group, articles []store.Article, apps ...*App) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	archiveItems := make([]articleArchiveItem, 0, len(articles))
	for _, article := range articles {
		archiveItems = append(archiveItems, articleArchiveItem{Subject: article.Subject, From: obfuscateArchiveAddress(article.From), Date: article.Date, Number: article.Number, Link: "/articles/" + url.PathEscape(article.MessageID)})
	}
	if err := articleListTemplate.Execute(w, struct {
		Group                                  store.Group
		Articles                               []articleArchiveItem
		Lang, Dir                              string
		Theme, NextTheme, ThemeIcon, CSRFToken string
		Tracking, TrackingNoscript             template.HTML
		HeaderHTML, FooterHTML                 template.HTML
	}{group, archiveItems, requestLanguage(r), i18n.Direction(requestLanguage(r)), preferenceTheme(r), nextPreferenceTheme(preferenceTheme(r)), themeIcon(preferenceTheme(r)), ensurePreferenceCSRF(w, r), infoTracking(apps, r), infoTrackingNoscript(apps, r), infoOperatorHTML(apps, r, "header"), infoOperatorHTML(apps, r, "footer")}); err != nil {
		return
	}
}

var articlePageTemplate = template.Must(template.New("article-page").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html><html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><title>{{.Article.Subject}} · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/public.css">{{.Tracking}}</head><body><a class="skip-link" href="#main-content">{{t .Lang "Skip to main content"}}</a><a class="skip-link" href="#main-navigation">{{t .Lang "Skip to navigation"}}</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="{{t .Lang "Toggle navigation"}}"><header class="site-header"><a href="/" class="site-brand">usenexus</a><nav id="main-navigation" class="nav-links" aria-label="{{t .Lang "Main navigation"}}"><a class="nav-link" href="/">{{t .Lang "Home"}}</a><a class="nav-link" href="/groups">{{t .Lang "Groups"}}</a></nav><label for="nav-toggle" class="nav-toggle" aria-label="{{t .Lang "Toggle navigation"}}">☰</label><div class="site-header-actions"><a href="/server/preferences" class="site-header-link" aria-label="{{t .Lang "common.preferences"}}">{{t .Lang "common.preferences"}}</a><form class="theme-toggle-form" action="/server/preferences" method="post"><input type="hidden" name="csrf_token" value="{{.CSRFToken}}"><input type="hidden" name="theme" value="{{.NextTheme}}"><button class="theme-button" type="submit" aria-label="Switch theme (currently {{.Theme}})" title="Switch theme">{{.ThemeIcon}}</button></form></div>{{.HeaderHTML}}</header><div class="nav-panel" id="nav-panel"><label for="nav-toggle" class="nav-close" aria-label="{{t .Lang "Close menu"}}">Close</label><a class="nav-link" href="/">{{t .Lang "Home"}}</a><a class="nav-link" href="/groups">{{t .Lang "Groups"}}</a></div><label for="nav-toggle" class="nav-overlay"></label><main id="main-content" class="site-main"><div class="container container-md"><header class="page-header"><nav class="breadcrumb" aria-label="Breadcrumb"><a href="/groups/{{.Article.Group}}/articles">← {{.Article.Group}} {{t .Lang "archive"}}</a></nav><h1 class="page-title">{{.Article.Subject}}</h1></header><section class="section-card" aria-labelledby="article-details"><h2 id="article-details">{{t .Lang "Article details"}}</h2><dl class="info-list"><dt>{{t .Lang "From"}}</dt><dd>{{.FromDisplay}}</dd><dt>{{t .Lang "Date"}}</dt><dd>{{.Article.Date.Format "2006-01-02 15:04 UTC"}}</dd><dt>{{t .Lang "Message-ID"}}</dt><dd><code>{{.Article.MessageID}}</code></dd><dt>{{t .Lang "Group article number"}}</dt><dd>{{.Article.Number}}</dd></dl></section><section class="section-card" aria-labelledby="article-message"><h2 id="article-message">{{t .Lang "Message"}}</h2><pre>{{.Body}}</pre></section></div></main><footer class="site-footer">{{.FooterHTML}}<nav aria-label="{{t .Lang "Footer"}}"><a href="/server/about">{{t .Lang "About"}}</a><a href="/server/help">{{t .Lang "Help"}}</a><a href="/server/privacy">{{t .Lang "Privacy"}}</a><a href="/server/preferences">{{t .Lang "common.preferences"}}</a></nav><span>usenexus public archive</span></footer>
{{.TrackingNoscript}}
</body></html>`))

func writeArticlePage(w http.ResponseWriter, r *http.Request, article store.Article, raw []byte, apps ...*App) {
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		http.Error(w, "The article could not be displayed.", http.StatusInternalServerError)
		return
	}
	body, err := io.ReadAll(io.LimitReader(message.Body, 1<<20))
	if err != nil {
		http.Error(w, "The article could not be displayed.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = articlePageTemplate.Execute(w, struct {
		Article                                store.Article
		FromDisplay                            string
		Body                                   string
		Theme, NextTheme, ThemeIcon, CSRFToken string
		Lang, Dir                              string
		Tracking, TrackingNoscript             template.HTML
		HeaderHTML, FooterHTML                 template.HTML
	}{article, obfuscateArchiveAddress(article.From), string(body), preferenceTheme(r), nextPreferenceTheme(preferenceTheme(r)), themeIcon(preferenceTheme(r)), ensurePreferenceCSRF(w, r), requestLanguage(r), i18n.Direction(requestLanguage(r)), infoTracking(apps, r), infoTrackingNoscript(apps, r), infoOperatorHTML(apps, r, "header"), infoOperatorHTML(apps, r, "footer")})
}

func obfuscateArchiveAddress(value string) string {
	return strings.ReplaceAll(value, "@", " at ")
}

func ensurePreferenceCSRF(w http.ResponseWriter, r *http.Request) string {
	if r == nil {
		return ""
	}
	if cookie, err := r.Cookie("csrf_token"); err == nil && len(cookie.Value) == 64 {
		return cookie.Value
	}
	if w != nil {
		for _, value := range w.Header().Values("Set-Cookie") {
			cookie, _, found := strings.Cut(value, ";")
			name, token, ok := strings.Cut(cookie, "=")
			if found && ok && name == "csrf_token" && len(token) == 64 {
				return token
			}
		}
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return ""
	}
	token := hex.EncodeToString(tokenBytes)
	http.SetCookie(w, &http.Cookie{Name: "csrf_token", Value: token, Path: "/", MaxAge: 7200, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
	return token
}

func preferenceTheme(r *http.Request) string {
	if r != nil {
		if cookie, err := r.Cookie("theme"); err == nil && (cookie.Value == "dark" || cookie.Value == "light" || cookie.Value == "auto") {
			return cookie.Value
		}
	}
	return "dark"
}

func nextPreferenceTheme(theme string) string {
	switch theme {
	case "dark":
		return "light"
	case "light":
		return "auto"
	default:
		return "dark"
	}
}

func themeIcon(theme string) string {
	switch theme {
	case "dark":
		return "☾"
	case "light":
		return "☀"
	default:
		return "◐"
	}
}
