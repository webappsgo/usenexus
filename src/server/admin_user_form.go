package server

import (
	"bytes"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/server/service"
)

type adminUserFormData struct {
	AdminPath           string
	Username            string
	PageLang            string
	PageDir             string
	LogoutCSRF          string
	Health              string
	HealthCSS           string
	Version             string
	FontSize            string
	UnreadNotifications int
	ReduceMotion        bool
	Page                userPageData
}

var adminUserFormTemplate = template.Must(template.New("admin-user-form").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html>
<html lang="{{.PageLang}}" dir="{{.PageDir}}" class="theme-{{.Page.Theme}} font-{{.FontSize}}{{if .ReduceMotion}} reduce-motion{{end}}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark light">
<title>{{.Page.Title}} · usenexus</title>
<link rel="stylesheet" href="/static/css/common.css">
<link rel="stylesheet" href="/static/css/runtime.css?v={{.Page.RuntimeCSSVersion}}">
<link rel="stylesheet" href="/static/css/components.css">
<link rel="stylesheet" href="/static/css/admin.css">
</head>
<body>
<a class="skip-link" href="#main-content">{{t .PageLang "Skip to main content"}}</a>
<a class="skip-link" href="#admin-navigation">{{t .PageLang "Skip to navigation"}}</a>
<div id="toast-container" class="toast-container" role="status" aria-label="Notifications" data-toast-duration="{{.Page.ToastDuration}}" data-toast-warning-duration="{{.Page.ToastWarningDuration}}"></div>
<input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="{{t .PageLang "Toggle administration navigation"}}">
<header class="topbar">
  <label for="nav-toggle" class="nav-toggle" aria-label="{{t .PageLang "Toggle administration navigation"}}">☰</label>
  <a href="/server/{{.AdminPath}}" class="site-brand">usenexus</a>
  <a class="notification-bell" href="/server/{{.AdminPath}}/{{.Username}}/notifications" aria-label="{{t .PageLang "Notifications"}}{{if .UnreadNotifications}}, {{.UnreadNotifications}} {{t .PageLang "unread"}}{{end}}">🔔{{if .UnreadNotifications}} <span class="notification-badge">{{.UnreadNotifications}}</span>{{end}}</a>
  <details class="admin-account-menu">
    <summary class="status status-ok">{{.Username}}</summary>
    <div>
      <a class="dropdown-item" href="/server/{{.AdminPath}}/{{.Username}}/preferences">{{t .PageLang "Appearance"}}</a>
      <a class="dropdown-item" href="/server/{{.AdminPath}}/{{.Username}}/profile/security">{{t .PageLang "Account security"}}</a>
      <form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.LogoutCSRF}}"><button class="btn btn-secondary" type="submit">{{t .PageLang "Sign out"}}</button></form>
    </div>
  </details>
</header>
<div class="grid">
  <nav id="admin-navigation" class="sidebar" aria-label="{{t .PageLang "Administration"}}">
    <label for="nav-toggle" class="nav-toggle" aria-label="{{t .PageLang "Close administration navigation"}}">{{t .PageLang "Close"}}</label>
    <a class="dropdown-item" href="/server/{{.AdminPath}}">{{t .PageLang "Dashboard"}}</a>
    <strong>{{t .PageLang "Server"}}</strong>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/groups">{{t .PageLang "Groups"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/users">{{t .PageLang "Users"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/domains">{{t .PageLang "Domains"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/scheduler">{{t .PageLang "Scheduler"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/email">{{t .PageLang "Email"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/backup">{{t .PageLang "Backup"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/network">{{t .PageLang "Network"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/maintenance">{{t .PageLang "Maintenance"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/network/tor">Tor</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/network/i2p">I2P</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/info">{{t .PageLang "Information"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/web">{{t .PageLang "Web settings"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/url">{{t .PageLang "URL detection"}}</a>
    <strong>{{t .PageLang "Security"}}</strong>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/security/auth">{{t .PageLang "Authentication"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/security/tokens">{{t .PageLang "API tokens"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/security/ratelimit">{{t .PageLang "Rate limits"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/security/locked-accounts">{{t .PageLang "Locked accounts"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/security/reports">{{t .PageLang "Security reports"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/reports">{{t .PageLang "Browser reports"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/security/keypair">{{t .PageLang "PGP keypair"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/security/policy">{{t .PageLang "Disclosure policy"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/security/thanks">{{t .PageLang "Acknowledgments"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/network/geoip">GeoIP</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/logs/audit">{{t .PageLang "Audit log"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/peers">{{t .PageLang "NNTP peers"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/peer-controls">{{t .PageLang "Peer control review"}}</a>
    <strong>{{t .PageLang "Content"}}</strong>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/announcements">{{t .PageLang "Announcements"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/footer">{{t .PageLang "Footer"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/pages/help">{{t .PageLang "Help pages"}}</a>
    <strong>{{t .PageLang "Account"}}</strong>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/{{.Username}}/preferences">{{t .PageLang "Appearance"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/{{.Username}}/notifications">{{t .PageLang "Notifications"}}</a>
    <a class="dropdown-item" href="/server/{{.AdminPath}}/{{.Username}}/profile/security">{{t .PageLang "Account security"}}</a>
  </nav>
  <main id="main-content" class="site-main">
    <div class="container {{if .Page.WideContent}}container-lg{{else}}container-md{{end}}">
      <header class="page-header">
        {{if .Page.BreadcrumbURL}}<nav class="breadcrumb" aria-label="{{t .PageLang "Breadcrumb"}}"><a href="{{.Page.BreadcrumbURL}}">← {{.Page.BreadcrumbLabel}}</a></nav>{{end}}
        <h1 class="page-title">{{.Page.Title}}</h1>
        <p>{{.Page.Lead}}</p>
      </header>
      {{if .Page.Message}}<section class="section-card" aria-labelledby="page-status-heading"><h2 id="page-status-heading">{{t .PageLang "Status"}}</h2><p class="alert alert-info" role="status">{{.Page.Message}}</p></section>{{end}}
      {{if .Page.Form}}<section class="section-card" aria-labelledby="form-details-heading">
        <h2 id="form-details-heading">{{t .PageLang "Form details"}}</h2>
        <form class="stack" method="post" action="{{.Page.Action}}">
          <input type="hidden" name="csrf_token" value="{{.Page.CSRF}}">
          {{range .Page.Fields}}<div class="form-group"><label class="form-group-label" for="{{.Name}}">{{.Label}}</label><input class="input" id="{{.Name}}" name="{{.Name}}" type="{{.Type}}" value="{{.Value}}" {{.Attrs}}></div>{{end}}
          <div class="form-actions"><button class="btn btn-primary" type="submit">{{.Page.Submit}}</button></div>
        </form>
      </section>{{end}}
      {{if .Page.Links}}<section class="section-card" aria-labelledby="related-actions-heading"><h2 id="related-actions-heading">{{t .PageLang "Related actions"}}</h2><nav aria-label="{{t .PageLang "Related actions"}}">{{range .Page.Links}}<p><a href="{{.URL}}">{{.Label}}</a></p>{{end}}</nav></section>{{end}}
      {{if .Page.Body}}{{if or .Page.BodyHasCard .Page.BodyHasHeading}}{{.Page.Body}}{{else}}<section class="section-card" aria-labelledby="page-details-heading"><h2 id="page-details-heading">{{t .PageLang "Page details"}}</h2>{{.Page.Body}}</section>{{end}}{{end}}
    </div>
  </main>
</div>
<footer class="admin-footer">
  <div class="admin-footer-content">
    <span class="admin-footer-version"><a href="/server/{{.AdminPath}}/info">usenexus {{.Version}}</a></span>
    <span class="admin-footer-separator" aria-hidden="true">·</span>
    <span class="admin-footer-status"><span class="status status-{{.HealthCSS}}" title="{{t .PageLang "Server health"}}: {{.Health}}">{{.Health}}</span></span>
  </div>
</footer>
</body>
</html>`))

func (a *App) writeAdminUserForm(w http.ResponseWriter, r *http.Request, page userPageData, status int) {
	notifications := a.configSnapshot().Server.Notifications.WebUI
	page.ToastDuration = notifications.Duration
	page.ToastWarningDuration = notifications.WarningDuration
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	logoutCSRF := ""
	if cookie, err := r.Cookie(csrfCookieName); err == nil {
		if service.CSRFMatches(cookie.Value, session.CSRFHash) {
			logoutCSRF = cookie.Value
		}
	}
	page.Theme = a.adminPreferenceTheme(r)
	health := a.buildHealthResponse().Status
	healthCSS := map[string]string{"healthy": "ok", "degraded": "warning", "unhealthy": "error"}[health]
	language := requestLanguage(r)
	page.Title = translateServerPageText(language, page.Title)
	page.Lead = translateServerPageText(language, page.Lead)
	if page.Lead == "" {
		page.Lead = translateServerPageText(language, "Review the page details and available actions.")
	}
	page.Message = translateServerPageText(language, page.Message)
	page.Submit = translateServerPageText(language, page.Submit)
	for index := range page.Fields {
		page.Fields[index].Label = translateServerPageText(language, page.Fields[index].Label)
	}
	for index := range page.Links {
		page.Links[index].Label = translateServerPageText(language, page.Links[index].Label)
	}
	page.Body = translateServerPageHTML(language, string(page.Body))
	labeledBody, err := labelAdminSectionCards(string(page.Body))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	page.Body = template.HTML(labeledBody)
	page.BodyHasCard = strings.Contains(string(page.Body), `class="section-card`)
	page.BodyHasHeading = strings.Contains(string(page.Body), "<h2")
	page.WideContent = strings.Contains(string(page.Body), "<table") || strings.Contains(string(page.Body), `class="table-wrapper`)
	adminRoot := "/server/" + a.configSnapshot().Server.AdminPath
	if r.URL.Path != adminRoot && r.URL.Path != adminRoot+"/" {
		page.BreadcrumbURL = adminRoot
		page.BreadcrumbLabel = translateServerPageText(language, "Dashboard")
	}
	preferences, err := a.Store.AdminPreferencesByIDWithEmailDefaults(r.Context(), admin.ID, a.configSnapshot().Server.Notifications.Email.Events)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	unreadNotifications, err := a.Store.UnreadAdminNotificationCount(r.Context(), admin.ID)
	if err != nil {
		a.Logger.Warn("count administrator notifications", "admin", admin.Username, "error", err)
		unreadNotifications = 0
	}
	data := adminUserFormData{AdminPath: a.configSnapshot().Server.AdminPath, Username: admin.Username, PageLang: language, PageDir: i18n.Direction(language), LogoutCSRF: logoutCSRF, Health: health, HealthCSS: healthCSS, Version: nonempty(a.version, "devel"), FontSize: preferences.FontSize, UnreadNotifications: unreadNotifications, ReduceMotion: preferences.ReduceMotion, Page: page}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := adminUserFormTemplate.Execute(w, data); err != nil {
		a.Logger.Error("render admin page", "error", err)
	}
}

func labelAdminSectionCards(markup string) (string, error) {
	context := &html.Node{Type: html.ElementNode, DataAtom: atom.Div, Data: "div"}
	nodes, err := html.ParseFragment(strings.NewReader(markup), context)
	if err != nil {
		return "", err
	}
	ids := make(map[string]bool)
	var collectIDs func(*html.Node)
	collectIDs = func(node *html.Node) {
		if node.Type == html.ElementNode {
			if id := htmlAttributeValue(node, "id"); id != "" {
				ids[id] = true
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			collectIDs(child)
		}
	}
	for _, node := range nodes {
		collectIDs(node)
	}
	nextID := 1
	var labelCards func(*html.Node)
	labelCards = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "section" && adminHasClass(adminHTMLAttributes(node)["class"], "section-card") {
			var heading *html.Node
			var findHeading func(*html.Node)
			findHeading = func(child *html.Node) {
				if heading != nil {
					return
				}
				if child.Type == html.ElementNode && child.Data == "h2" {
					heading = child
					return
				}
				for nested := child.FirstChild; nested != nil; nested = nested.NextSibling {
					findHeading(nested)
				}
			}
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				findHeading(child)
			}
			if heading != nil {
				id := htmlAttributeValue(heading, "id")
				if id == "" {
					for {
						id = "admin-section-card-heading-" + strconv.Itoa(nextID)
						nextID++
						if !ids[id] {
							break
						}
					}
					setHTMLAttribute(heading, "id", id)
					ids[id] = true
				}
				setHTMLAttribute(node, "aria-labelledby", id)
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			labelCards(child)
		}
	}
	for _, node := range nodes {
		labelCards(node)
	}
	var output bytes.Buffer
	for _, node := range nodes {
		if err := html.Render(&output, node); err != nil {
			return "", err
		}
	}
	return output.String(), nil
}

func setHTMLAttribute(node *html.Node, name, value string) {
	for index := range node.Attr {
		if node.Attr[index].Key == name {
			node.Attr[index].Val = value
			return
		}
	}
	node.Attr = append(node.Attr, html.Attribute{Key: name, Val: value})
}

func htmlAttributeValue(node *html.Node, name string) string {
	for _, attribute := range node.Attr {
		if attribute.Key == name {
			return attribute.Val
		}
	}
	return ""
}

func adminHTMLAttributes(node *html.Node) map[string]string {
	attributes := make(map[string]string, len(node.Attr))
	for _, attribute := range node.Attr {
		attributes[attribute.Key] = attribute.Val
	}
	return attributes
}

func adminHasClass(classes, expected string) bool {
	for _, className := range strings.Fields(classes) {
		if className == expected {
			return true
		}
	}
	return false
}
