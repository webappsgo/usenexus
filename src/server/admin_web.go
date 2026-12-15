package server

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

type adminWebPageData struct {
	View         string
	CSRF         string
	Action       string
	Message      string
	Errors       []string
	CORS         string
	AllowAll     bool
	Healthz      bool
	Robots       config.RobotsConfig
	Security     config.WebSecurityConfig
	RobotsText   string
	SecurityText string
	Origins      []wellKnownEntry
	Preview      string
	Selected     string
	Lang         string
}

type wellKnownEntry struct {
	Name, Availability, Source string
}

func (a *App) wellKnownEntries() []wellKnownEntry {
	entries := []wellKnownEntry{
		{Name: "security.txt", Availability: "Required", Source: "Generated from live security settings; same-entry data-dir override is supported"},
		{Name: "llms.txt", Availability: "Required", Source: "Generated from live configuration and mounted API routes; same-entry data-dir override is supported"},
	}
	if a.configSnapshot().Users.Enabled {
		entries = append(entries, wellKnownEntry{Name: "change-password", Availability: "Feature-gated", Source: "Dynamic redirect to password change or password recovery based on the current user session"})
	}
	return entries
}

func (a *App) wellKnownEntryData() []map[string]string {
	entries := a.wellKnownEntries()
	result := make([]map[string]string, 0, len(entries))
	for _, entry := range entries {
		result = append(result, map[string]string{"name": entry.Name, "availability": entry.Availability, "source": entry.Source})
	}
	return result
}

var adminWebTemplate = template.Must(template.New("admin-web").Parse(`<nav aria-label="Web settings"><a href="{{.Action}}">Overview</a> · <a href="{{.Action}}/robots"><code>robots.txt</code></a> · <a href="{{.Action}}/security"><code>security.txt</code></a> · <a href="{{.Action}}/well-known">Well-known</a></nav>
{{if .Message}}<p role="status" class="alert alert-info">{{.Message}}</p>{{end}}{{if .Errors}}<ul role="alert" class="error-list">{{range .Errors}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if eq .View "overview"}}<section class="section-card"><h2>CORS</h2><form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="cors">CORS origins</label><input id="cors" class="input" name="cors" value="{{.CORS}}"><label><input type="checkbox" name="allow_all"{{if .AllowAll}} checked{{end}}> Allow all origins</label><label><input type="checkbox" name="healthz_root"{{if .Healthz}} checked{{end}}> Enable root /healthz alias</label><p>The root health alias change takes effect after restart.</p><button class="btn btn-primary" type="submit">Save web settings</button></form><h3>Preview</h3><pre>{{.Preview}}</pre></section>
{{else if eq .View "robots"}}<section class="section-card"><h2><code>robots.txt</code></h2><form method="post" action="{{.Action}}/robots"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="robots-allow">Allow paths, one per line</label><textarea id="robots-allow" class="input" name="allow" rows="6">{{range .Robots.Allow}}{{.}}
{{end}}</textarea><label for="robots-deny">Deny paths, one per line</label><textarea id="robots-deny" class="input" name="deny" rows="6">{{range .Robots.Deny}}{{.}}
{{end}}</textarea><button class="btn btn-primary" type="submit">Save robots.txt settings</button></form><h3>Preview</h3><pre>{{.RobotsText}}</pre></section>
{{else if eq .View "security"}}<section class="section-card"><h2><code>security.txt</code></h2><form method="post" action="{{.Action}}/security"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="report-url">Primary security report URL</label><input id="report-url" class="input" type="url" name="report_url" value="{{.Security.ReportURL}}"><label for="expires">Expires (RFC 3339 or YYYY-MM-DD; blank renews one year from now)</label><input id="expires" class="input" name="expires" value="{{.Security.Expires}}"><label for="keyservers">Keyserver hosts, one per line</label><textarea id="keyservers" class="input" name="keyservers" rows="4">{{range .Security.Keyservers}}{{.}}
{{end}}</textarea><button class="btn btn-primary" type="submit">Save security.txt settings</button></form><h3>Preview</h3><pre>{{.SecurityText}}</pre></section>
{{else}}<section class="section-card"><h2>Well-known entries</h2><p>Entries are read-only here; routes exist only for features implemented by this server. Unknown entries return 404.</p><div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">Entry</th><th scope="col">Availability</th><th scope="col">Source</th><th scope="col">Preview</th></tr></thead><tbody>{{range .Origins}}<tr><td><code>{{.Name}}</code></td><td>{{.Availability}}</td><td>{{.Source}}</td><td><a href="{{$.Action}}/well-known?entry={{.Name}}">Preview</a></td></tr>{{end}}</tbody></table></div>{{if .Selected}}<h3>{{.Selected}}</h3><pre>{{.Preview}}</pre>{{end}}</section>{{end}}`))

func (a *App) adminWebPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	view := strings.TrimPrefix(r.URL.Path, "/server/"+a.configSnapshot().Server.AdminPath+"/web")
	view = strings.Trim(view, "/")
	if view == "" {
		view = "overview"
	}
	if view != "overview" && view != "robots" && view != "security" && view != "well-known" {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 64<<10); err != nil || !a.validSessionCSRF(r, session) {
			a.renderAdminWebPage(w, r, view, "The form expired or could not be read.", []string{"Submit a valid form and try again."}, http.StatusForbidden)
			return
		}
		settings := a.configSnapshot().Web
		rootHealth := a.configSnapshot().Server.Healthz.Root.Enabled
		switch view {
		case "overview":
			if r.FormValue("allow_all") == "on" {
				settings.CORS = "*"
			} else {
				settings.CORS = strings.TrimSpace(r.FormValue("cors"))
			}
			rootHealth = r.FormValue("healthz_root") == "on"
		case "robots":
			settings.Robots = config.RobotsConfig{Allow: formLines(r.FormValue("allow")), Deny: formLines(r.FormValue("deny"))}
		case "security":
			settings.Security = config.WebSecurityConfig{ReportURL: strings.TrimSpace(r.FormValue("report_url")), Expires: strings.TrimSpace(r.FormValue("expires")), Keyservers: formLines(r.FormValue("keyservers")), Policy: a.configSnapshot().Web.Security.Policy}
		default:
			http.Error(w, "well-known entries are read-only", http.StatusMethodNotAllowed)
			return
		}
		if err := config.ValidateWebSettings(settings); err != nil {
			a.renderAdminWebPage(w, r, view, "Review the web settings and try again.", []string{err.Error()}, http.StatusUnprocessableEntity)
			return
		}
		if a.ConfigPath == "" {
			a.renderAdminWebPage(w, r, view, "Web settings cannot be saved by this server process.", nil, http.StatusServiceUnavailable)
			return
		}
		if err := config.SaveWebSettings(a.ConfigPath, settings); err != nil {
			a.Logger.Error("save administrator web settings", "request_id", RequestIDFromContext(r.Context()), "error", err)
			a.renderAdminWebPage(w, r, view, "Web settings could not be saved.", nil, http.StatusServiceUnavailable)
			return
		}
		if rootHealth != a.configSnapshot().Server.Healthz.Root.Enabled {
			if err := config.SaveRootHealthzSetting(a.ConfigPath, rootHealth); err != nil {
				a.Logger.Error("save root health route setting", "request_id", RequestIDFromContext(r.Context()), "error", err)
				a.renderAdminWebPage(w, r, view, "Web settings were partly saved; the health route setting could not be saved.", nil, http.StatusServiceUnavailable)
				return
			}
			a.updateConfig(func(cfg *appConfig) { cfg.Server.Healthz.Root.Enabled = rootHealth })
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Web = settings })
		a.recordAudit(r, audit.Entry{Event: "admin.web_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		redirectView := ""
		if view != "overview" {
			redirectView = "/" + view
		}
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/web"+redirectView+"?status="+url.QueryEscape("Web settings saved."), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	a.renderAdminWebPage(w, r, view, r.URL.Query().Get("status"), nil, http.StatusOK)
}

func formLines(value string) []string {
	lines := strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n")
	clean := make([]string, 0, len(lines))
	for _, line := range lines {
		if value := strings.TrimSpace(line); value != "" {
			clean = append(clean, value)
		}
	}
	return clean
}

func (a *App) renderAdminWebPage(w http.ResponseWriter, r *http.Request, view, message string, validation []string, status int) {
	csrf := ""
	if session, _, ok := a.currentAdmin(r); ok {
		if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
			csrf = cookie.Value
		}
	}
	base := "/server/" + a.configSnapshot().Server.AdminPath + "/web"
	data := adminWebPageData{View: view, CSRF: csrf, Action: base, Message: message, Errors: validation, CORS: a.configSnapshot().Web.CORS, AllowAll: a.configSnapshot().Web.CORS == "*", Healthz: a.configSnapshot().Server.Healthz.Root.Enabled, Robots: a.configSnapshot().Web.Robots, Security: a.configSnapshot().Web.Security, Lang: requestLanguage(r)}
	if len(data.Robots.Deny) == 0 {
		data.Robots.Deny = []string{"/server/" + a.configSnapshot().Server.AdminPath}
	}
	if view == "overview" {
		data.Preview = a.corsPreview(r)
	}
	if view == "robots" {
		data.RobotsText = a.renderRobotsText(r)
	}
	if view == "security" {
		data.SecurityText = a.renderSecurityText(r)
	}
	if view == "well-known" {
		data.Origins = a.wellKnownEntries()
		data.Selected = r.URL.Query().Get("entry")
		if data.Selected != "" {
			data.Preview = a.wellKnownPreview(r, data.Selected)
		}
	}
	var body strings.Builder
	if err := adminWebTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: translateServerPageText(data.Lang, "Web settings"), Body: translateServerPageHTML(data.Lang, body.String())}, status)
}

func (a *App) renderRobotsText(r *http.Request) string {
	var builder strings.Builder
	builder.WriteString("User-agent: *\n")
	for _, path := range a.configSnapshot().Web.Robots.Allow {
		fmt.Fprintf(&builder, "Allow: %s\n", path)
	}
	for _, path := range a.configSnapshot().Web.Robots.Deny {
		if path == "/server/administration" {
			path = "/server/" + a.configSnapshot().Server.AdminPath
		}
		fmt.Fprintf(&builder, "Disallow: %s\n", path)
	}
	if len(a.configSnapshot().Web.Robots.Allow) == 0 && len(a.configSnapshot().Web.Robots.Deny) == 0 {
		builder.WriteString("Allow: /\n")
		fmt.Fprintf(&builder, "Disallow: /server/%s\n", a.configSnapshot().Server.AdminPath)
	}
	fmt.Fprintf(&builder, "Sitemap: %s\n", a.BuildURL(r, "/sitemap.xml"))
	return builder.String()
}

func (a *App) securityText(r *http.Request) string {
	var builder strings.Builder
	if reportURL := strings.TrimSpace(a.configSnapshot().Web.Security.ReportURL); reportURL != "" {
		fmt.Fprintf(&builder, "Contact: %s\n", reportURL)
	}
	securityContact := a.BuildURL(r, "/server/contact?security_id="+a.currentSecurityID(time.Now()))
	if a.configSnapshot().Server.Pages.Contact.Enabled {
		fmt.Fprintf(&builder, "Contact: %s\n", securityContact)
	}
	securityEmail := a.publicSecurityEmail(r)
	if securityEmail != "" {
		fmt.Fprintf(&builder, "Contact: mailto:%s\n", securityEmail)
	}
	policy := a.BuildURL(r, "/server/security/policy")
	fmt.Fprintf(&builder, "Policy: %s\n", policy)
	expires := a.configSnapshot().Web.Security.Expires
	if expires == "" {
		expires = time.Now().UTC().AddDate(1, 0, 0).Format(time.RFC3339)
	} else if date, err := time.Parse("2006-01-02", expires); err == nil {
		expires = date.UTC().Format("2006-01-02T15:04:05Z")
	}
	fmt.Fprintf(&builder, "Expires: %s\n", expires)
	if metadata, err := a.Store.SecurityKeyMetadata(r.Context()); err == nil && metadata.Fingerprint != "" && !metadata.Revoked {
		if _, err := os.Stat(filepath.Join(a.securityPGPDirectory(), "pgp.pub.asc")); err == nil {
			fmt.Fprintf(&builder, "Encryption: %s\n# PGP fingerprint: %s\n", a.BuildURL(r, "/.well-known/pgp-key.asc"), metadata.Fingerprint)
		}
	}
	return builder.String()
}

func (a *App) publicSecurityPage(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/server/security")
	var title, description string
	var sections []infoPageSection
	switch path {
	case "", "/":
		title = "Security reporting"
		description = "How to report a security vulnerability in usenexus."
		contactChannels := strings.TrimSpace(a.securityText(r))
		sections = []infoPageSection{
			{Title: "Security.txt contact channels", Text: contactChannels},
			{Title: "Report a vulnerability", Text: "Please report vulnerabilities privately and avoid posting details publicly until the issue is resolved. Include the affected component, steps to reproduce, and potential impact. The coordinated disclosure policy explains the reporting window and safe-harbor terms."},
			{Title: "Other reports", Text: "For terms violations, DMCA notices, or privacy requests, use the standard contact form."},
			{Title: "More information", Links: securityPageLinks(a, r)},
		}
	case "/policy":
		title = "Security disclosure policy"
		description = "Coordinated disclosure guidance for security reports."
		var err error
		sections, err = a.securityPolicySections(r)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
	case "/thanks":
		title = "Security acknowledgments"
		description = "Researchers who help improve usenexus security."
		entries, err := a.securityThanks(r)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if len(entries) == 0 {
			sections = []infoPageSection{{Title: "Acknowledgments", Text: "No researchers have been listed yet."}}
		} else {
			for _, entry := range entries {
				sections = append(sections, infoPageSection{Title: entry.Credit, Text: fmt.Sprintf("%s · disclosed %s", cases.Title(language.English).String(entry.Severity), entry.DisclosedOn)})
			}
		}
	default:
		http.NotFound(w, r)
		return
	}
	language := requestLanguage(r)
	title = translateServerPageText(language, title)
	description = translateServerPageText(language, description)
	for index := range sections {
		sections[index].Title = translateServerPageText(language, sections[index].Title)
		sections[index].Text = translateServerPageText(language, sections[index].Text)
		for linkIndex := range sections[index].Links {
			sections[index].Links[linkIndex].Text = translateServerPageText(language, sections[index].Links[linkIndex].Text)
		}
	}
	writeInfoPage(w, r, infoPageData{Title: title, Description: description, Sections: sections}, a)
}

type securityThanksEntry struct {
	Credit      string `json:"credit"`
	Severity    string `json:"severity"`
	DisclosedOn string `json:"date"`
}

func (a *App) securityThanks(r *http.Request) ([]securityThanksEntry, error) {
	entries := make([]securityThanksEntry, 0)
	err := a.Store.Read(r.Context(), store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		rows, err := db.QueryContext(ctx, `SELECT credit, severity, disclosed_on FROM security_thanks WHERE visible = ? ORDER BY disclosed_on DESC, tracking_id ASC`, true)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var entry securityThanksEntry
			var date time.Time
			if err := rows.Scan(&entry.Credit, &entry.Severity, &date); err != nil {
				return err
			}
			entry.DisclosedOn = date.UTC().Format("2006-01-02")
			entries = append(entries, entry)
		}
		return rows.Err()
	})
	return entries, err
}

func securityPageLinks(a *App, r *http.Request) []infoPageLink {
	links := []infoPageLink{{Text: "Disclosure policy", URL: a.BuildURL(r, "/server/security/policy")}, {Text: "Machine-readable security.txt", URL: a.BuildURL(r, "/.well-known/security.txt")}, {Text: "Project PGP public key", URL: a.BuildURL(r, "/.well-known/pgp-key.asc")}, {Text: "Acknowledgments", URL: a.BuildURL(r, "/server/security/thanks")}}
	if a.configSnapshot().Server.Pages.Contact.Enabled {
		links = append([]infoPageLink{{Text: "Submit a security report", URL: a.BuildURL(r, "/server/contact?security_id="+a.currentSecurityID(time.Now()))}, {Text: "Other reports", URL: a.BuildURL(r, "/server/contact")}}, links...)
	}
	return links
}

func (a *App) securityThanksAPI(w http.ResponseWriter, r *http.Request) {
	entries, err := a.securityThanks(r)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Acknowledgments could not be loaded.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"entries": entries}})
}

func (a *App) publicSecurityEmail(r *http.Request) string {
	email := strings.TrimSpace(a.configSnapshot().Server.Contact.Security.Email)
	if strings.Contains(email, "{fqdn}") {
		host := strings.TrimSpace(a.configSnapshot().Server.FQDN)
		if host == "" {
			host = r.Host
		}
		if parsed, _, err := net.SplitHostPort(host); err == nil {
			host = parsed
		}
		email = strings.ReplaceAll(email, "{fqdn}", host)
	}
	return email
}

func (a *App) publicSecurityAPI(w http.ResponseWriter, r *http.Request) {
	contacts := []map[string]string{{"type": "github", "value": a.configSnapshot().Web.Security.ReportURL}}
	if a.configSnapshot().Server.Pages.Contact.Enabled {
		contacts = append(contacts, map[string]string{"type": "contact_form", "value": a.BuildURL(r, "/server/contact?security_id="+a.currentSecurityID(time.Now()))})
	}
	if email := a.publicSecurityEmail(r); email != "" {
		contacts = append(contacts, map[string]string{"type": "email", "value": "mailto:" + email})
	}
	expires := a.configSnapshot().Web.Security.Expires
	if expires == "" {
		expires = time.Now().UTC().AddDate(1, 0, 0).Format(time.RFC3339)
	} else if date, err := time.Parse("2006-01-02", expires); err == nil {
		expires = date.UTC().Format(time.RFC3339)
	}
	pgp := map[string]any{"available": false, "url": nil, "fingerprint": nil}
	if metadata, err := a.Store.SecurityKeyMetadata(r.Context()); err == nil && metadata.Fingerprint != "" && !metadata.Revoked {
		if _, err := os.Stat(filepath.Join(a.securityPGPDirectory(), "pgp.pub.asc")); err == nil {
			pgp = map[string]any{"available": true, "url": a.BuildURL(r, "/.well-known/pgp-key.asc"), "fingerprint": metadata.Fingerprint}
		}
	}
	data := map[string]any{"contacts": contacts, "expires": expires, "pgp": pgp, "policy_url": a.BuildURL(r, "/server/security/policy"), "thanks_url": a.BuildURL(r, "/server/security/thanks")}
	if a.configSnapshot().Server.Pages.Contact.Enabled {
		data["report_url"] = a.BuildURL(r, "/server/contact")
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (a *App) securityPolicyAPI(w http.ResponseWriter, r *http.Request) {
	policy, err := a.effectiveSecurityPolicy(r)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "The disclosure policy could not be loaded.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"policy": policy}})
}

func (a *App) securityPolicySections(r *http.Request) ([]infoPageSection, error) {
	policy, err := a.storedSecurityPolicy(r.Context())
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(policy) != "" {
		return []infoPageSection{{Title: "Disclosure policy", HTML: renderSafeMarkdown(policy)}}, nil
	}
	appName := strings.TrimSpace(a.configSnapshot().Server.Branding.Title)
	if appName == "" {
		appName = "usenexus"
	}
	fqdn := strings.TrimSpace(a.configSnapshot().Server.FQDN)
	if fqdn == "" {
		fqdn = "this service"
	}
	return []infoPageSection{
		{Title: "Scope", Text: fmt.Sprintf("The %s application served at %s, including its API and other published service hosts.", appName, fqdn)},
		{Title: "Out of scope", Text: "Denial of service and volumetric testing, social engineering of operators or users, physical attacks, findings in third-party services or dependencies without an exploitable path here, automated scanner output without demonstrated impact, and missing best-practice headers on non-sensitive pages."},
		{Title: "Coordinated disclosure", Text: "Please report privately through /server/security and allow 90 days from the report to publish. The window ends early once a fix is released and may be extended by agreement."},
		{Title: "Safe harbor", Text: "Good-faith research that follows this policy, avoids privacy violations and service disruption, accesses only what is needed to show the issue, and stops when it has done so is authorized. No legal action will be taken for such research."},
		{Title: "Reporting", Links: []infoPageLink{{Text: "Security reporting information", URL: a.BuildURL(r, "/server/security")}}},
	}, nil
}

func (a *App) renderSecurityText(r *http.Request) string { return a.securityText(r) }

func (a *App) serveSecurityTxt(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	if body, err := a.readWellKnownOverride("security.txt"); err == nil {
		_, _ = w.Write(body)
		return
	}
	_, _ = io.WriteString(w, a.securityText(r))
}

func (a *App) serveLLMSTxt(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	if body, err := a.readWellKnownOverride("llms.txt"); err == nil {
		_, _ = w.Write(body)
		return
	}
	_, _ = io.WriteString(w, a.llmsText(r))
}

func (a *App) wellKnownPreview(r *http.Request, name string) string {
	if body, err := a.readWellKnownOverride(name); err == nil {
		return string(body)
	}
	switch name {
	case "security.txt":
		return a.securityText(r)
	case "llms.txt":
		return a.llmsText(r)
	case "change-password":
		return "Dynamic redirect; authenticated users go to /users/security/password, other visitors go to /server/auth/password/forgot."
	default:
		return "Unsupported entries return 404."
	}
}

func (a *App) llmsText(r *http.Request) string {
	name := strings.TrimSpace(a.configSnapshot().Server.Branding.Title)
	if name == "" {
		name = "usenexus"
	}
	description := strings.TrimSpace(a.configSnapshot().Server.Branding.Description)
	if description == "" {
		description = "A self-hosted Usenet and mailing-list bridge."
	}
	apiBase := a.BuildURL(r, "/api/"+a.configSnapshot().Server.APIVersion)
	mcpURL := a.BuildURL(r, "/mcp")
	var builder strings.Builder
	fmt.Fprintf(&builder, "# %s\n\n> %s\n\n## API\nBase URL: %s\nAuthentication: Bearer token where required\n", name, description, apiBase)
	if a.configSnapshot().Users.Enabled {
		fmt.Fprintf(&builder, "Create a user token: POST %s/users/tokens\n", apiBase)
	}
	fmt.Fprintf(&builder, "Rate limit: %d requests per %d seconds\nMCP: %s (Streamable HTTP; same Bearer token as the API)\n\n## Endpoints\n", a.configSnapshot().Server.RateLimit.Read.Requests, a.configSnapshot().Server.RateLimit.Read.Window, mcpURL)
	paths := make(map[string]map[string]any)
	response := httptest.NewRecorder()
	a.openAPI(response, r)
	if response.Code == http.StatusOK {
		var document struct {
			Paths map[string]map[string]any `json:"paths"`
		}
		if json.Unmarshal(response.Body.Bytes(), &document) == nil {
			paths = document.Paths
		}
	}
	pathNames := make([]string, 0, len(paths))
	for path := range paths {
		if strings.HasPrefix(path, "/server/"+a.configSnapshot().Server.AdminPath+"/") || strings.HasPrefix(path, "/server/metrics") || strings.Contains(path, "/server/"+a.configSnapshot().Server.AdminPath+"/") {
			continue
		}
		pathNames = append(pathNames, path)
	}
	sort.Strings(pathNames)
	methods := []string{"get", "post", "put", "patch", "delete"}
	for _, path := range pathNames {
		for _, method := range methods {
			operation, ok := paths[path][method].(map[string]any)
			if !ok || llmsAdminOnly(operation["security"]) {
				continue
			}
			summary, _ := operation["summary"].(string)
			fmt.Fprintf(&builder, "- %s %s", strings.ToUpper(method), path)
			if summary != "" {
				fmt.Fprintf(&builder, " - %s", summary)
			}
			builder.WriteByte('\n')
		}
	}
	builder.WriteString("\n## Capabilities\n- Public group and article archive with Atom and RSS feeds\n- NNTP and inbound email-to-group delivery\n- Subscriber accounts and email delivery preferences\n- Moderated posting and peer feeds\n")
	if a.configSnapshot().Server.Tor.Expose {
		builder.WriteString("- Tor onion service\n")
	}
	if a.configSnapshot().Server.I2P.Expose {
		builder.WriteString("- I2P eepsite\n")
	}
	if reportURL := strings.TrimSpace(a.configSnapshot().Web.Security.ReportURL); reportURL != "" {
		fmt.Fprintf(&builder, "\n## Contact\nSecurity: %s\n", reportURL)
	}
	return builder.String()
}

func llmsAdminOnly(raw any) bool {
	security, ok := raw.([]any)
	if !ok || len(security) == 0 {
		return false
	}
	for _, item := range security {
		requirements, ok := item.(map[string]any)
		if !ok || len(requirements) == 0 {
			return false
		}
		for scheme := range requirements {
			if !strings.HasPrefix(strings.ToLower(scheme), "admin") {
				return false
			}
		}
	}
	return true
}

func (a *App) readWellKnownOverride(name string) ([]byte, error) {
	if name != "security.txt" && name != "llms.txt" {
		return nil, os.ErrNotExist
	}
	if strings.TrimSpace(a.DataDir) == "" {
		return nil, os.ErrNotExist
	}
	path := filepath.Join(a.DataDir, "web", ".well-known", name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 64<<10 {
		return nil, os.ErrNotExist
	}
	return os.ReadFile(path)
}

func (a *App) corsPreview(r *http.Request) string {
	origin := r.URL.Query().Get("origin")
	origins := a.resolvedCORSOrigins(r)
	if origin == "" && !origins.wildcard && len(origins.allowed) > 0 {
		candidates := make([]string, 0, len(origins.explicit))
		for candidate := range origins.explicit {
			candidates = append(candidates, candidate)
		}
		if len(candidates) == 0 {
			for candidate := range origins.allowed {
				candidates = append(candidates, candidate)
			}
		}
		sort.Strings(candidates)
		if len(candidates) > 0 {
			origin = candidates[0]
		}
	}
	allowed := origin == "" || origins.wildcard
	if origin != "" {
		_, allowed = origins.allowed[parseCORSOrigin(origin)]
	}
	allow := "(not emitted)"
	if allowed && !origins.disabled {
		allow = origin
		if allow == "" || origins.wildcard {
			allow = "*"
		}
	}
	credentials := "false"
	if _, explicit := origins.explicit[parseCORSOrigin(origin)]; explicit && allowed {
		credentials = "true"
	}
	return fmt.Sprintf("Origin: %s\nAccess-Control-Allow-Origin: %s\nAccess-Control-Allow-Credentials: %s\nAccess-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\nAccess-Control-Allow-Headers: %s\nAccess-Control-Max-Age: 86400", origin, allow, credentials, corsAllowedHeaders)
}

type adminWebPatch struct {
	CORS               *string                   `json:"cors"`
	Robots             *config.RobotsConfig      `json:"robots"`
	Security           *config.WebSecurityConfig `json:"security"`
	RootHealthzEnabled *bool                     `json:"root_healthz_enabled"`
}

func (a *App) adminWebAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, r.Method == http.MethodPatch)
	if !ok {
		return
	}
	settings := a.configSnapshot().Web
	rootHealth := a.configSnapshot().Server.Healthz.Root.Enabled
	if r.Method == http.MethodPatch {
		var patch adminWebPatch
		if err := decodeAdminJSON(w, r, 64<<10, &patch); err != nil {
			a.webAPIError(w, r, http.StatusBadRequest, "BAD_REQUEST", "A valid web settings object is required.")
			return
		}
		if patch.CORS != nil {
			settings.CORS = *patch.CORS
		}
		if patch.Robots != nil {
			settings.Robots = *patch.Robots
		}
		if patch.Security != nil {
			settings.Security = *patch.Security
		}
		if patch.RootHealthzEnabled != nil {
			rootHealth = *patch.RootHealthzEnabled
		}
		if err := config.ValidateWebSettings(settings); err != nil {
			a.webAPIError(w, r, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		if err := config.SaveWebSettings(a.ConfigPath, settings); err != nil {
			a.Logger.Error("save web settings through administrator API", "request_id", RequestIDFromContext(r.Context()), "error", err)
			a.webAPIError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Web settings could not be saved.")
			return
		}
		if rootHealth != a.configSnapshot().Server.Healthz.Root.Enabled {
			if err := config.SaveRootHealthzSetting(a.ConfigPath, rootHealth); err != nil {
				a.webAPIError(w, r, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "The root health route setting could not be saved.")
				return
			}
			a.updateConfig(func(cfg *appConfig) { cfg.Server.Healthz.Root.Enabled = rootHealth })
		}
		a.updateConfig(func(cfg *appConfig) { cfg.Web = settings })
		a.recordAudit(r, audit.Entry{Event: "admin.web_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
	}
	data := map[string]any{"web": settings, "server": map[string]any{"healthz": map[string]any{"root": map[string]any{"enabled": rootHealth}}}, "cors_preview": a.corsPreview(r), "well_known": a.wellKnownEntryData()}
	switch r.Method {
	case http.MethodGet, http.MethodPatch:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		a.webAPIError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH for web settings.")
	}
}

func (a *App) adminWebResourceAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, r.Method == http.MethodPatch)
	if !ok {
		return
	}
	resource := filepath.Base(r.URL.Path)
	if resource == "well-known" {
		if r.Method == http.MethodPatch {
			var patch struct {
				Contact []string `json:"contact"`
				Expires string   `json:"expires"`
			}
			if err := decodeAdminJSON(w, r, 16<<10, &patch); err != nil {
				a.webAPIError(w, r, 400, "BAD_REQUEST", "Invalid well-known settings.")
				return
			}
			settings := a.configSnapshot().Web.Security
			if len(patch.Contact) > 0 {
				settings.ReportURL = patch.Contact[0]
			}
			settings.Expires = patch.Expires
			web := a.configSnapshot().Web
			web.Security = settings
			if err := config.ValidateWebSettings(web); err != nil {
				a.webAPIError(w, r, 422, "VALIDATION_FAILED", err.Error())
				return
			}
			if err := config.SaveWebSettings(a.ConfigPath, web); err != nil {
				a.webAPIError(w, r, 503, "SERVICE_UNAVAILABLE", "Well-known settings could not be saved.")
				return
			}
			a.updateConfig(func(cfg *appConfig) { cfg.Web = web })
			a.recordAudit(r, audit.Entry{Event: "admin.well_known_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"entries": a.wellKnownEntryData(), "contact": []string{a.configSnapshot().Web.Security.ReportURL}, "expires": a.configSnapshot().Web.Security.Expires}})
		return
	}
	if resource == "robots" {
		if r.Method == http.MethodPatch {
			var settings config.RobotsConfig
			if err := decodeAdminJSON(w, r, 16<<10, &settings); err != nil {
				a.webAPIError(w, r, 400, "BAD_REQUEST", "Invalid robots.txt settings.")
				return
			}
			web := a.configSnapshot().Web
			web.Robots = settings
			if err := config.ValidateWebSettings(web); err != nil {
				a.webAPIError(w, r, 422, "VALIDATION_FAILED", err.Error())
				return
			}
			if err := config.SaveWebSettings(a.ConfigPath, web); err != nil {
				a.webAPIError(w, r, 503, "SERVICE_UNAVAILABLE", "robots.txt settings could not be saved.")
				return
			}
			a.updateConfig(func(cfg *appConfig) { cfg.Web = web })
			a.recordAudit(r, audit.Entry{Event: "admin.robots_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		}
		if r.URL.Query().Get("preview") == "1" {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"preview": a.renderRobotsText(r)}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": a.configSnapshot().Web.Robots, "preview": a.renderRobotsText(r)}})
		return
	}
	if resource == "security" {
		if r.Method == http.MethodPatch {
			var settings config.WebSecurityConfig
			if err := decodeAdminJSON(w, r, 16<<10, &settings); err != nil {
				a.webAPIError(w, r, 400, "BAD_REQUEST", "Invalid security.txt settings.")
				return
			}
			web := a.configSnapshot().Web
			settings.Policy = web.Security.Policy
			web.Security = settings
			if err := config.ValidateWebSettings(web); err != nil {
				a.webAPIError(w, r, 422, "VALIDATION_FAILED", err.Error())
				return
			}
			if err := config.SaveWebSettings(a.ConfigPath, web); err != nil {
				a.webAPIError(w, r, 503, "SERVICE_UNAVAILABLE", "security.txt settings could not be saved.")
				return
			}
			a.updateConfig(func(cfg *appConfig) { cfg.Web = web })
			a.recordAudit(r, audit.Entry{Event: "admin.security_txt_settings_updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Result: "success"})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": a.configSnapshot().Web.Security, "preview": a.securityText(r)}})
		return
	}
	http.NotFound(w, r)
}

func (a *App) adminWellKnownPreviewAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.adminAPIRequest(w, r, false); !ok {
		return
	}
	name := chi.URLParam(r, "name")
	known := false
	for _, entry := range a.wellKnownEntries() {
		if name == entry.Name {
			known = true
			break
		}
	}
	if !known {
		a.webAPIError(w, r, http.StatusNotFound, "NOT_FOUND", "The well-known entry is not implemented.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"name": name, "body": a.wellKnownPreview(r, name)}})
}

func (a *App) adminWebPreviewAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.adminAPIRequest(w, r, false); !ok {
		return
	}
	name := strings.TrimSuffix(r.URL.Path, "/preview")
	switch {
	case strings.HasSuffix(name, "/robots"):
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"preview": a.renderRobotsText(r)}})
	case strings.HasSuffix(name, "/security"):
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"preview": a.securityText(r)}})
	default:
		http.NotFound(w, r)
	}
}

func (a *App) webAPIError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	writeAPIError(w, status, code, translateServerPageText(requestLanguage(r), message))
}
