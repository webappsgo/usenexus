package server

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

const auditPageSize = 50

type auditViewEntry struct {
	Time     string
	Event    string
	Category string
	Severity string
	Actor    string
	IP       string
	Target   string
	Result   string
	Details  string
}

type auditAdminData struct {
	AdminPath      string
	Username       string
	CSRF           string
	Theme          string
	Lang           string
	Dir            string
	NextTheme      string
	ThemeIcon      string
	Entries        []auditViewEntry
	Categories     []string
	Severities     []string
	Results        []string
	Filter         auditFilters
	Page           int
	Pages          int
	Total          int
	Stats          []auditStat
	Retention      string
	Previous       string
	Next           string
	ExportCurrent  string
	ExportMatching string
	ExportFull     string
}

type auditFilters struct {
	Category string
	Severity string
	Result   string
	Range    string
	From     string
	To       string
	Actor    string
	IP       string
	Search   string
}

type auditStat struct {
	Label string
	Count int
}

type auditRecord struct {
	ID           string
	ActorID      string
	Event        string
	ResourceType string
	ResourceID   string
	Details      string
	CreatedAt    time.Time
	Entry        audit.Entry
}

func (a *App) adminAuditLogPage(w http.ResponseWriter, r *http.Request) {
	_, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	filters := readAuditFilters(r.URL.Query())
	records, err := a.auditRecords(r)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	matching := filterAuditRecords(records, filters, time.Now().UTC())
	if format := r.URL.Query().Get("format"); format == "json" || format == "csv" {
		switch r.URL.Query().Get("export_range") {
		case "current":
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			if page < 1 {
				page = 1
			}
			start := (page - 1) * auditPageSize
			if start >= len(matching) {
				matching = nil
			} else {
				end := start + auditPageSize
				if end > len(matching) {
					end = len(matching)
				}
				matching = matching[start:end]
			}
		case "full":
			matching = records
		}
		if !writeAuditExportWithOptions(w, matching, format, a.configSnapshot().Server.Logs.Audit.MaskUsernames, a.configSnapshot().Server.Logs.Audit.IncludeUserAgent) {
			a.internalError(w, r, fmt.Errorf("write audit export"))
		}
		return
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	pages := (len(matching) + auditPageSize - 1) / auditPageSize
	if pages == 0 {
		pages = 1
	}
	if page > pages {
		page = pages
	}
	start := (page - 1) * auditPageSize
	end := start + auditPageSize
	if end > len(matching) {
		end = len(matching)
	}
	auditConfig := a.configSnapshot().Server.Logs.Audit
	retention := "keep " + auditConfig.Keep + " · rotate " + auditConfig.Rotate
	if config.EffectiveAuditLogCompression(a.configSnapshot().Server.Logs.Defaults.Compress, auditConfig.Compress) {
		retention += " · compression enabled"
	} else {
		retention += " · compression disabled"
	}
	data := auditAdminData{
		AdminPath: a.configSnapshot().Server.AdminPath, Username: admin.Username,
		CSRF: ensurePreferenceCSRF(w, r, a), Theme: a.adminPreferenceTheme(r),
		Lang: requestLanguage(r), Dir: i18n.Direction(requestLanguage(r)),
		NextTheme: nextPreferenceTheme(a.adminPreferenceTheme(r)), ThemeIcon: themeIcon(a.adminPreferenceTheme(r)),
		Entries: make([]auditViewEntry, 0, end-start), Categories: []string{"authentication", "configuration", "security", "tokens", "users", "backup", "server", "cluster"},
		Severities: []string{"info", "warn", "error", "critical"}, Results: []string{"success", "failure"},
		Filter: filters, Page: page, Pages: pages, Total: len(matching),
		Stats: auditRecordStats(records), Retention: retention,
	}
	for _, record := range matching[start:end] {
		data.Entries = append(data.Entries, displayAuditRecordWithOptions(record, auditConfig.MaskUsernames, auditConfig.IncludeUserAgent))
	}
	if page > 1 {
		data.Previous = auditPageURL(r.URL.Query(), page-1)
	}
	if page < pages {
		data.Next = auditPageURL(r.URL.Query(), page+1)
	}
	data.ExportCurrent = auditExportURL(r.URL.Query(), "current")
	data.ExportMatching = auditExportURL(r.URL.Query(), "matching")
	data.ExportFull = auditExportURL(r.URL.Query(), "full")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := auditAdminTemplate.Execute(w, data); err != nil {
		a.internalError(w, r, err)
	}
}

func (a *App) auditRecords(r *http.Request) ([]auditRecord, error) {
	records := make([]auditRecord, 0)
	err := a.Store.Read(r.Context(), store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		rows, err := db.QueryContext(ctx, a.Store.Bind(`SELECT CAST(id AS VARCHAR(64)), actor_id, event, resource_type, resource_id, details, created_at FROM audit_log ORDER BY created_at DESC, id DESC`))
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var record auditRecord
			if err := rows.Scan(&record.ID, &record.ActorID, &record.Event, &record.ResourceType, &record.ResourceID, &record.Details, &record.CreatedAt); err != nil {
				return err
			}
			_ = json.Unmarshal([]byte(record.Details), &record.Entry)
			if record.Entry.ID == "" {
				record.Entry.ID = record.ID
			}
			record.Entry.Event = record.Event
			record.Entry.Category = nonempty(record.Entry.Category, record.ResourceType)
			record.Entry.Time = record.CreatedAt.UTC().Format(time.RFC3339Nano)
			if record.Entry.Actor.ID == "" {
				record.Entry.Actor.ID = record.ActorID
			}
			if record.Entry.Target == nil && record.ResourceID != "" {
				record.Entry.Target = map[string]any{"type": record.ResourceType, "id": record.ResourceID}
			}
			if record.Entry.Severity == "" {
				record.Entry.Severity = "info"
			}
			if record.Entry.Result == "" {
				record.Entry.Result = "success"
			}
			records = append(records, record)
		}
		return rows.Err()
	})
	return records, err
}

func readAuditFilters(query url.Values) auditFilters {
	return auditFilters{Category: query.Get("category"), Severity: query.Get("severity"), Result: query.Get("result"), Range: query.Get("range"), From: query.Get("from"), To: query.Get("to"), Actor: strings.TrimSpace(query.Get("actor")), IP: strings.TrimSpace(query.Get("ip")), Search: strings.TrimSpace(query.Get("q"))}
}

func filterAuditRecords(records []auditRecord, filters auditFilters, now time.Time) []auditRecord {
	filtered := make([]auditRecord, 0, len(records))
	for _, record := range records {
		entry := audit.SanitizeEntry(record.Entry)
		if filters.Category != "" && filters.Category != entry.Category || filters.Severity != "" && filters.Severity != entry.Severity || filters.Result != "" && filters.Result != entry.Result {
			continue
		}
		created := record.CreatedAt.UTC()
		if filters.Range == "today" && created.Format("2006-01-02") != now.Format("2006-01-02") {
			continue
		}
		if filters.Range == "7d" && created.Before(now.AddDate(0, 0, -7)) || filters.Range == "30d" && created.Before(now.AddDate(0, 0, -30)) {
			continue
		}
		if filters.From != "" {
			from, err := time.Parse("2006-01-02", filters.From)
			if err != nil || created.Before(from.UTC()) {
				continue
			}
		}
		if filters.To != "" {
			to, err := time.Parse("2006-01-02", filters.To)
			if err != nil || created.After(to.UTC().Add(24*time.Hour-time.Nanosecond)) {
				continue
			}
		}
		actor := strings.ToLower(entry.Actor.ID + " " + entry.Actor.Type)
		ip := strings.ToLower(entry.Actor.IP)
		if filters.Actor != "" && !strings.Contains(actor, strings.ToLower(filters.Actor)) || filters.IP != "" && !strings.Contains(ip, strings.ToLower(filters.IP)) {
			continue
		}
		if filters.Search != "" && !strings.Contains(strings.ToLower(record.Event+" "+actor+" "+ip), strings.ToLower(filters.Search)) {
			continue
		}
		filtered = append(filtered, record)
	}
	return filtered
}

func auditRecordStats(records []auditRecord) []auditStat {
	counts := map[string]int{}
	for _, record := range records {
		entry := audit.SanitizeEntry(record.Entry)
		counts["Category: "+entry.Category]++
		counts["Severity: "+entry.Severity]++
	}
	stats := make([]auditStat, 0, len(counts))
	for label, count := range counts {
		stats = append(stats, auditStat{Label: label, Count: count})
	}
	return stats
}

func displayAuditRecord(record auditRecord) auditViewEntry {
	return displayAuditRecordWithOptions(record, false, true)
}

func displayAuditRecordWithOptions(record auditRecord, maskUsernames, includeUserAgent bool) auditViewEntry {
	entry := audit.SanitizeEntryWithOptions(record.Entry, maskUsernames, includeUserAgent)
	target, _ := json.Marshal(entry.Target)
	details, _ := json.Marshal(entry.Details)
	if entry.Details == nil {
		details = []byte(`{}`)
	}
	actor := entry.Actor.ID
	if actor == "" {
		actor = entry.Actor.Type
	}
	return auditViewEntry{Time: record.CreatedAt.Local().Format("2006-01-02 15:04:05 MST"), Event: entry.Event, Category: entry.Category, Severity: entry.Severity, Actor: actor, IP: entry.Actor.IP, Target: string(target), Result: entry.Result, Details: string(details)}
}

func writeAuditExport(w http.ResponseWriter, records []auditRecord, format string) bool {
	return writeAuditExportWithOptions(w, records, format, false, true)
}

func writeAuditExportWithOptions(w http.ResponseWriter, records []auditRecord, format string, maskUsernames, includeUserAgent bool) bool {
	if format == "json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="audit-log.json"`)
		entries := make([]audit.Entry, 0, len(records))
		for _, record := range records {
			entries = append(entries, audit.SanitizeEntryWithOptions(record.Entry, maskUsernames, includeUserAgent))
		}
		return json.NewEncoder(w).Encode(entries) == nil
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="audit-log.csv"`)
	writer := csv.NewWriter(w)
	if writer.Write([]string{"time", "event", "category", "severity", "actor", "target", "ip", "result", "details"}) != nil {
		return false
	}
	for _, record := range records {
		entry := audit.SanitizeEntryWithOptions(record.Entry, maskUsernames, includeUserAgent)
		target, _ := json.Marshal(entry.Target)
		details, _ := json.Marshal(entry.Details)
		actor := entry.Actor.ID
		if actor == "" {
			actor = entry.Actor.Type
		}
		if writer.Write([]string{record.CreatedAt.UTC().Format(time.RFC3339Nano), entry.Event, entry.Category, entry.Severity, actor, string(target), entry.Actor.IP, entry.Result, string(details)}) != nil {
			return false
		}
	}
	writer.Flush()
	return writer.Error() == nil
}

func auditPageURL(query url.Values, page int) string {
	copy := url.Values{}
	for key, values := range query {
		if key != "format" && key != "page" {
			for _, value := range values {
				copy.Add(key, value)
			}
		}
	}
	if page > 0 {
		copy.Set("page", strconv.Itoa(page))
	}
	return "?" + copy.Encode()
}

func auditExportURL(query url.Values, scope string) string {
	copy := url.Values{}
	for key, values := range query {
		if key != "format" && key != "export_range" && (key != "page" || scope == "current") {
			for _, value := range values {
				copy.Add(key, value)
			}
		}
	}
	copy.Set("export_range", scope)
	return "?" + copy.Encode()
}

var auditAdminTemplate = template.Must(template.New("audit-admin").Parse(`<!doctype html><html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><title>Audit log · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/admin.css"></head><body><a class="skip-link" href="#main-content">Skip to main content</a><a class="skip-link" href="#admin-navigation">Skip to navigation</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="Toggle administration navigation"><header class="topbar"><label for="nav-toggle" class="nav-toggle" aria-label="Toggle administration navigation">☰</label><a href="/server/{{.AdminPath}}" class="site-brand">usenexus</a><span class="status status-ok" aria-label="Signed in as {{.Username}}">{{.Username}}</span><form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Sign out</button></form></header><div class="grid"><nav id="admin-navigation" class="sidebar" aria-label="Administration"><label for="nav-toggle" class="nav-toggle" aria-label="Close administration navigation">Close</label><a class="dropdown-item" href="/server/{{.AdminPath}}">Dashboard</a><strong>Server</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/groups">Groups</a><a class="dropdown-item" href="/server/{{.AdminPath}}/users">Users</a><a class="dropdown-item" href="/server/{{.AdminPath}}/domains">Domains</a><a class="dropdown-item" href="/server/{{.AdminPath}}/scheduler">Scheduler</a><a class="dropdown-item" href="/server/{{.AdminPath}}/email">Email</a><a class="dropdown-item" href="/server/{{.AdminPath}}/backup">Backup</a><a class="dropdown-item" href="/server/{{.AdminPath}}/info">Information</a><strong>Security</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/security/ratelimit">Rate limits</a><a class="dropdown-item" href="/server/{{.AdminPath}}/network/geoip">GeoIP</a><a class="dropdown-item" href="/server/{{.AdminPath}}/logs/audit">Audit log</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peers">NNTP peers</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peer-controls">Peer control review</a></nav><main id="main-content" class="site-main"><div class="container container-lg"><header class="page-header"><h1 class="page-title">Audit log</h1></header><p>Signed in as {{.Username}} · Retention: {{.Retention}}</p><section><h2>Event counts</h2><ul>{{range .Stats}}<li>{{.Label}}: {{.Count}}</li>{{end}}</ul></section><form method="get"><label>Category <select name="category"><option value="">All</option>{{range .Categories}}<option value="{{.}}" {{if eq $.Filter.Category .}}selected{{end}}>{{.}}</option>{{end}}</select></label><label>Severity <select name="severity"><option value="">All</option>{{range .Severities}}<option value="{{.}}" {{if eq $.Filter.Severity .}}selected{{end}}>{{.}}</option>{{end}}</select></label><label>Result <select name="result"><option value="">All</option>{{range .Results}}<option value="{{.}}" {{if eq $.Filter.Result .}}selected{{end}}>{{.}}</option>{{end}}</select></label><label>Date range <select name="range"><option value="">All</option><option value="today" {{if eq .Filter.Range "today"}}selected{{end}}>Today</option><option value="7d" {{if eq .Filter.Range "7d"}}selected{{end}}>Last 7 days</option><option value="30d" {{if eq .Filter.Range "30d"}}selected{{end}}>Last 30 days</option></select></label><label>From <input type="date" name="from" value="{{.Filter.From}}"></label><label>To <input type="date" name="to" value="{{.Filter.To}}"></label><label>Actor <input name="actor" value="{{.Filter.Actor}}"></label><label>IP <input name="ip" value="{{.Filter.IP}}"></label><label>Search <input name="q" value="{{.Filter.Search}}"></label><button>Filter</button></form><p>Export: Current view <a href="{{.ExportCurrent}}&amp;format=json">JSON</a> · <a href="{{.ExportCurrent}}&amp;format=csv">CSV</a> | All matching <a href="{{.ExportMatching}}&amp;format=json">JSON</a> · <a href="{{.ExportMatching}}&amp;format=csv">CSV</a> | Full log <a href="{{.ExportFull}}&amp;format=json">JSON</a> · <a href="{{.ExportFull}}&amp;format=csv">CSV</a></p><p>{{.Total}} matching entries · page {{.Page}} of {{.Pages}}</p><div class="table-wrapper"><table class="data-table"><thead><tr><th>Time</th><th>Event</th><th>Actor</th><th>Target</th><th>IP</th><th>Result</th><th>Details</th></tr></thead><tbody>{{range .Entries}}<tr><td><time>{{.Time}}</time></td><td>{{.Event}} <small>{{.Category}} · {{.Severity}}</small></td><td>{{.Actor}}</td><td><code>{{.Target}}</code></td><td>{{.IP}}</td><td>{{.Result}}</td><td><details><summary>View</summary><pre>{{.Details}}</pre></details></td></tr>{{else}}<tr><td colspan="7">No audit events match these filters.</td></tr>{{end}}</tbody></table></div><nav aria-label="Audit log pages">{{if .Previous}}<a href="{{.Previous}}">Previous</a>{{end}} {{if .Next}}<a href="{{.Next}}">Next</a>{{end}}</nav></div></main></div><footer class="admin-footer"><div class="admin-footer-content"><span><a href="/server/{{.AdminPath}}/info">usenexus server information</a></span><span class="admin-footer-separator">·</span><span>Server administration</span></div></footer></body></html>`))
