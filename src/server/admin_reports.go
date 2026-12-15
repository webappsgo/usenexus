package server

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

const publicReportLogReadLimit int64 = 8 << 20

type publicReportEntry struct {
	Timestamp time.Time      `json:"timestamp"`
	Type      string         `json:"type"`
	SourceIP  string         `json:"source_ip"`
	UserAgent string         `json:"user_agent"`
	Origin    string         `json:"origin"`
	Report    map[string]any `json:"report"`
}

type publicReportPageData struct {
	Action, Type, From, To, Source string
	Lang, Error                    string
	Count                          int
	Entries                        []publicReportPageEntry
}

type publicReportPageEntry struct {
	Timestamp, Type, SourceIP, UserAgent, Origin, Report string
}

var publicReportPageTemplate = template.Must(template.New("public-reports").Funcs(serverPageTemplateFuncs()).Funcs(template.FuncMap{
	"reportTypes": func() []string {
		return []string{"csp", "nel", "deprecation", "intervention", "crash", "error", "default"}
	},
}).Parse(`<section class="section-card" aria-labelledby="browser-reports-heading">
  <h2 id="browser-reports-heading">{{t .Lang "Browser reports"}}</h2>
  <p>{{t .Lang "These entries contain sanitized operational reports. Source IP storage follows the configured privacy setting."}}</p>
  {{if .Error}}<p class="alert alert-warning" role="alert">{{t .Lang .Error}}</p>{{end}}
  <form method="get" action="{{.Action}}">
    <fieldset>
      <legend>{{t .Lang "Filter reports"}}</legend>
      <label for="report-type">{{t .Lang "Report type"}}</label>
      <select class="input" id="report-type" name="type">
        <option value="">{{t .Lang "All types"}}</option>
        {{range reportTypes}}<option value="{{.}}"{{if eq $.Type .}} selected{{end}}>{{.}}</option>{{end}}
      </select>
      <label for="report-from">{{t .Lang "Start date"}}</label>
      <input class="input" id="report-from" name="from" type="date" value="{{.From}}">
      <label for="report-to">{{t .Lang "End date"}}</label>
      <input class="input" id="report-to" name="to" type="date" value="{{.To}}">
      <label for="report-source">{{t .Lang "Source hash or origin"}}</label>
      <input class="input long-string" id="report-source" name="source" value="{{.Source}}" maxlength="200">
      <button class="btn btn-primary" type="submit">{{t .Lang "Apply filters"}}</button>
      <a class="btn btn-secondary" href="{{.Action}}">{{t .Lang "Clear filters"}}</a>
    </fieldset>
  </form>
  {{if not .Error}}<p role="status">{{tf .Lang "Showing {count} recent matching reports" "count" .Count}}</p>{{end}}
  <ol aria-label="{{t .Lang "Recent reports"}}">
    {{range .Entries}}
    <li>
      <article>
        <h3>{{.Type}} · <time datetime="{{.Timestamp}}">{{.Timestamp}}</time></h3>
        <dl>
          <dt>{{t $.Lang "Source IP"}}</dt><dd class="text-mono hash long-string">{{.SourceIP}}</dd>
          <dt>{{t $.Lang "Origin"}}</dt><dd class="long-string">{{.Origin}}</dd>
          <dt>{{t $.Lang "User-Agent"}}</dt><dd class="long-string">{{.UserAgent}}</dd>
        </dl>
        <details>
          <summary>{{t $.Lang "Sanitized report"}}</summary>
          <pre class="text-mono long-string">{{.Report}}</pre>
        </details>
      </article>
    </li>
    {{else}}
    <li>{{if .Error}}{{t .Lang "No reports were loaded."}}{{else}}{{t .Lang "No reports match these filters."}}{{end}}</li>
    {{end}}
  </ol>
</section>`))

func (a *App) adminReportsPage(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := a.currentAdmin(r); !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	base := "/server/" + a.configSnapshot().Server.AdminPath + "/reports"
	filter := publicReportFilter{Type: chi.URLParam(r, "type"), From: r.URL.Query().Get("from"), To: r.URL.Query().Get("to"), Source: strings.TrimSpace(r.URL.Query().Get("source")), HashReportIPs: a.configSnapshot().Server.Privacy.HashReportIPs}
	if filter.Type == "" {
		filter.Type = r.URL.Query().Get("type")
	}
	data := publicReportPageData{Action: base, Type: filter.Type, From: filter.From, To: filter.To, Source: filter.Source, Lang: requestLanguage(r)}
	entries, err := readPublicReportEntries(a.LogDir, filter)
	if err != nil {
		data.Error = "Report filters are invalid or report logs are unavailable."
		if filter.Type != "" && !validPublicReportName(filter.Type) {
			http.NotFound(w, r)
			return
		}
	} else {
		data.Count = len(entries)
	}
	for _, entry := range entries {
		reportJSON, marshalErr := json.MarshalIndent(entry.Report, "", "  ")
		if marshalErr != nil {
			a.internalError(w, r, marshalErr)
			return
		}
		data.Entries = append(data.Entries, publicReportPageEntry{Timestamp: entry.Timestamp.UTC().Format(time.RFC3339), Type: entry.Type, SourceIP: entry.SourceIP, UserAgent: entry.UserAgent, Origin: entry.Origin, Report: string(reportJSON)})
	}
	var body strings.Builder
	if err := publicReportPageTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Browser reports", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) adminReportsAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.adminAPIRequest(w, r, false); !ok {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET to read sanitized reports.")
		return
	}
	filter := publicReportFilter{Type: chi.URLParam(r, "type"), From: r.URL.Query().Get("from"), To: r.URL.Query().Get("to"), Source: strings.TrimSpace(r.URL.Query().Get("source")), HashReportIPs: a.configSnapshot().Server.Privacy.HashReportIPs}
	if filter.Type == "" {
		filter.Type = r.URL.Query().Get("type")
	}
	entries, err := readPublicReportEntries(a.LogDir, filter)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Report filters are invalid.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": entries, "count": len(entries)})
}

type publicReportFilter struct {
	Type, From, To, Source string
	HashReportIPs          bool
}

func readPublicReportEntries(logDir string, filter publicReportFilter) ([]publicReportEntry, error) {
	if strings.TrimSpace(logDir) == "" {
		return nil, errors.New("report log directory is not configured")
	}
	if len(filter.Source) > 200 {
		return nil, errors.New("report source filter is too long")
	}
	if filter.Type != "" && !validPublicReportName(filter.Type) {
		return nil, errors.New("unknown report type")
	}
	from, err := parseReportDate(filter.From, false)
	if err != nil {
		return nil, err
	}
	to, err := parseReportDate(filter.To, true)
	if err != nil {
		return nil, err
	}
	if !from.IsZero() && !to.IsZero() && to.Before(from) {
		return nil, errors.New("report date range is reversed")
	}
	entries := make([]publicReportEntry, 0, 100)
	for _, name := range []string{"security.log", "server.log"} {
		fileEntries, err := readPublicReportLog(filepath.Join(logDir, name), filter, from, to)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		entries = append(entries, fileEntries...)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Timestamp.After(entries[j].Timestamp) })
	if len(entries) > 500 {
		entries = entries[:500]
	}
	return entries, nil
}

func parseReportDate(value string, endOfDay bool) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	parsed, err := time.Parse("2006-01-02", value)
	if err != nil {
		return time.Time{}, errors.New("report dates must use YYYY-MM-DD")
	}
	if endOfDay {
		parsed = parsed.Add(24*time.Hour - time.Nanosecond)
	}
	return parsed.UTC(), nil
}

func readPublicReportLog(path string, filter publicReportFilter, from, to time.Time) (resultEntries []publicReportEntry, resultErr error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := file.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close public report log: %w", err))
		}
	}()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > publicReportLogReadLimit {
		if _, err := file.Seek(info.Size()-publicReportLogReadLimit, io.SeekStart); err != nil {
			return nil, err
		}
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	if info.Size() > publicReportLogReadLimit {
		if !scanner.Scan() {
			return nil, scanner.Err()
		}
	}
	entries := make([]publicReportEntry, 0, 100)
	for scanner.Scan() {
		var raw struct {
			Timestamp string         `json:"timestamp"`
			Type      string         `json:"type"`
			SourceIP  string         `json:"source_ip"`
			UserAgent string         `json:"user_agent"`
			Report    map[string]any `json:"report"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &raw); err != nil || raw.Report == nil || !validPublicReportName(raw.Type) {
			continue
		}
		stamp, err := time.Parse(time.RFC3339Nano, raw.Timestamp)
		if err != nil || filter.Type != "" && raw.Type != filter.Type || !from.IsZero() && stamp.Before(from) || !to.IsZero() && stamp.After(to) {
			continue
		}
		origin := reportEntryOrigin(raw.Report)
		if filter.Source != "" && !strings.Contains(strings.ToLower(raw.SourceIP), strings.ToLower(filter.Source)) && !strings.Contains(strings.ToLower(origin), strings.ToLower(filter.Source)) {
			continue
		}
		sourceIP := raw.SourceIP
		if filter.HashReportIPs && !validReportIPHash(sourceIP) {
			sourceIP = ""
		}
		sanitizedReport := sanitizePublicReport(raw.Type, raw.Report)
		origin = reportEntryOrigin(sanitizedReport)
		entries = append(entries, publicReportEntry{Timestamp: stamp, Type: raw.Type, SourceIP: sourceIP, UserAgent: raw.UserAgent, Origin: origin, Report: sanitizedReport})
	}
	return entries, scanner.Err()
}

func validReportIPHash(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, char := range value {
		if char < '0' || char > '9' {
			if char < 'a' || char > 'f' {
				return false
			}
		}
	}
	return true
}

func reportEntryOrigin(report map[string]any) string {
	for _, key := range []string{"url", "document-uri", "blocked-uri"} {
		value, ok := report[key].(string)
		if !ok || value == "" {
			continue
		}
		parsed, err := url.Parse(value)
		if err == nil && parsed.Host != "" {
			return parsed.Scheme + "://" + parsed.Host
		}
	}
	if body, ok := report["body"].(map[string]any); ok {
		return reportEntryOrigin(body)
	}
	return ""
}
