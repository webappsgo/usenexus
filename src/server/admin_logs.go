package server

import (
	"bufio"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
)

const adminLogReadLimit int64 = 8 << 20

type adminLogPageData struct {
	Type         string
	Query        string
	QueryEscaped string
	Page         int
	Pages        int
	Entries      []string
	Download     string
	Clear        bool
	CSRF         string
	Action       string
	Message      string
}

var adminLogPageTemplate = template.Must(template.New("admin-logs-page").Funcs(template.FuncMap{"inc": func(value int) int { return value + 1 }, "dec": func(value int) int { return value - 1 }}).Parse(`<section class="section-card"><h2>Server logs</h2>{{if .Message}}<p role="status" class="alert alert-info">{{.Message}}</p>{{end}}<form method="get" action="{{.Action}}"><label>Log type <select class="input" name="type"><option value="access"{{if eq .Type "access"}} selected{{end}}>Access</option><option value="error"{{if eq .Type "error"}} selected{{end}}>Error</option><option value="audit"{{if eq .Type "audit"}} selected{{end}}>Audit</option><option value="security"{{if eq .Type "security"}} selected{{end}}>Security</option><option value="debug"{{if eq .Type "debug"}} selected{{end}}>Debug</option></select></label><label>Search <input class="input" name="q" value="{{.Query}}" maxlength="200"></label><label>Page <input class="input" type="number" min="1" max="{{.Pages}}" name="page" value="{{.Page}}"></label><button class="btn btn-primary" type="submit">Filter</button></form><p>Page {{.Page}} of {{.Pages}}</p><ol class="log-entries">{{range .Entries}}<li><pre>{{.}}</pre></li>{{else}}<li>No log entries match this view.</li>{{end}}</ol><nav aria-label="Log pages">{{if gt .Page 1}}<a href="{{.Action}}?type={{.Type}}&amp;q={{.QueryEscaped}}&amp;page={{dec .Page}}">Previous</a>{{end}} {{if lt .Page .Pages}}<a href="{{.Action}}?type={{.Type}}&amp;q={{.QueryEscaped}}&amp;page={{inc .Page}}">Next</a>{{end}}</nav><p><a href="{{.Download}}">Download selected log</a></p>{{if .Clear}}<form method="post" action="{{.Action}}/{{.Type}}/clear"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="type" value="{{.Type}}"><button class="btn btn-danger" type="submit" name="action" value="clear">Clear this log</button></form>{{end}}</section>`))

func (a *App) adminLogsPage(w http.ResponseWriter, r *http.Request, logDir string) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 4096); err != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "request verification failed", http.StatusForbidden)
			return
		}
		if r.FormValue("action") != "clear" {
			http.Error(w, "unsupported log action", http.StatusBadRequest)
			return
		}
		kind := r.FormValue("type")
		if kind == "audit" {
			http.Error(w, "audit log is append-only", http.StatusForbidden)
			return
		}
		file, err := adminLogPath(a.configSnapshot().Server.Logs, logDir, kind)
		if err != nil {
			http.Error(w, "unknown log type", http.StatusBadRequest)
			return
		}
		if err := truncateAdminLog(file); err != nil {
			a.Logger.Error("clear administrator log", "request_id", RequestIDFromContext(r.Context()), "log_type", kind, "error", err)
			http.Error(w, "log could not be cleared", http.StatusInternalServerError)
			return
		}
		a.recordAudit(r, audit.Entry{Event: "admin.log_cleared", Category: "configuration", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"log_type": kind}, Result: "success"})
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/logs?type="+kind+"&status=Log+cleared", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	kind := r.URL.Query().Get("type")
	if kind == "" {
		prefix := "/server/" + a.configSnapshot().Server.AdminPath + "/logs/"
		if strings.HasPrefix(r.URL.Path, prefix) {
			parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, prefix), "/"), "/")
			if len(parts) > 0 && parts[0] != "" && parts[0] != "download" {
				kind = parts[0]
			}
		}
	}
	if kind == "" {
		kind = "access"
	}
	page := parsePositivePage(r.URL.Query().Get("page"))
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	entries, pages, err := readAdminLog(a.configSnapshot().Server.Logs, logDir, kind, query, page)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			entries, pages = []string{}, 1
		} else {
			if _, pathErr := adminLogPath(a.configSnapshot().Server.Logs, logDir, kind); pathErr != nil {
				http.Error(w, "unknown log type", http.StatusNotFound)
				return
			}
			a.Logger.Error("read administrator log", "request_id", RequestIDFromContext(r.Context()), "log_type", kind, "error", err)
			http.Error(w, "log could not be read", http.StatusInternalServerError)
			return
		}
	}
	csrf := ""
	if current, _, valid := a.currentAdmin(r); valid {
		if cookie, err := r.Cookie(csrfCookieName); err == nil && service.CSRFMatches(cookie.Value, current.CSRFHash) {
			csrf = cookie.Value
		}
	}
	base := "/server/" + a.configSnapshot().Server.AdminPath + "/logs"
	data := adminLogPageData{Type: kind, Query: query, QueryEscaped: url.QueryEscape(query), Page: page, Pages: pages, Entries: entries, Download: base + "/" + url.PathEscape(kind) + "/download", Clear: kind != "audit", CSRF: csrf, Action: base, Message: r.URL.Query().Get("status")}
	var body strings.Builder
	if err := adminLogPageTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Logs", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) adminLogsAPI(w http.ResponseWriter, r *http.Request, logDir string) {
	admin, ok := a.adminAPIRequest(w, r, r.Method == http.MethodDelete)
	if !ok {
		return
	}
	if r.URL.Path == "/api/"+a.configSnapshot().Server.APIVersion+"/server/"+a.configSnapshot().Server.AdminPath+"/logs" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET to list log files.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"types": []string{"access", "error", "audit", "security", "debug"}})
		return
	}
	base := "/api/" + a.configSnapshot().Server.APIVersion + "/server/" + a.configSnapshot().Server.AdminPath + "/logs/"
	remainder := strings.TrimPrefix(r.URL.Path, base)
	parts := strings.Split(remainder, "/")
	if len(parts) == 2 && parts[1] == "download" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET to download a log.")
			return
		}
		kind := r.URL.Query().Get("type")
		if kind == "" {
			kind = parts[0]
		}
		a.downloadAdminLog(w, r, logDir, kind)
		return
	}
	if len(parts) != 1 {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Log type was not found.")
		return
	}
	kind := parts[0]
	if r.Method == http.MethodDelete {
		if kind == "audit" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "The audit log is append-only.")
			return
		}
		file, err := adminLogPath(a.configSnapshot().Server.Logs, logDir, kind)
		if err != nil {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Log type was not found.")
			return
		}
		if err := truncateAdminLog(file); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "The log could not be cleared.")
			return
		}
		a.recordAudit(r, audit.Entry{Event: "admin.log_cleared", Category: "configuration", Severity: "warn", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"log_type": kind}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]bool{"success": true})
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, DELETE")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or DELETE for log entries.")
		return
	}
	page := parsePositivePage(r.URL.Query().Get("page"))
	entries, pages, err := readAdminLog(a.configSnapshot().Server.Logs, logDir, kind, strings.TrimSpace(r.URL.Query().Get("q")), page)
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Log file is unavailable.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"type": kind, "page": page, "pages": pages, "entries": entries})
}

func (a *App) downloadAdminLog(w http.ResponseWriter, r *http.Request, logDir, kind string) {
	filePath, err := adminLogPath(a.configSnapshot().Server.Logs, logDir, kind)
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Log type was not found.")
		return
	}
	file, err := os.Open(filePath)
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Log file is unavailable.")
		return
	}
	defer func() {
		if err := file.Close(); err != nil {
			a.Logger.Error("close administrator log download", "request_id", RequestIDFromContext(r.Context()), "error", err)
		}
	}()
	info, err := file.Stat()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Log file could not be read.")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(filePath)+`"`)
	http.ServeContent(w, r, filepath.Base(filePath), info.ModTime(), file)
}

func adminLogPath(settings config.ServerLogsConfig, logDir, kind string) (string, error) {
	if logDir == "" {
		return "", errors.New("log directory is unavailable")
	}
	name := map[string]string{"access": configuredAdminLogFilename(settings.Access.Filename, "access.log"), "server": "server.log", "error": configuredAdminLogFilename(settings.Error.Filename, "error.log"), "audit": configuredAdminLogFilename(settings.Audit.Filename, "audit.log"), "security": "security.log", "debug": "debug.log"}[kind]
	if name != "" && (name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsAny(name, `/\\`)) {
		return "", errors.New("log file name is invalid")
	}
	if name == "" {
		return "", errors.New("unknown log type")
	}
	return filepath.Join(logDir, name), nil
}

func configuredAdminLogFilename(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func readAdminLog(settings config.ServerLogsConfig, logDir, kind, query string, page int) (result []string, currentPage int, resultErr error) {
	filePath, err := adminLogPath(settings, logDir, kind)
	if err != nil {
		return nil, 0, err
	}
	file, err := os.Open(filePath)
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		if err := file.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close administrator log: %w", err))
		}
	}()
	info, err := file.Stat()
	if err != nil {
		return nil, 0, err
	}
	start := info.Size() - adminLogReadLimit
	if start < 0 {
		start = 0
	}
	if _, err := file.Seek(start, io.SeekStart); err != nil {
		return nil, 0, err
	}
	reader := bufio.NewReader(io.LimitReader(file, adminLogReadLimit))
	if start > 0 {
		if _, err := reader.ReadString('\n'); err != nil && !errors.Is(err, io.EOF) {
			return nil, 0, err
		}
	}
	var matches []string
	for {
		line, readErr := reader.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if line != "" && (query == "" || strings.Contains(strings.ToLower(line), strings.ToLower(query))) {
			matches = append(matches, line)
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				return nil, 0, readErr
			}
			break
		}
	}
	const perPage = 100
	pages := (len(matches) + perPage - 1) / perPage
	if pages < 1 {
		pages = 1
	}
	if page > pages {
		page = pages
	}
	end := len(matches) - (page-1)*perPage
	begin := end - perPage
	if begin < 0 {
		begin = 0
	}
	entries := append([]string(nil), matches[begin:end]...)
	for left, right := 0, len(entries)-1; left < right; left, right = left+1, right-1 {
		entries[left], entries[right] = entries[right], entries[left]
	}
	return entries, pages, nil
}

func truncateAdminLog(filePath string) error {
	file, err := os.OpenFile(filePath, os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	return file.Close()
}

func parsePositivePage(value string) int {
	page, err := strconv.Atoi(value)
	if err != nil || page < 1 {
		return 1
	}
	return page
}
