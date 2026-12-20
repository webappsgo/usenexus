package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type adminDatabaseSettingsPageData struct {
	AdminPath, CSRF, CurrentDriver, Driver, URL, Host, Port, Name, Username, SSLMode string
	ShowToken                                                                        bool
	Problem, Notice                                                                  string
}

var adminDatabaseSettingsTemplate = template.Must(template.New("admin-database-settings").Parse(`<section class="section-card"><h2>Database connection</h2><p>Settings take effect after the next server restart. Saving does not migrate data or change the live connection.</p>{{if .Notice}}<p role="status" class="alert alert-info">{{.Notice}}</p>{{end}}{{if .Problem}}<p role="alert" class="alert alert-error">{{.Problem}}</p>{{end}}<p>Current driver: <strong>{{.CurrentDriver}}</strong></p><form class="stack" method="post" action="/server/{{.AdminPath}}/database"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="database-driver">Driver</label><select class="input" id="database-driver" name="driver"><option value="sqlite" {{if eq .Driver "sqlite"}}selected{{end}}>SQLite</option><option value="libsql" {{if eq .Driver "libsql"}}selected{{end}}>libSQL</option><option value="postgres" {{if eq .Driver "postgres"}}selected{{end}}>PostgreSQL</option><option value="mysql" {{if eq .Driver "mysql"}}selected{{end}}>MySQL / MariaDB</option><option value="mssql" {{if eq .Driver "mssql"}}selected{{end}}>Microsoft SQL Server</option></select><label for="database-url">Connection URL</label><input class="input" id="database-url" name="url" type="text" value="{{.URL}}" autocomplete="off"><label><input type="checkbox" name="clear_url" value="1"> Clear saved URL</label><label for="database-host">Host</label><input class="input" id="database-host" name="host" value="{{.Host}}" autocomplete="off"><label for="database-port">Port</label><input class="input" id="database-port" name="port" type="number" min="0" max="65535" value="{{.Port}}"><label for="database-name">Database name</label><input class="input" id="database-name" name="name" value="{{.Name}}"><label for="database-username">Username</label><input class="input" id="database-username" name="username" value="{{.Username}}" autocomplete="username"><label for="database-password">Password</label><input class="input" id="database-password" name="password" type="password" value="" autocomplete="new-password"><label><input type="checkbox" name="clear_password" value="1"> Clear saved password</label>{{if .ShowToken}}<label for="database-token">libSQL token</label><input class="input" id="database-token" name="token" type="password" value="" autocomplete="new-password"><label><input type="checkbox" name="clear_token" value="1"> Clear saved token</label>{{end}}<label for="database-ssl-mode">SSL mode</label><select class="input" id="database-ssl-mode" name="ssl_mode"><option value="" {{if eq .SSLMode ""}}selected{{end}}>Driver default</option><option value="disable" {{if eq .SSLMode "disable"}}selected{{end}}>disable</option><option value="require" {{if eq .SSLMode "require"}}selected{{end}}>require</option><option value="verify-full" {{if eq .SSLMode "verify-full"}}selected{{end}}>verify-full</option></select><button class="btn btn-primary" type="submit">Save database settings</button><button class="btn btn-secondary" type="submit" formaction="/server/{{.AdminPath}}/database/test">Test Connection</button></form></section>`))

type databaseSettingsRequest struct {
	Driver   string          `json:"driver"`
	URL      json.RawMessage `json:"url"`
	Token    json.RawMessage `json:"token"`
	Host     string          `json:"host"`
	Port     int             `json:"port"`
	Name     string          `json:"name"`
	Username string          `json:"username"`
	Password json.RawMessage `json:"password"`
	SSLMode  string          `json:"ssl_mode"`
}

func (a *App) databaseSettingsForAdmin() config.DatabaseConfig {
	a.pendingDatabaseMu.RLock()
	pending := a.pendingDatabase
	if pending != nil {
		settings := *pending
		a.pendingDatabaseMu.RUnlock()
		return settings
	}
	a.pendingDatabaseMu.RUnlock()
	return a.configSnapshot().Database
}

func (a *App) setPendingDatabaseSettings(settings config.DatabaseConfig) {
	a.pendingDatabaseMu.Lock()
	defer a.pendingDatabaseMu.Unlock()
	copy := settings
	a.pendingDatabase = &copy
}

func (a *App) adminDatabaseSettingsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 16<<10, "password"); err != nil || !a.validSessionCSRF(r, session) {
			a.renderDatabaseSettingsPage(w, r, "The form expired or could not be read.", "", http.StatusForbidden)
			return
		}
		current := a.databaseSettingsForAdmin()
		replacement, err := databaseSettingsFromForm(r, current)
		if err == nil {
			err = validateDatabaseSettings(replacement, a.ConfigPath)
		}
		if err != nil {
			a.renderDatabaseSettingsPage(w, r, err.Error(), "", http.StatusUnprocessableEntity)
			return
		}
		if strings.TrimSpace(a.ConfigPath) == "" {
			a.renderDatabaseSettingsPage(w, r, "Database settings cannot be saved because the configuration path is unavailable.", "", http.StatusServiceUnavailable)
			return
		}
		clearURL := r.FormValue("clear_url") == "1"
		clearPassword := r.FormValue("clear_password") == "1"
		clearToken := r.FormValue("clear_token") == "1"
		if err := config.SaveDatabaseSettings(a.ConfigPath, current, replacement, clearURL, clearPassword, clearToken); err != nil {
			a.Logger.Error("save database settings", "error", err)
			a.renderDatabaseSettingsPage(w, r, "Database settings could not be saved.", "", http.StatusServiceUnavailable)
			return
		}
		a.setPendingDatabaseSettings(replacement)
		a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"keys": databaseChangedKeys(current, replacement, clearPassword, clearToken)}, Source: "web", Result: "success"})
		http.Redirect(w, r, r.URL.Path+"?status=Database+settings+saved.+Restart+required.", http.StatusSeeOther)
		return
	}
	a.renderDatabaseSettingsPage(w, r, "", r.URL.Query().Get("status"), http.StatusOK)
}

func (a *App) adminDatabaseConnectionTestPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, _, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if err := parseLimitedForm(w, r, 16<<10, "password"); err != nil || !a.validSessionCSRF(r, session) {
		a.renderDatabaseSettingsPage(w, r, "The form expired or could not be read.", "", http.StatusForbidden)
		return
	}
	candidate, err := databaseSettingsFromForm(r, a.databaseSettingsForAdmin())
	if err == nil {
		err = validateDatabaseSettings(candidate, a.ConfigPath)
	}
	if err == nil {
		err = testDatabaseConnection(r.Context(), candidate, a.ConfigPath)
	}
	if err != nil {
		a.renderDatabaseSettingsPage(w, r, "Database connection test failed. Check the supplied settings.", "", http.StatusUnprocessableEntity)
		return
	}
	a.renderDatabaseSettingsPage(w, r, "", "Database connection succeeded.", http.StatusOK)
}

func (a *App) adminDatabaseSettingsAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminAPIRequest(w, r, true)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodPut:
		request, err := decodeDatabaseSettingsRequest(w, r)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid database settings object is required.")
			return
		}
		current := a.databaseSettingsForAdmin()
		replacement, clearURL, clearPassword, clearToken, err := databaseSettingsFromRequest(request, current)
		if err == nil {
			err = validateDatabaseSettings(replacement, a.ConfigPath)
		}
		if err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
			return
		}
		if strings.TrimSpace(a.ConfigPath) == "" {
			writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "The server configuration path is unavailable.")
			return
		}
		if err := config.SaveDatabaseSettings(a.ConfigPath, current, replacement, clearURL, clearPassword, clearToken); err != nil {
			a.Logger.Error("save database settings", "error", err)
			writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Database settings could not be saved.")
			return
		}
		a.setPendingDatabaseSettings(replacement)
		a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Details: map[string]any{"keys": databaseChangedKeys(current, replacement, clearPassword, clearToken)}, Source: "api", Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"saved": true, "restart_required": true, "driver": replacement.Driver})
	case http.MethodPost:
		request, err := decodeDatabaseSettingsRequest(w, r)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid database settings object is required.")
			return
		}
		candidate, _, _, _, err := databaseSettingsFromRequest(request, a.databaseSettingsForAdmin())
		if err == nil {
			err = validateDatabaseSettings(candidate, a.ConfigPath)
		}
		if err == nil {
			err = testDatabaseConnection(r.Context(), candidate, a.ConfigPath)
		}
		if err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Database connection test failed. Check the supplied settings.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		w.Header().Set("Allow", "PUT, POST")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use PUT to save settings or POST to test a connection.")
	}
}

func (a *App) renderDatabaseSettingsPage(w http.ResponseWriter, r *http.Request, problem, notice string, status int) {
	cfg := a.databaseSettingsForAdmin()
	csrf := ""
	if cookie, err := r.Cookie(csrfCookieName); err == nil {
		if session, _, ok := a.currentAdmin(r); ok && service.CSRFMatches(cookie.Value, session.CSRFHash) {
			csrf = cookie.Value
		}
	}
	connectionURL := cfg.URL
	if parsed, err := url.Parse(connectionURL); err == nil && parsed.User != nil {
		connectionURL = ""
	}
	driver := cfg.Driver
	switch strings.ToLower(driver) {
	case "pgx", "postgresql":
		driver = "postgres"
	case "sqlserver":
		driver = "mssql"
	case "mariadb":
		driver = "mysql"
	}
	data := adminDatabaseSettingsPageData{AdminPath: a.configSnapshot().Server.AdminPath, CSRF: csrf, CurrentDriver: a.configSnapshot().Database.Driver, Driver: driver, URL: connectionURL, Host: cfg.Host, Port: strconv.Itoa(cfg.Port), Name: cfg.Name, Username: cfg.Username, SSLMode: cfg.SSLMode, ShowToken: strings.EqualFold(cfg.Driver, "libsql"), Problem: problem, Notice: notice}
	var body strings.Builder
	if err := adminDatabaseSettingsTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Database settings", Lead: "Configure the database connection used after restart.", Body: template.HTML(body.String())}, status)
}

func databaseSettingsFromForm(r *http.Request, current config.DatabaseConfig) (config.DatabaseConfig, error) {
	port := strings.TrimSpace(r.FormValue("port"))
	parsedPort := 0
	if port != "" {
		value, err := strconv.Atoi(port)
		if err != nil {
			return current, errors.New("port must be a number")
		}
		parsedPort = value
	}
	replacement := current
	replacement.Driver = strings.TrimSpace(r.FormValue("driver"))
	if r.FormValue("clear_url") == "1" {
		replacement.URL = ""
	} else if value := strings.TrimSpace(r.FormValue("url")); value != "" {
		replacement.URL = value
	}
	replacement.Host, replacement.Port = strings.TrimSpace(r.FormValue("host")), parsedPort
	replacement.Name, replacement.Username = strings.TrimSpace(r.FormValue("name")), strings.TrimSpace(r.FormValue("username"))
	replacement.SSLMode = strings.TrimSpace(r.FormValue("ssl_mode"))
	if value := r.FormValue("password"); value != "" {
		replacement.Password = value
	}
	if value := r.FormValue("token"); value != "" {
		replacement.Token = value
	}
	return replacement, nil
}

func decodeDatabaseSettingsRequest(w http.ResponseWriter, r *http.Request) (databaseSettingsRequest, error) {
	var request databaseSettingsRequest
	decoder := newRequestJSONDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return request, err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return request, errors.New("multiple JSON values")
	}
	return request, nil
}

func databaseSettingsFromRequest(request databaseSettingsRequest, current config.DatabaseConfig) (config.DatabaseConfig, bool, bool, bool, error) {
	replacement := current
	replacement.Driver = strings.TrimSpace(request.Driver)
	replacement.Host, replacement.Port = strings.TrimSpace(request.Host), request.Port
	replacement.Name, replacement.Username = strings.TrimSpace(request.Name), strings.TrimSpace(request.Username)
	replacement.SSLMode = strings.TrimSpace(request.SSLMode)
	urlValue, clearURL, err := optionalDatabaseSecret(request.URL, current.URL)
	if err != nil {
		return current, false, false, false, errors.New("url must be a string or null")
	}
	replacement.URL = urlValue
	tokenValue, clearToken, err := optionalDatabaseSecret(request.Token, current.Token)
	if err != nil {
		return current, false, false, false, errors.New("token must be a string or null")
	}
	replacement.Token = tokenValue
	passwordValue, clearPassword, err := optionalDatabaseSecret(request.Password, current.Password)
	if err != nil {
		return current, false, false, false, errors.New("password must be a string or null")
	}
	replacement.Password = passwordValue
	return replacement, clearURL, clearPassword, clearToken, nil
}

func optionalDatabaseSecret(raw json.RawMessage, current string) (string, bool, error) {
	if len(raw) == 0 {
		return current, false, nil
	}
	if string(raw) == "null" {
		return "", true, nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return current, false, err
	}
	if value == "" {
		return current, false, nil
	}
	return value, false, nil
}

func validateDatabaseSettings(settings config.DatabaseConfig, configPath string) error {
	driver := strings.ToLower(strings.TrimSpace(settings.Driver))
	switch driver {
	case "sqlite", "libsql", "postgres", "mysql", "mariadb", "mssql":
	default:
		return errors.New("database driver must be sqlite, libsql, postgres, mysql, mariadb, or mssql")
	}
	settings.Driver = driver
	if settings.Port < 0 || settings.Port > 65535 {
		return errors.New("database port must be between 0 and 65535")
	}
	switch strings.ToLower(settings.SSLMode) {
	case "", "disable", "require", "verify-full":
	default:
		return errors.New("database ssl mode must be disable, require, or verify-full")
	}
	if driver == "libsql" && settings.URL == "" {
		return errors.New("database url is required for libsql")
	}
	if err := config.ValidateDatabaseSettings(settings); err != nil {
		return err
	}
	if _, _, err := store.DatabaseConnection(context.Background(), settings, filepath.Dir(configPath), filepath.Dir(configPath)); err != nil {
		return errors.New("database connection settings are invalid")
	}
	return nil
}

func testDatabaseConnection(parent context.Context, settings config.DatabaseConfig, configPath string) (resultErr error) {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	driver, dsn, err := store.DatabaseConnection(ctx, settings, filepath.Dir(configPath), filepath.Dir(configPath))
	if err != nil {
		return err
	}
	if driver == "sqlite" && dsn != ":memory:" {
		if strings.HasPrefix(dsn, "file:") {
			u, parseErr := url.Parse(dsn)
			if parseErr != nil {
				return parseErr
			}
			query := u.Query()
			query.Set("mode", "ro")
			u.RawQuery = query.Encode()
			dsn = u.String()
		} else {
			if _, statErr := os.Stat(dsn); statErr != nil {
				return statErr
			}
			dsn = "file:" + filepath.ToSlash(dsn) + "?mode=ro"
		}
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, db.Close()) }()
	return db.PingContext(ctx)
}

func databaseChangedKeys(old, replacement config.DatabaseConfig, clearPassword, clearToken bool) []string {
	keys := make([]string, 0, 9)
	for key, changed := range map[string]bool{"driver": old.Driver != replacement.Driver, "url": old.URL != replacement.URL, "host": old.Host != replacement.Host, "port": old.Port != replacement.Port, "name": old.Name != replacement.Name, "username": old.Username != replacement.Username, "password": clearPassword || old.Password != replacement.Password, "token": clearToken || old.Token != replacement.Token, "ssl_mode": old.SSLMode != replacement.SSLMode} {
		if changed {
			keys = append(keys, "db."+key)
		}
	}
	sort.Strings(keys)
	return keys
}
