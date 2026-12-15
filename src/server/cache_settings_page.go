package server

import (
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type cacheSettingsPageData struct {
	Settings           config.CacheConfig
	CSRF               string
	Action             string
	Message            string
	Error              string
	HasURL             bool
	HasPassword        bool
	TLSValue           string
	TLSSkipVerifyValue string
	ClusterNodes       string
}

var cacheSettingsPageTemplate = template.Must(template.New("admin-cache-settings").Parse(`<section class="section-card"><h2>Cache backend</h2>{{if .Message}}<p role="status" class="alert alert-info">{{.Message}}</p>{{end}}{{if .Error}}<p role="alert" class="alert alert-error">{{.Error}}</p>{{end}}<p>Changes are saved to the server configuration and require a restart before they take effect. Cache credentials are never shown after saving.</p><form method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="cache-type">Backend type</label><select class="input" id="cache-type" name="type"><option value="none"{{if eq .Settings.Type "none"}} selected{{end}}>Disabled</option><option value="memory"{{if eq .Settings.Type "memory"}} selected{{end}}>In-memory</option><option value="valkey"{{if eq .Settings.Type "valkey"}} selected{{end}}>Valkey</option><option value="redis"{{if eq .Settings.Type "redis"}} selected{{end}}>Redis</option></select><h3>Connection</h3><label for="cache-url">Connection URL</label><input class="input long-string" id="cache-url" type="password" name="url" autocomplete="new-password" value="" aria-describedby="cache-url-help"><p id="cache-url-help">Leave blank to keep the existing URL.{{if .HasURL}} A URL is currently saved; its value is hidden.{{else}} No URL is currently saved.{{end}}</p><label><input type="checkbox" name="clear_url" value="1"> Clear the saved URL and use the separate fields</label><p>When a URL is set, it takes precedence over the separate connection fields.</p><label for="cache-host">Host</label><input class="input" id="cache-host" name="host" value="{{.Settings.Host}}"><label for="cache-port">Port</label><input class="input" id="cache-port" type="number" min="1" max="65535" name="port" value="{{.Settings.Port}}"><label for="cache-db">Database index</label><input class="input" id="cache-db" type="number" min="0" name="db" value="{{.Settings.DB}}"><label for="cache-username">Username</label><input class="input" id="cache-username" name="username" value="{{.Settings.Username}}" autocomplete="username"><label for="cache-password">Password</label><input class="input" id="cache-password" type="password" name="password" value="" autocomplete="new-password"><p>{{if .HasPassword}}A password is currently saved; leave blank to keep it.{{else}}No separate password is currently saved.{{end}}</p><label><input type="checkbox" name="clear_password" value="1"> Clear the saved password</label><h3>TLS</h3><label for="cache-tls">TLS</label><select class="input" id="cache-tls" name="tls"><option value="unset"{{if eq .TLSValue "unset"}} selected{{end}}>Use backend default</option><option value="true"{{if eq .TLSValue "true"}} selected{{end}}>Enabled</option><option value="false"{{if eq .TLSValue "false"}} selected{{end}}>Disabled</option></select><label for="cache-tls-skip-verify">Skip certificate verification</label><select class="input" id="cache-tls-skip-verify" name="tls_skip_verify"><option value="unset"{{if eq .TLSSkipVerifyValue "unset"}} selected{{end}}>Use backend default</option><option value="true"{{if eq .TLSSkipVerifyValue "true"}} selected{{end}}>Yes</option><option value="false"{{if eq .TLSSkipVerifyValue "false"}} selected{{end}}>No</option></select><label for="cache-tls-ca">CA certificate file</label><input class="input" id="cache-tls-ca" name="tls_ca" value="{{.Settings.TLSCA}}"><label for="cache-tls-cert">Client certificate file</label><input class="input" id="cache-tls-cert" name="tls_cert" value="{{.Settings.TLSCert}}"><label for="cache-tls-key">Client key file</label><input class="input" id="cache-tls-key" name="tls_key" value="{{.Settings.TLSKey}}"><h3>Pool and key behavior</h3><label for="cache-pool-size">Maximum pool size</label><input class="input" id="cache-pool-size" type="number" min="1" name="pool_size" value="{{.Settings.PoolSize}}"><label for="cache-min-idle">Minimum idle connections</label><input class="input" id="cache-min-idle" type="number" min="0" name="min_idle" value="{{.Settings.MinIdle}}"><label for="cache-timeout">Connection timeout</label><input class="input" id="cache-timeout" name="timeout" value="{{.Settings.Timeout}}" required><label for="cache-prefix">Key prefix</label><input class="input" id="cache-prefix" name="prefix" value="{{.Settings.Prefix}}" required><label for="cache-ttl">Default TTL</label><input class="input" id="cache-ttl" name="ttl" value="{{.Settings.TTL}}" required><h3>Cluster</h3><label><input type="checkbox" name="cluster" value="1"{{if .Settings.Cluster}} checked{{end}}> Enable Redis/Valkey Cluster</label><label for="cache-cluster-nodes">Cluster seed nodes (one host:port per line)</label><textarea class="input" id="cache-cluster-nodes" name="cluster_nodes" rows="5" spellcheck="false">{{.ClusterNodes}}</textarea><button class="btn btn-primary" type="submit">Save cache settings</button></form></section>`))

func (a *App) adminCacheSettingsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	cfg := a.configSnapshot()
	settings := cfg.Server.Cache
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 16*1024); err != nil || !a.validSessionCSRF(r, session) {
			a.renderAdminCacheSettingsPage(w, r, session, settings, "", "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		parsed, err := parseCacheSettingsForm(r, settings)
		if err != nil {
			a.renderAdminCacheSettingsPage(w, r, session, parsed, "", err.Error(), http.StatusUnprocessableEntity)
			return
		}
		if err := config.ValidateCacheSettings(parsed); err != nil {
			a.renderAdminCacheSettingsPage(w, r, session, parsed, "", "Cache settings are invalid. Review the connection, TLS, and cluster fields.", http.StatusUnprocessableEntity)
			return
		}
		candidate := cfg
		candidate.Server.Cache = parsed
		if err := candidate.Validate(); err != nil {
			a.renderAdminCacheSettingsPage(w, r, session, parsed, "", "Cache settings are incompatible with the active server configuration.", http.StatusUnprocessableEntity)
			return
		}
		if strings.TrimSpace(a.ConfigPath) == "" {
			a.renderAdminCacheSettingsPage(w, r, session, parsed, "", "Server configuration path is unavailable.", http.StatusServiceUnavailable)
			return
		}
		clearURL, clearPassword := formCheckbox(r, "clear_url"), formCheckbox(r, "clear_password")
		if err := config.SaveCacheSettingsWithCredentialPolicy(a.ConfigPath, parsed, clearURL, clearPassword); err != nil {
			a.Logger.Error("save cache settings", "request_id", RequestIDFromContext(r.Context()))
			a.renderAdminCacheSettingsPage(w, r, session, parsed, "", "Cache settings could not be saved. Check the server configuration file and permissions.", http.StatusServiceUnavailable)
			return
		}
		a.updateConfig(func(current *appConfig) { current.Server.Cache = parsed })
		a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "config", "id": "server.cache"}, Details: map[string]any{"keys": changedCacheSettingKeys(cfg.Server.Cache, parsed, clearURL, clearPassword)}, Result: "success"})
		http.Redirect(w, r, r.URL.Path+"?status="+url.QueryEscape("Cache settings saved. Restart the server for changes to take effect."), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}
	a.renderAdminCacheSettingsPage(w, r, session, settings, r.URL.Query().Get("status"), "", http.StatusOK)
}

func (a *App) renderAdminCacheSettingsPage(w http.ResponseWriter, r *http.Request, session store.Session, settings config.CacheConfig, message, problem string, status int) {
	csrf := ""
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = cookie.Value
	}
	data := cacheSettingsPageDataFromConfig(settings)
	data.CSRF = csrf
	data.Action = "/server/" + a.configSnapshot().Server.AdminPath + "/settings/cache"
	data.Message = message
	data.Error = problem
	var body strings.Builder
	if err := cacheSettingsPageTemplate.Execute(&body, data); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Cache settings", Body: template.HTML(body.String())}, status)
}

func cacheSettingsPageDataFromConfig(settings config.CacheConfig) cacheSettingsPageData {
	tlsValue := "unset"
	if settings.TLS != nil {
		tlsValue = strconv.FormatBool(*settings.TLS)
	}
	tlsSkipVerifyValue := "unset"
	if settings.TLSSkipVerify != nil {
		tlsSkipVerifyValue = strconv.FormatBool(*settings.TLSSkipVerify)
	}
	safe := settings
	safe.URL = ""
	safe.Password = ""
	return cacheSettingsPageData{
		Settings: safe, HasURL: settings.URL != "", HasPassword: settings.Password != "",
		TLSValue: tlsValue, TLSSkipVerifyValue: tlsSkipVerifyValue,
		ClusterNodes: strings.Join(settings.ClusterNodes, "\n"),
	}
}

func parseCacheSettingsForm(r *http.Request, current config.CacheConfig) (config.CacheConfig, error) {
	settings := current
	settings.Type = strings.ToLower(strings.TrimSpace(r.FormValue("type")))
	newURL := strings.TrimSpace(r.FormValue("url"))
	clearURL := formCheckbox(r, "clear_url")
	if newURL != "" && clearURL {
		return settings, errors.New("enter a new connection URL or clear the saved URL, not both")
	}
	if newURL != "" {
		settings.URL = newURL
	} else if clearURL {
		settings.URL = ""
	}
	settings.Host = strings.TrimSpace(r.FormValue("host"))
	port, err := strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
	if err != nil {
		return settings, errors.New("enter a valid cache port")
	}
	settings.Port = port
	database, err := strconv.Atoi(strings.TrimSpace(r.FormValue("db")))
	if err != nil {
		return settings, errors.New("enter a valid cache database index")
	}
	settings.DB = database
	settings.Username = strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	clearPassword := formCheckbox(r, "clear_password")
	if password != "" && clearPassword {
		return settings, errors.New("enter a new password or clear the saved password, not both")
	}
	if password != "" {
		settings.Password = password
	} else if clearPassword {
		settings.Password = ""
	}
	settings.TLS, err = parseOptionalCacheBool(r.FormValue("tls"), "TLS")
	if err != nil {
		return settings, err
	}
	settings.TLSSkipVerify, err = parseOptionalCacheBool(r.FormValue("tls_skip_verify"), "TLS certificate verification")
	if err != nil {
		return settings, err
	}
	settings.TLSCA = strings.TrimSpace(r.FormValue("tls_ca"))
	settings.TLSCert = strings.TrimSpace(r.FormValue("tls_cert"))
	settings.TLSKey = strings.TrimSpace(r.FormValue("tls_key"))
	settings.PoolSize, err = strconv.Atoi(strings.TrimSpace(r.FormValue("pool_size")))
	if err != nil {
		return settings, errors.New("enter a valid cache connection pool size")
	}
	settings.MinIdle, err = strconv.Atoi(strings.TrimSpace(r.FormValue("min_idle")))
	if err != nil {
		return settings, errors.New("enter a valid minimum idle connection count")
	}
	settings.Timeout = strings.TrimSpace(r.FormValue("timeout"))
	settings.Prefix = r.FormValue("prefix")
	settings.TTL = strings.TrimSpace(r.FormValue("ttl"))
	settings.Cluster = formCheckbox(r, "cluster")
	settings.ClusterNodes = parseCacheClusterNodes(r.FormValue("cluster_nodes"))
	return settings, nil
}

func parseOptionalCacheBool(value, label string) (*bool, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "unset", "":
		return nil, nil
	case "true":
		result := true
		return &result, nil
	case "false":
		result := false
		return &result, nil
	default:
		return nil, errors.New("Choose a valid value for " + label + ".")
	}
}

func parseCacheClusterNodes(value string) []string {
	var nodes []string
	for _, line := range strings.Split(value, "\n") {
		if node := strings.TrimSpace(line); node != "" {
			nodes = append(nodes, node)
		}
	}
	return nodes
}

func changedCacheSettingKeys(before, after config.CacheConfig, clearURL, clearPassword bool) []string {
	var keys []string
	if before.Type != after.Type {
		keys = append(keys, "server.cache.type")
	}
	if before.URL != after.URL || clearURL {
		keys = append(keys, "server.cache.url")
	}
	if before.Host != after.Host {
		keys = append(keys, "server.cache.host")
	}
	if before.Port != after.Port {
		keys = append(keys, "server.cache.port")
	}
	if before.DB != after.DB {
		keys = append(keys, "server.cache.db")
	}
	if before.Username != after.Username {
		keys = append(keys, "server.cache.username")
	}
	if before.Password != after.Password || clearPassword {
		keys = append(keys, "server.cache.password")
	}
	if !equalOptionalBool(before.TLS, after.TLS) {
		keys = append(keys, "server.cache.tls")
	}
	if !equalOptionalBool(before.TLSSkipVerify, after.TLSSkipVerify) {
		keys = append(keys, "server.cache.tls_skip_verify")
	}
	if before.TLSCA != after.TLSCA {
		keys = append(keys, "server.cache.tls_ca")
	}
	if before.TLSCert != after.TLSCert {
		keys = append(keys, "server.cache.tls_cert")
	}
	if before.TLSKey != after.TLSKey {
		keys = append(keys, "server.cache.tls_key")
	}
	if before.PoolSize != after.PoolSize {
		keys = append(keys, "server.cache.pool_size")
	}
	if before.MinIdle != after.MinIdle {
		keys = append(keys, "server.cache.min_idle")
	}
	if before.Timeout != after.Timeout {
		keys = append(keys, "server.cache.timeout")
	}
	if before.Prefix != after.Prefix {
		keys = append(keys, "server.cache.prefix")
	}
	if before.TTL != after.TTL {
		keys = append(keys, "server.cache.ttl")
	}
	if before.Cluster != after.Cluster {
		keys = append(keys, "server.cache.cluster")
	}
	if strings.Join(before.ClusterNodes, "\n") != strings.Join(after.ClusterNodes, "\n") {
		keys = append(keys, "server.cache.cluster_nodes")
	}
	return keys
}

func equalOptionalBool(left, right *bool) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}
