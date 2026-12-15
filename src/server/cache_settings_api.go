package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
)

type cacheSettingsResponse struct {
	Type          string   `json:"type"`
	URL           string   `json:"url"`
	URLSet        bool     `json:"url_set"`
	Host          string   `json:"host"`
	Port          int      `json:"port"`
	DB            int      `json:"db"`
	Username      string   `json:"username"`
	PasswordSet   bool     `json:"password_set"`
	TLS           *bool    `json:"tls"`
	TLSSkipVerify *bool    `json:"tls_skip_verify"`
	TLSCA         string   `json:"tls_ca"`
	TLSCert       string   `json:"tls_cert"`
	TLSKey        string   `json:"tls_key"`
	PoolSize      int      `json:"pool_size"`
	MinIdle       int      `json:"min_idle"`
	Timeout       string   `json:"timeout"`
	Prefix        string   `json:"prefix"`
	TTL           string   `json:"ttl"`
	Cluster       bool     `json:"cluster"`
	ClusterNodes  []string `json:"cluster_nodes"`
}

func (a *App) adminCacheSettingsAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.adminBearerAPIRequest(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": cacheSettingsResponseFor(a.configSnapshot().Server.Cache), "restart_required": false}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "This method is not allowed.")
		return
	}
	var body map[string]json.RawMessage
	if err := decodeAdminJSON(w, r, 16384, &body); err != nil || body == nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A valid cache settings object is required.")
		return
	}
	for key := range body {
		if key != "cache" {
			writeAPIError(w, http.StatusBadRequest, "UNKNOWN_SETTING", "Unknown or readonly cache setting: "+key)
			return
		}
	}
	var patch map[string]json.RawMessage
	if err := json.Unmarshal(body["cache"], &patch); err != nil || patch == nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "cache must be an object.")
		return
	}
	allowed := map[string]bool{"type": true, "url": true, "host": true, "port": true, "db": true, "username": true, "password": true, "tls": true, "tls_skip_verify": true, "tls_ca": true, "tls_cert": true, "tls_key": true, "pool_size": true, "min_idle": true, "timeout": true, "prefix": true, "ttl": true, "cluster": true, "cluster_nodes": true, "clear_url": true, "clear_password": true}
	clearURL, clearPassword := false, false
	for key := range patch {
		if !allowed[key] {
			writeAPIError(w, http.StatusBadRequest, "UNKNOWN_SETTING", "Unknown or readonly cache setting: "+key)
			return
		}
		if string(patch[key]) == "null" {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Cache settings cannot be null.")
			return
		}
		if key == "clear_url" || key == "clear_password" {
			var value bool
			if err := json.Unmarshal(patch[key], &value); err != nil {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Credential clear settings must be booleans.")
				return
			}
			if key == "clear_url" {
				clearURL = value
			} else {
				clearPassword = value
			}
			delete(patch, key)
		}
	}
	if clearURL && patch["url"] != nil || clearPassword && patch["password"] != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Provide a replacement credential or a clear flag, not both.")
		return
	}
	settings := a.configSnapshot().Server.Cache
	previousSettings := settings
	values := map[string]any{
		"type": &settings.Type, "url": &settings.URL, "host": &settings.Host, "port": &settings.Port,
		"db": &settings.DB, "username": &settings.Username, "password": &settings.Password,
		"tls": &settings.TLS, "tls_skip_verify": &settings.TLSSkipVerify, "tls_ca": &settings.TLSCA,
		"tls_cert": &settings.TLSCert, "tls_key": &settings.TLSKey, "pool_size": &settings.PoolSize,
		"min_idle": &settings.MinIdle, "timeout": &settings.Timeout, "prefix": &settings.Prefix,
		"ttl": &settings.TTL, "cluster": &settings.Cluster, "cluster_nodes": &settings.ClusterNodes,
	}
	for key, raw := range patch {
		if target, ok := values[key]; ok {
			if err := json.Unmarshal(raw, target); err != nil {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Cache settings contain an invalid value.")
				return
			}
		}
	}
	if !clearURL && settings.URL == "" {
		settings.URL = previousSettings.URL
	}
	if !clearPassword && settings.Password == "" {
		settings.Password = previousSettings.Password
	}
	if clearURL {
		settings.URL = ""
	}
	if clearPassword {
		settings.Password = ""
	}
	if err := config.ValidateCacheSettings(settings); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Cache settings are invalid.")
		return
	}
	candidate := a.configSnapshot()
	candidate.Server.Cache = settings
	if err := candidate.Validate(); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Cache settings are incompatible with the active server configuration.")
		return
	}
	if a.ConfigPath == "" {
		writeAPIError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Server configuration path is unavailable.")
		return
	}
	if err := config.SaveCacheSettingsWithCredentialPolicy(a.ConfigPath, settings, clearURL, clearPassword); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "CONFIG_SAVE_FAILED", "Cache settings could not be saved.")
		return
	}
	a.updateConfig(func(current *appConfig) { current.Server.Cache = settings })
	changedKeys := sortedCacheSettingKeys(patch)
	if clearURL {
		changedKeys = append(changedKeys, "server.cache.url")
	}
	if clearPassword {
		changedKeys = append(changedKeys, "server.cache.password")
	}
	sort.Strings(changedKeys)
	a.recordAudit(r, audit.Entry{Event: "config.updated", Category: "configuration", Severity: "info", Actor: audit.Actor{Type: "admin", ID: admin.Username}, Target: map[string]any{"type": "config", "id": "server.cache"}, Details: map[string]any{"keys": changedKeys}, Result: "success"})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"settings": cacheSettingsResponseFor(settings), "restart_required": true}})
}

func cacheSettingsResponseFor(settings config.CacheConfig) cacheSettingsResponse {
	endpoint := strings.TrimSpace(settings.URL)
	if parsed, err := url.Parse(endpoint); err == nil && parsed != nil {
		parsed.User = nil
		parsed.RawQuery = ""
		parsed.ForceQuery = false
		endpoint = parsed.String()
	} else if endpoint != "" {
		endpoint = "[invalid configured URL]"
	}
	return cacheSettingsResponse{Type: settings.Type, URL: endpoint, URLSet: strings.TrimSpace(settings.URL) != "", Host: settings.Host, Port: settings.Port, DB: settings.DB, Username: settings.Username, PasswordSet: settings.Password != "", TLS: settings.TLS, TLSSkipVerify: settings.TLSSkipVerify, TLSCA: settings.TLSCA, TLSCert: settings.TLSCert, TLSKey: settings.TLSKey, PoolSize: settings.PoolSize, MinIdle: settings.MinIdle, Timeout: settings.Timeout, Prefix: settings.Prefix, TTL: settings.TTL, Cluster: settings.Cluster, ClusterNodes: append([]string(nil), settings.ClusterNodes...)}
}

func sortedCacheSettingKeys(values map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, "server.cache."+key)
	}
	sort.Strings(keys)
	return keys
}
