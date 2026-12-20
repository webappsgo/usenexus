package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

var clusterNodeIDRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var clusterHostnameRE = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)

type clusterTokenRequest struct {
	Hostname string `json:"hostname"`
	Label    string `json:"label"`
}

type clusterJoinRequest struct {
	Token       string          `json:"token"`
	Version     string          `json:"version"`
	Hostname    string          `json:"hostname"`
	ID          string          `json:"id"`
	DisplayName string          `json:"display_name"`
	PublicURL   string          `json:"public_url"`
	SystemInfo  json.RawMessage `json:"system_info"`
}

func (a *App) clusterAdminAPI(w http.ResponseWriter, r *http.Request) (store.Admin, bool) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return store.Admin{}, false
	}
	if r.Method != http.MethodGet && token.Scope == "read" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
		return store.Admin{}, false
	}
	return admin, true
}

func (a *App) clusterAPIKeyAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.clusterAdminAPI(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodPut:
		var input struct {
			Key string `json:"key"`
		}
		if err := decodeClusterJSON(w, r, &input, 2048); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The cluster API key request is invalid.")
			return
		}
		if !validClusterAPIKey(input.Key) {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "The cluster API key must be 64 to 512 printable ASCII characters without spaces.")
			return
		}
		digest := sha256.Sum256([]byte(input.Key))
		if err := a.Store.SetClusterStateString(r.Context(), "cluster.api_key_hash", hex.EncodeToString(digest[:])); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, auditEntry("cluster.api_key_set", admin.ID, "cluster", map[string]any{}))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"configured": true}})
	case http.MethodDelete:
		if err := a.Store.DeleteClusterStateString(r.Context(), "cluster.api_key_hash"); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordAudit(r, auditEntry("cluster.api_key_removed", admin.ID, "cluster", map[string]any{}))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"configured": false}})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use PUT or DELETE to manage the cluster API key.")
	}
}

func validClusterAPIKey(value string) bool {
	if len(value) < 64 || len(value) > 512 {
		return false
	}
	for _, char := range value {
		if char < '!' || char > '~' {
			return false
		}
	}
	return true
}

func (a *App) clusterAPIKeyAuthenticated(r *http.Request) bool {
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") || !validClusterAPIKey(fields[1]) || a.Store == nil {
		return false
	}
	storedHash, err := a.Store.ClusterStateString(r.Context(), "cluster.api_key_hash")
	if err != nil || storedHash == "" {
		return false
	}
	digest := sha256.Sum256([]byte(fields[1]))
	return subtle.ConstantTimeCompare([]byte(storedHash), []byte(hex.EncodeToString(digest[:]))) == 1
}

func (a *App) clusterIdentityAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET to read cluster identity.")
		return
	}
	if !a.clusterAPIKeyAuthenticated(r) {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Cluster API key authentication is required.")
		return
	}
	if a.instanceID == "" {
		writeAPIError(w, http.StatusInternalServerError, "IDENTITY_UNAVAILABLE", "The process identity is unavailable.")
		return
	}
	identity := a.clusterIdentity()
	nodes, err := a.Store.ClusterNodes(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	clusterID, err := a.Store.ClusterStateString(r.Context(), "cluster.id")
	if errors.Is(err, sql.ErrNoRows) || err == nil && clusterID == "" {
		createdID, randomErr := randomClusterID()
		if randomErr != nil {
			a.internalError(w, r, randomErr)
			return
		}
		if len(nodes) == 0 {
			hostname, _ := os.Hostname()
			if !validClusterHostname(hostname) {
				hostname = identity.ID
			}
			now := time.Now().UTC()
			node := store.ClusterNode{ID: identity.ID, DisplayName: identity.DisplayName, Hostname: hostname, PublicURL: identity.PublicURL, Version: a.version, CommitHash: a.commitID, Status: "healthy", LastHeartbeat: now, JoinedAt: now, SystemInfo: json.RawMessage(`{}`)}
			if err := a.Store.SaveClusterNode(r.Context(), node); err != nil {
				a.internalError(w, r, err)
				return
			}
			nodes = []store.ClusterNode{node}
			if err := a.Store.SetClusterStateString(r.Context(), "cluster.primary_node_id", identity.ID); err != nil {
				a.internalError(w, r, err)
				return
			}
		}
		if err := a.Store.SetClusterStateString(r.Context(), "cluster.id", createdID); err != nil {
			a.internalError(w, r, err)
			return
		}
		clusterID = createdID
	} else if err != nil {
		a.internalError(w, r, err)
		return
	}
	primaryID, err := a.Store.ClusterStateString(r.Context(), "cluster.primary_node_id")
	if errors.Is(err, sql.ErrNoRows) || err == nil && primaryID == "" {
		if len(nodes) != 0 {
			primaryID = nodes[0].ID
		}
	} else if err != nil {
		a.internalError(w, r, err)
		return
	}
	primaryURL := ""
	for _, node := range nodes {
		if node.ID == primaryID {
			primaryURL = strings.TrimRight(node.PublicURL, "/")
			break
		}
	}
	if primaryURL == "" {
		primaryURL = strings.TrimRight(identity.PublicURL, "/")
	}
	joinURL := ""
	if primaryURL != "" {
		cfg := a.configSnapshot().Server
		joinURL = primaryURL + "/api/" + cfg.APIVersion + "/server/" + cfg.AdminPath + "/nodes/join"
	}
	var clusterValue any
	if clusterID != "" {
		clusterValue = clusterID
	}
	var primaryValue any
	if primaryURL != "" {
		primaryValue = primaryURL
	}
	var joinValue any
	if joinURL != "" {
		joinValue = joinURL
	}
	role := "standalone"
	if len(nodes) != 0 {
		role = "member"
		if identity.ID == primaryID {
			role = "primary"
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"instance_id": a.instanceID, "node_id": identity.ID, "cluster_id": clusterValue, "role": role, "primary_url": primaryValue, "join_url": joinValue}})
}

func (a *App) clusterNodesAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.clusterAdminAPI(w, r); !ok {
		return
	}
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET to list cluster nodes.")
		return
	}
	nodes, err := a.Store.ClusterNodes(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	for index := range nodes {
		nodes[index].Status = clusterNodeStatus(nodes[index].LastHeartbeat, time.Now())
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"nodes": nodes}})
}

func (a *App) clusterNodeAPI(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.clusterAdminAPI(w, r); !ok {
		return
	}
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET to view a cluster node.")
		return
	}
	node, err := a.Store.ClusterNode(r.Context(), chi.URLParam(r, "node"))
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		writeAPIError(w, http.StatusRequestTimeout, "REQUEST_TIMEOUT", "The node request timed out.")
		return
	}
	if errors.Is(err, os.ErrNotExist) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Cluster node not found.")
		return
	}
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no rows") {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Cluster node not found.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	node.Status = clusterNodeStatus(node.LastHeartbeat, time.Now())
	var system map[string]any
	if err := json.Unmarshal(node.SystemInfo, &system); err != nil {
		system = map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"id": node.ID, "display_name": node.DisplayName, "public_url": node.PublicURL,
		"hostname": node.Hostname, "version": node.Version, "commit_hash": node.CommitHash,
		"status": node.Status, "last_heartbeat": node.LastHeartbeat, "joined_at": node.JoinedAt,
		"system":   map[string]any{"cpu_percent": system["cpu_percent"], "memory_used_bytes": system["memory_used_bytes"], "memory_total_bytes": system["memory_total_bytes"], "disk_used_bytes": system["disk_used_bytes"], "disk_total_bytes": system["disk_total_bytes"]},
		"database": map[string]any{"status": "unavailable", "latency_ms": nil},
		"tor":      map[string]any{"status": "unavailable", "onion_address": nil},
	}})
}

func (a *App) clusterJoinTokenAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.clusterAdminAPI(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use POST to generate a cluster join token.")
		return
	}
	if !clusterDatabaseReady(a.configSnapshot().Database.Driver) {
		writeAPIError(w, http.StatusConflict, "CLUSTER_NOT_READY", "Configure a shared remote database and cache before issuing a cluster join token.")
		return
	}
	var input clusterTokenRequest
	if err := decodeClusterJSON(w, r, &input, 4096); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The cluster token request is invalid.")
		return
	}
	input.Hostname = strings.ToLower(strings.TrimSpace(input.Hostname))
	input.Label = strings.TrimSpace(input.Label)
	if !validClusterHostname(input.Hostname) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "A valid node hostname without a port or scheme is required.")
		return
	}
	if len([]rune(input.Label)) > 80 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The token label must be at most 80 characters.")
		return
	}
	identity := a.clusterIdentity()
	if identity.ID == "" {
		identity.ID = defaultClusterNodeID()
	}
	secret, err := randomClusterSecret()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	now := time.Now().UTC()
	tokenID, err := randomClusterID()
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	secret = "node_" + secret
	digest := sha256.Sum256([]byte(secret))
	token := store.ClusterJoinToken{ID: tokenID, TokenHash: hex.EncodeToString(digest[:]), CreatedBy: identity.ID, Hostname: input.Hostname, Label: input.Label, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}
	if err := a.Store.CreateClusterJoinToken(r.Context(), token); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.recordAudit(r, auditEntry("cluster.join_token_created", admin.ID, token.ID, map[string]any{"label": input.Label, "expires_at": token.ExpiresAt}))
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"token": secret, "hostname": input.Hostname, "label": input.Label, "expires_at": token.ExpiresAt.Format(time.RFC3339)}})
}

func (a *App) clusterJoinAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use POST to join a cluster.")
		return
	}
	if !clusterDatabaseReady(a.configSnapshot().Database.Driver) {
		writeAPIError(w, http.StatusConflict, "CLUSTER_NOT_READY", "This server is not configured for shared cluster storage.")
		return
	}
	var input clusterJoinRequest
	if err := decodeClusterJSON(w, r, &input, 64<<10); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The cluster join request is invalid.")
		return
	}
	input.Token = strings.TrimSpace(input.Token)
	input.Hostname = strings.ToLower(strings.TrimSpace(input.Hostname))
	input.ID = strings.ToLower(strings.TrimSpace(input.ID))
	input.DisplayName = strings.TrimSpace(input.DisplayName)
	if !regexp.MustCompile(`^node_[a-f0-9]{32}$`).MatchString(input.Token) || !validClusterHostname(input.Hostname) {
		writeAPIError(w, http.StatusUnauthorized, "INVALID_JOIN_TOKEN", "The cluster join token or node identity is invalid.")
		return
	}
	if input.Version != a.version {
		writeAPIError(w, http.StatusConflict, "VERSION_MISMATCH", "The joining node must run the same application version.")
		return
	}
	if input.ID == "" {
		input.ID = normalizeClusterNodeID(input.Hostname)
	}
	if !clusterNodeIDRE.MatchString(input.ID) || len([]rune(input.DisplayName)) > 80 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The cluster node identity is invalid.")
		return
	}
	if input.DisplayName == "" {
		input.DisplayName = input.Hostname
	}
	if len(input.SystemInfo) == 0 {
		input.SystemInfo = json.RawMessage(`{}`)
	}
	var systemInfo map[string]any
	if !json.Valid(input.SystemInfo) || json.Unmarshal(input.SystemInfo, &systemInfo) != nil || systemInfo == nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The node system information must be a JSON object.")
		return
	}
	digest := sha256.Sum256([]byte(input.Token))
	now := time.Now().UTC()
	node := store.ClusterNode{ID: input.ID, DisplayName: input.DisplayName, Hostname: input.Hostname, IPAddress: a.clientIP(r), PublicURL: input.PublicURL, Version: input.Version, CommitHash: a.commitID, Status: "healthy", LastHeartbeat: now, JoinedAt: now, SystemInfo: input.SystemInfo}
	if err := a.Store.RegisterClusterNodeWithToken(r.Context(), hex.EncodeToString(digest[:]), node, now); err != nil {
		if strings.Contains(err.Error(), "already registered") {
			writeAPIError(w, http.StatusConflict, "DUPLICATE_NODE", "A node with this ID or hostname is already registered.")
		} else if strings.Contains(err.Error(), "cluster join token is expired") {
			writeAPIError(w, http.StatusUnauthorized, "INVALID_JOIN_TOKEN", "The cluster join token is expired, used, or unknown.")
		} else {
			a.internalError(w, r, err)
		}
		return
	}
	a.recordAudit(r, auditEntry("cluster.node_joined", "node", node.ID, map[string]any{"hostname": node.Hostname, "version": node.Version}))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"cluster": map[string]string{"id": clusterIdentifier(a.configSnapshot().Database.Driver)}, "node": map[string]any{"id": node.ID, "display_name": node.DisplayName, "status": node.Status}, "bootstrap": map[string]any{"available": false, "reason": "the configured storage backend does not expose encrypted configuration bootstrap"}}})
}

func validClusterHostname(hostname string) bool {
	return len(hostname) <= 253 && clusterHostnameRE.MatchString(hostname)
}

func (a *App) clusterNodeSettingsAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.clusterAdminAPI(w, r)
	if !ok {
		return
	}
	identity := a.clusterIdentity()
	if identity.ID == "" {
		identity.ID = defaultClusterNodeID()
	}
	if identity.DisplayName == "" {
		hostname, _ := os.Hostname()
		identity.DisplayName = hostname
	}
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": identity})
	case http.MethodPatch:
		var input struct {
			ID          *string `json:"id"`
			DisplayName *string `json:"display_name"`
			PublicURL   *string `json:"public_url"`
		}
		if err := decodeClusterJSON(w, r, &input, 8192); err != nil || input.ID == nil && input.DisplayName == nil && input.PublicURL == nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "The node settings request is invalid.")
			return
		}
		joined := false
		if _, err := a.Store.ClusterNode(r.Context(), identity.ID); err == nil {
			joined = true
		}
		if input.ID != nil {
			if joined {
				writeAPIError(w, http.StatusConflict, "NODE_ID_IMMUTABLE", "A joined node ID cannot be changed.")
				return
			}
			identity.ID = strings.ToLower(strings.TrimSpace(*input.ID))
		}
		if input.DisplayName != nil {
			identity.DisplayName = strings.TrimSpace(*input.DisplayName)
		}
		if input.PublicURL != nil {
			identity.PublicURL = strings.TrimSpace(*input.PublicURL)
		}
		if err := config.ValidateClusterIdentity(identity, joined); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
			return
		}
		if !joined && input.ID != nil {
			if _, err := a.Store.ClusterNode(r.Context(), identity.ID); err == nil {
				writeAPIError(w, http.StatusConflict, "DUPLICATE_NODE", "A node with this ID is already registered.")
				return
			}
		}
		if identity.PublicURL != "" {
			if err := validateClusterPublicURL(r.Context(), identity.PublicURL); err != nil {
				writeAPIError(w, http.StatusBadRequest, "INVALID_PUBLIC_URL", "The node URL must be a public HTTPS origin that returns a healthy server response.")
				return
			}
		}
		previous := a.clusterIdentity()
		if err := config.SaveClusterIdentity(a.ConfigPath, identity, joined); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "PERSISTENCE_FAILED", "Could not save node identity settings.")
			return
		}
		if joined {
			node, err := a.Store.ClusterNode(r.Context(), previous.ID)
			if err != nil {
				_ = config.SaveClusterIdentity(a.ConfigPath, previous, true)
				writeAPIError(w, http.StatusInternalServerError, "PERSISTENCE_FAILED", "Could not update the node registry.")
				return
			}
			node.DisplayName, node.PublicURL = identity.DisplayName, identity.PublicURL
			if err := a.Store.SaveClusterNode(r.Context(), node); err != nil {
				_ = config.SaveClusterIdentity(a.ConfigPath, previous, true)
				writeAPIError(w, http.StatusInternalServerError, "PERSISTENCE_FAILED", "Could not update the node registry.")
				return
			}
		}
		if _, err := a.reloadConfiguration(r.Context(), a.ConfigPath); err != nil {
			writeAPIError(w, http.StatusInternalServerError, "PERSISTENCE_FAILED", "Node settings were saved but the configuration could not be reloaded.")
			return
		}
		a.recordAudit(r, auditEntry("cluster.node_identity_updated", admin.ID, identity.ID, map[string]any{"display_name": identity.DisplayName, "public_url": identity.PublicURL}))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": identity})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH to manage node identity settings.")
	}
}

func (a *App) clusterNodeLeaveAPI(w http.ResponseWriter, r *http.Request) {
	admin, ok := a.clusterAdminAPI(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use POST to remove this node from the cluster.")
		return
	}
	identity := a.clusterIdentity()
	if identity.ID == "" {
		identity.ID = defaultClusterNodeID()
	}
	if _, err := a.Store.ClusterNode(r.Context(), identity.ID); err != nil {
		writeAPIError(w, http.StatusConflict, "CLUSTER_NOT_READY", "This node is not registered in a cluster.")
		return
	}
	if err := a.Store.DeleteClusterNode(r.Context(), identity.ID); err != nil {
		a.internalError(w, r, err)
		return
	}
	if err := config.SaveClusterIdentity(a.ConfigPath, config.ClusterIdentityConfig{DisplayName: identity.DisplayName}, false); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "PERSISTENCE_FAILED", "The node was removed from the registry but local identity cleanup failed.")
		return
	}
	a.recordAudit(r, auditEntry("cluster.node_removed", admin.ID, identity.ID, map[string]any{"node_id": identity.ID}))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "removed"}})
}

func clusterNodeStatus(lastHeartbeat, now time.Time) string {
	age := now.Sub(lastHeartbeat)
	if age < 90*time.Second {
		return "healthy"
	}
	if age < 5*time.Minute {
		return "degraded"
	}
	return "offline"
}

func clusterDatabaseReady(driver string) bool {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "postgres", "postgresql", "pgx", "mysql", "mariadb", "sqlserver", "mssql", "libsql":
		return true
	default:
		return false
	}
}

func (a *App) clusterIdentity() config.ClusterIdentityConfig {
	identity := a.configSnapshot().Server.Cluster
	if identity.DisplayName == "" {
		hostname, _ := os.Hostname()
		identity.DisplayName = hostname
	}
	if identity.ID == "" {
		identity.ID = defaultClusterNodeID()
	}
	return identity
}

func defaultClusterNodeID() string {
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		return randomFallbackNodeID()
	}
	return normalizeClusterNodeID(hostname)
}

func normalizeClusterNodeID(hostname string) string {
	first := strings.ToLower(strings.Split(strings.TrimSpace(hostname), ".")[0])
	first = regexp.MustCompile(`[^a-z0-9-]+`).ReplaceAllString(first, "-")
	first = strings.Trim(first, "-")
	if len(first) > 63 {
		first = strings.TrimRight(first[:63], "-")
	}
	if clusterNodeIDRE.MatchString(first) {
		return first
	}
	return randomFallbackNodeID()
}

func randomFallbackNodeID() string {
	value, err := randomClusterSecret()
	if err != nil {
		return "node-unknown"
	}
	return "node-" + value[:8]
}

func randomClusterSecret() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func randomClusterID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func clusterIdentifier(driver string) string {
	return "cluster_" + strings.ToLower(driver)
}

func decodeClusterJSON(w http.ResponseWriter, r *http.Request, target any, maxBytes int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	decoder := newRequestJSONDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain one JSON object")
	}
	return nil
}

func validateClusterPublicURL(ctx context.Context, value string) (resultErr error) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Path != "" && parsed.Path != "/" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("public URL must be an HTTPS origin")
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if net.ParseIP(host) != nil || !strings.Contains(host, ".") || host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return errors.New("public URL host must be a public DNS name")
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupNetIP(lookupCtx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return errors.New("public URL host could not be resolved")
	}
	for _, address := range addresses {
		if !clusterPublicAddress(address) {
			return errors.New("public URL resolves to a non-public address")
		}
	}
	validated := addresses[0].Unmap()
	transport := &http.Transport{DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
		dialer := net.Dialer{Timeout: 5 * time.Second}
		return dialer.DialContext(dialCtx, network, net.JoinHostPort(validated.String(), parsed.Port()))
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	target := *parsed
	target.Path = "/server/healthz"
	request, err := http.NewRequestWithContext(lookupCtx, http.MethodGet, target.String(), nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close cluster health response: %w", err))
		}
	}()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("health request returned HTTP %d", response.StatusCode)
	}
	var health struct {
		Status string `json:"status"`
		Data   struct {
			Status string `json:"status"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&health); err != nil {
		return err
	}
	if health.Status != "healthy" && health.Data.Status != "healthy" {
		return errors.New("health response is not healthy")
	}
	return nil
}

func clusterPublicAddress(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsValid() || !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsUnspecified() || address.IsMulticast() {
		return false
	}
	blocked := []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"),
	}
	for _, prefix := range blocked {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

func auditEntry(event, actorID, targetID string, details map[string]any) audit.Entry {
	return audit.Entry{Event: event, Category: "cluster", Severity: "info", Actor: audit.Actor{Type: "admin", ID: actorID}, Target: map[string]any{"type": "cluster_node", "id": targetID}, Details: details, Result: "success"}
}
