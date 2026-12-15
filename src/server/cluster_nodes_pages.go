package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

type clusterPageData struct {
	AdminPath string
	Username  string
	Theme     string
	Lang      string
	Dir       string
	CSRF      string
	Title     string
	Notice    string
	Error     string
	Nodes     []store.ClusterNode
	Node      store.ClusterNode
	Identity  config.ClusterIdentityConfig
	Token     string
	Ready     bool
}

type clusterTokenFlash struct {
	token       string
	sessionHash string
	expiresAt   time.Time
}

var clusterPageTemplate = template.Must(template.New("cluster-page").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="dark light">
  <title>{{.Title}} · usenexus</title>
  <link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/admin.css">
</head>
<body>
  <a class="skip-link" href="#main-content">{{t .Lang "Skip to main content"}}</a><a class="skip-link" href="#admin-navigation">{{t .Lang "Skip to navigation"}}</a>
  <input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="{{t .Lang "Toggle administration navigation"}}">
  <header class="topbar"><label for="nav-toggle" class="nav-toggle" aria-label="{{t .Lang "Toggle administration navigation"}}">☰</label><a href="/server/{{.AdminPath}}" class="site-brand">usenexus</a><span class="status status-ok">{{.Username}}</span><form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">{{t .Lang "Sign out"}}</button></form></header>
  <div class="grid"><nav id="admin-navigation" class="sidebar" aria-label="{{t .Lang "Administration"}}"><label for="nav-toggle" class="nav-close" aria-label="{{t .Lang "Close administration navigation"}}">{{t .Lang "Close"}}</label><a class="dropdown-item" href="/server/{{.AdminPath}}">{{t .Lang "Dashboard"}}</a><strong>{{t .Lang "Server"}}</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/groups">{{t .Lang "Groups"}}</a><a class="dropdown-item" href="/server/{{.AdminPath}}/users">{{t .Lang "Users"}}</a><a class="dropdown-item" href="/server/{{.AdminPath}}/domains">{{t .Lang "Domains"}}</a><a class="dropdown-item" href="/server/{{.AdminPath}}/scheduler">{{t .Lang "Scheduler"}}</a><a class="dropdown-item" href="/server/{{.AdminPath}}/email">{{t .Lang "Email"}}</a><a class="dropdown-item" href="/server/{{.AdminPath}}/backup">{{t .Lang "Backup"}}</a><a class="dropdown-item" href="/server/{{.AdminPath}}/nodes">{{t .Lang "Cluster nodes"}}</a><strong>{{t .Lang "Security"}}</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/security">{{t .Lang "Security"}}</a></nav>
    <main id="main-content" class="site-main"><div class="container container-lg"><header class="page-header"><nav class="breadcrumb" aria-label="{{t .Lang "Breadcrumb"}}"><a href="/server/{{.AdminPath}}">{{t .Lang "Administration"}}</a> / <a href="/server/{{.AdminPath}}/nodes">{{t .Lang "Cluster nodes"}}</a></nav><h1 class="page-title">{{.Title}}</h1><p class="page-lead">{{t .Lang "Manage this server's cluster membership and node identity."}}</p></header>
      {{if .Notice}}<p class="alert alert-success" role="status">{{.Notice}}</p>{{end}}{{if .Error}}<p class="alert alert-error" role="alert">{{.Error}}</p>{{end}}
      {{if .Token}}<section class="section-card" aria-labelledby="join-token-heading"><h2 id="join-token-heading">{{t .Lang "One-time join token"}}</h2><p>{{t .Lang "Share this token securely. It expires in 15 minutes and is shown only once."}}</p><div class="api-token"><code>{{.Token}}</code></div></section>{{end}}
      {{if or .Nodes (eq .Title "Cluster nodes")}}<section class="section-card" aria-labelledby="cluster-nodes-heading"><h2 id="cluster-nodes-heading">{{t .Lang "Cluster nodes"}}</h2>{{if .Nodes}}<div class="table-wrapper"><table class="data-table"><caption>{{t .Lang "Registered cluster nodes"}}</caption><thead><tr><th scope="col">{{t .Lang "Node"}}</th><th scope="col">{{t .Lang "Status"}}</th><th scope="col">{{t .Lang "Version"}}</th><th scope="col">{{t .Lang "Last seen"}}</th></tr></thead><tbody>{{range .Nodes}}<tr><td><a href="/server/{{$.AdminPath}}/nodes/{{.ID}}">{{.DisplayName}}</a></td><td>{{.Status}}</td><td>{{.Version}}</td><td>{{.LastHeartbeat.Format "2006-01-02 15:04:05 UTC"}}</td></tr>{{end}}</tbody></table></div>{{else}}<p>{{t .Lang "No cluster nodes are registered."}}</p>{{end}}</section>{{end}}
      {{if eq .Title "Add a cluster node"}}<section class="section-card" aria-labelledby="add-node-heading"><h2 id="add-node-heading">{{t .Lang "Add a cluster node"}}</h2><h3>{{t .Lang "Generate a join token"}}</h3>{{if .Ready}}<form method="post" action="/server/{{.AdminPath}}/nodes/add"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="join-hostname">{{t .Lang "Joining node hostname"}}</label><input class="input" id="join-hostname" name="hostname" maxlength="253" autocomplete="off" required><label for="join-label">{{t .Lang "Token label (optional)"}}</label><input class="input" id="join-label" name="label" maxlength="80"><button class="btn btn-primary" type="submit" name="action" value="generate">{{t .Lang "Generate token"}}</button></form>{{else}}<p>{{t .Lang "Cluster joining is unavailable until shared remote database and cache support is configured."}}</p>{{end}}<h3>{{t .Lang "Join an existing cluster"}}</h3><form method="post" action="/server/{{.AdminPath}}/nodes/add/join"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="cluster-url">{{t .Lang "Existing node URL"}}</label><input class="input" id="cluster-url" name="primary_url" type="url" required><label for="join-token">{{t .Lang "Join token"}}</label><input class="input" id="join-token" name="join_token" type="password" autocomplete="off" required><button class="btn btn-secondary" type="submit" name="action" value="join">{{t .Lang "Join cluster"}}</button></form><p>{{t .Lang "Automatic configuration transfer is unavailable with the current storage backends."}}</p></section>{{end}}
      {{if eq .Title "Node identity settings"}}<section class="section-card" aria-labelledby="node-settings-heading"><h2 id="node-settings-heading">{{t .Lang "Node identity settings"}}</h2><form method="post" action="/server/{{.AdminPath}}/nodes/settings"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="node-id">{{t .Lang "Node ID"}}</label><input class="input" id="node-id" name="id" value="{{.Identity.ID}}" required pattern="[a-z0-9][a-z0-9-]{0,61}[a-z0-9]?"><label for="display-name">{{t .Lang "Display name"}}</label><input class="input" id="display-name" name="display_name" value="{{.Identity.DisplayName}}" required maxlength="80"><label for="public-url">{{t .Lang "Public HTTPS URL"}}</label><input class="input" id="public-url" name="public_url" type="url" value="{{.Identity.PublicURL}}"><button class="btn btn-primary" type="submit">{{t .Lang "Save settings"}}</button></form></section>{{end}}
      {{if eq .Title "Remove this node"}}<section class="section-card" aria-labelledby="remove-node-heading"><h2 id="remove-node-heading">{{t .Lang "Remove this node"}}</h2><p>{{t .Lang "This removes this server from the cluster registry."}}</p><form method="post" action="/server/{{.AdminPath}}/nodes/remove"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label><input type="checkbox" name="confirm" value="yes" required> {{t .Lang "Remove this node from the cluster"}}</label><button class="btn btn-danger" type="submit">{{t .Lang "Remove from cluster"}}</button></form></section>{{end}}
      {{if .Node.ID}}<section class="section-card" aria-labelledby="node-details-heading"><h2 id="node-details-heading">{{t .Lang "Node details"}}</h2><dl class="info-list"><dt>{{t .Lang "ID"}}</dt><dd>{{.Node.ID}}</dd><dt>{{t .Lang "Hostname"}}</dt><dd>{{.Node.Hostname}}</dd><dt>{{t .Lang "Public URL"}}</dt><dd>{{.Node.PublicURL}}</dd><dt>{{t .Lang "Status"}}</dt><dd>{{.Node.Status}}</dd><dt>{{t .Lang "Version"}}</dt><dd>{{.Node.Version}}</dd><dt>{{t .Lang "Last heartbeat"}}</dt><dd>{{.Node.LastHeartbeat.Format "2006-01-02 15:04:05 UTC"}}</dd></dl></section>{{end}}
      <nav aria-label="{{t .Lang "Cluster node actions"}}"><a href="/server/{{.AdminPath}}/nodes/add">{{t .Lang "Add node"}}</a> · <a href="/server/{{.AdminPath}}/nodes/settings">{{t .Lang "Node settings"}}</a> · <a href="/server/{{.AdminPath}}/nodes/remove">{{t .Lang "Remove this node"}}</a></nav>
    </div></main></div>
  <footer class="admin-footer"><div class="admin-footer-content"><span><a href="/server/{{.AdminPath}}/info">{{t .Lang "usenexus server information"}}</a></span><span class="admin-footer-separator">·</span><span>{{t .Lang "Server administration"}}</span></div></footer>
</body>
</html>`))

func (a *App) prepareClusterPage(w http.ResponseWriter, r *http.Request, data *clusterPageData) bool {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return false
	}
	if r.Method == http.MethodPost {
		if parseLimitedForm(w, r, 16384) != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
			return false
		}
	}
	data.AdminPath = a.configSnapshot().Server.AdminPath
	data.Username = admin.Username
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil {
		data.CSRF = cookie.Value
	}
	return true
}

func (a *App) renderClusterPage(w http.ResponseWriter, r *http.Request, data clusterPageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	data.Theme = a.adminPreferenceTheme(r)
	data.Lang = requestLanguage(r)
	data.Dir = i18n.Direction(data.Lang)
	if err := clusterPageTemplate.Execute(w, data); err != nil {
		a.internalError(w, r, err)
	}
}

func (a *App) clusterNodesPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data := clusterPageData{Title: "Cluster nodes"}
	if !a.prepareClusterPage(w, r, &data) {
		return
	}
	nodes, err := a.Store.ClusterNodes(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	now := time.Now()
	for index := range nodes {
		nodes[index].Status = clusterNodeStatus(nodes[index].LastHeartbeat, now)
	}
	data.Nodes = nodes
	a.renderClusterPage(w, r, data)
}

func (a *App) clusterNodePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data := clusterPageData{Title: "Node details"}
	if !a.prepareClusterPage(w, r, &data) {
		return
	}
	node, err := a.Store.ClusterNode(r.Context(), chi.URLParam(r, "node"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	node.Status = clusterNodeStatus(node.LastHeartbeat, time.Now())
	data.Title, data.Node = node.DisplayName, node
	a.renderClusterPage(w, r, data)
}

func (a *App) clusterAddNodePage(w http.ResponseWriter, r *http.Request) {
	data := clusterPageData{Title: "Add a cluster node", Ready: clusterDatabaseReady(a.configSnapshot().Database.Driver)}
	if !a.prepareClusterPage(w, r, &data) {
		return
	}
	session, _, _ := a.currentAdmin(r)
	if r.Method == http.MethodGet {
		data.Token = a.consumeClusterTokenFlash(w, r, session.TokenHash)
	}
	if r.Method == http.MethodPost {
		if r.FormValue("action") == "join" {
			data.Error = "Automatic configuration transfer is unavailable with the configured storage backends."
			a.renderClusterPage(w, r, data)
			return
		}
		if !data.Ready {
			data.Error = "Configure shared remote database and cache support before generating a token."
			a.renderClusterPage(w, r, data)
			return
		}
		hostname := strings.ToLower(strings.TrimSpace(r.FormValue("hostname")))
		if !validClusterHostname(hostname) {
			data.Error = "Enter a valid RFC 1123 hostname without a port or scheme."
			a.renderClusterPage(w, r, data)
			return
		}
		secret, err := randomClusterSecret()
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		id, err := randomClusterID()
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		identity := a.clusterIdentity()
		digest := sha256.Sum256([]byte("node_" + secret))
		now := time.Now().UTC()
		label := strings.TrimSpace(r.FormValue("label"))
		if len([]rune(label)) > 80 {
			data.Error = "The token label must be at most 80 characters."
			a.renderClusterPage(w, r, data)
			return
		}
		if err := a.Store.CreateClusterJoinToken(r.Context(), store.ClusterJoinToken{ID: id, TokenHash: hex.EncodeToString(digest[:]), CreatedBy: identity.ID, Hostname: hostname, Label: label, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}); err != nil {
			a.internalError(w, r, err)
			return
		}
		token := "node_" + secret
		if err := a.issueClusterTokenFlash(w, r, session.TokenHash, token); err != nil {
			a.internalError(w, r, err)
			return
		}
		http.Redirect(w, r, "/server/"+data.AdminPath+"/nodes/add", http.StatusSeeOther)
		return
	}
	a.renderClusterPage(w, r, data)
}

func (a *App) issueClusterTokenFlash(w http.ResponseWriter, r *http.Request, sessionHash, token string) error {
	if sessionHash == "" || token == "" {
		return errors.New("cluster token delivery requires an authenticated session and token")
	}
	nonce, err := randomClusterSecret()
	if err != nil {
		return err
	}
	now := time.Now()
	a.clusterTokenFlashMu.Lock()
	if a.clusterTokenFlashes == nil {
		a.clusterTokenFlashes = make(map[string]clusterTokenFlash)
	}
	for key, flash := range a.clusterTokenFlashes {
		if !flash.expiresAt.After(now) {
			delete(a.clusterTokenFlashes, key)
		}
	}
	if len(a.clusterTokenFlashes) >= 512 {
		a.clusterTokenFlashMu.Unlock()
		return errors.New("cluster token delivery is busy; try again")
	}
	a.clusterTokenFlashes[nonce] = clusterTokenFlash{token: token, sessionHash: sessionHash, expiresAt: now.Add(time.Minute)}
	a.clusterTokenFlashMu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "cluster_token_view", Value: nonce, Path: "/server/" + a.configSnapshot().Server.AdminPath + "/nodes/add", MaxAge: 60, HttpOnly: true, Secure: securePreferenceRequest(a, r), SameSite: http.SameSiteStrictMode})
	return nil
}

func (a *App) consumeClusterTokenFlash(w http.ResponseWriter, r *http.Request, sessionHash string) string {
	cookie, err := r.Cookie("cluster_token_view")
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: "cluster_token_view", Value: "", Path: "/server/" + a.configSnapshot().Server.AdminPath + "/nodes/add", MaxAge: -1, HttpOnly: true, Secure: securePreferenceRequest(a, r), SameSite: http.SameSiteStrictMode})
	now := time.Now()
	a.clusterTokenFlashMu.Lock()
	defer a.clusterTokenFlashMu.Unlock()
	flash, ok := a.clusterTokenFlashes[cookie.Value]
	delete(a.clusterTokenFlashes, cookie.Value)
	if !ok || !flash.expiresAt.After(now) || flash.sessionHash != sessionHash {
		return ""
	}
	return flash.token
}

func (a *App) clusterNodeSettingsPage(w http.ResponseWriter, r *http.Request) {
	identity := a.clusterIdentity()
	data := clusterPageData{Title: "Node identity settings", Identity: identity}
	if !a.prepareClusterPage(w, r, &data) {
		return
	}
	if r.Method == http.MethodPost {
		joined := false
		if _, err := a.Store.ClusterNode(r.Context(), identity.ID); err == nil {
			joined = true
		}
		updated := config.ClusterIdentityConfig{ID: strings.ToLower(strings.TrimSpace(r.FormValue("id"))), DisplayName: strings.TrimSpace(r.FormValue("display_name")), PublicURL: strings.TrimSpace(r.FormValue("public_url"))}
		if joined && updated.ID != identity.ID {
			data.Error = "A node ID cannot change after joining a cluster."
		} else if err := config.ValidateClusterIdentity(updated, joined); err != nil {
			data.Error = err.Error()
		} else if updated.PublicURL != "" && validateClusterPublicURL(r.Context(), updated.PublicURL) != nil {
			data.Error = "The URL must be a public HTTPS origin that returns a healthy server response."
		} else if err := config.SaveClusterIdentity(a.ConfigPath, updated, joined); err != nil {
			data.Error = "Node settings could not be saved."
		} else if joined {
			node, err := a.Store.ClusterNode(r.Context(), identity.ID)
			if err == nil {
				node.DisplayName, node.PublicURL = updated.DisplayName, updated.PublicURL
				err = a.Store.SaveClusterNode(r.Context(), node)
			}
			if err != nil {
				data.Error = "Node settings were saved but the registry could not be updated."
			} else {
				data.Notice = "Node identity settings saved."
			}
		} else {
			data.Notice = "Node identity settings saved."
		}
		if data.Error == "" {
			if _, err := a.reloadConfiguration(r.Context(), a.ConfigPath); err != nil {
				data.Error = "Settings were saved but configuration reload failed."
			}
			data.Identity = updated
		} else {
			data.Identity = identity
		}
	}
	a.renderClusterPage(w, r, data)
}

func (a *App) clusterRemoveNodePage(w http.ResponseWriter, r *http.Request) {
	data := clusterPageData{Title: "Remove this node"}
	if !a.prepareClusterPage(w, r, &data) {
		return
	}
	if r.Method == http.MethodPost && r.FormValue("confirm") == "yes" {
		identity := a.clusterIdentity()
		if err := a.Store.DeleteClusterNode(r.Context(), identity.ID); err != nil {
			data.Error = "This node could not be removed from the cluster."
		} else if err := config.SaveClusterIdentity(a.ConfigPath, config.ClusterIdentityConfig{DisplayName: identity.DisplayName}, false); err != nil {
			data.Error = "The node was removed, but local identity cleanup failed."
		} else {
			data.Notice = "This node was removed from the cluster registry."
		}
	}
	a.renderClusterPage(w, r, data)
}
