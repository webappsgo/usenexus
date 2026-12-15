package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type peerAdminPageData struct {
	AdminPath string
	Username  string
	CSRF      string
	GuestCSRF string
	Theme     string
	Lang      string
	Dir       string
	NextTheme string
	ThemeIcon string
	Peers     []store.Peer
	Error     string
	Status    string
}

func (a *App) adminPeersPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	data := peerAdminPageData{
		AdminPath: a.configSnapshot().Server.AdminPath, Username: admin.Username,
		Theme: a.adminPreferenceTheme(r), NextTheme: nextPreferenceTheme(a.adminPreferenceTheme(r)),
		Lang: requestLanguage(r), Dir: i18n.Direction(requestLanguage(r)),
		ThemeIcon: themeIcon(a.adminPreferenceTheme(r)), GuestCSRF: ensurePreferenceCSRF(w, r),
		Error: r.URL.Query().Get("error"), Status: r.URL.Query().Get("status"),
	}
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		data.CSRF = cookie.Value
	}
	if r.Method == http.MethodPost {
		if parseLimitedForm(w, r, 16384) != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		if err := a.applyPeerPageAction(r.Context(), r, admin); err != nil {
			http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/peers?error="+urlQueryEscape(peerAdminError(err)), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/peers?status=Peer+settings+saved", http.StatusSeeOther)
		return
	}
	peers, err := a.Store.ListPeers(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	data.Peers = peers
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := peerAdminTemplate.Execute(w, data); err != nil {
		a.Logger.Error("render peer administration page", "request_id", RequestIDFromContext(r.Context()), "error", err)
	}
}

func (a *App) applyPeerPageAction(ctx context.Context, r *http.Request, admin store.Admin) error {
	switch r.FormValue("action") {
	case "create":
		input, err := peerFormInput(r)
		if err != nil {
			return err
		}
		peer, err := a.createPeer(ctx, input)
		if err != nil {
			return err
		}
		a.auditPeer(r, admin, "peer.created", peer.ID, "success", nil)
	case "update":
		id := chi.URLParam(r, "peer")
		if id == "" {
			id = strings.TrimSpace(r.FormValue("id"))
		}
		current, err := a.Store.PeerByID(ctx, id)
		if err != nil {
			return err
		}
		input, err := peerFormInput(r)
		if err != nil {
			return err
		}
		input.ID = current.ID
		updated, err := a.updatePeer(ctx, current, input)
		if err != nil {
			return err
		}
		a.auditPeer(r, admin, "peer.updated", updated.ID, "success", nil)
	case "delete":
		id := strings.TrimSpace(r.FormValue("id"))
		if err := a.Store.DeletePeer(ctx, id); err != nil {
			return err
		}
		a.auditPeer(r, admin, "peer.deleted", id, "success", nil)
	case "test":
		id := strings.TrimSpace(r.FormValue("id"))
		peer, err := a.Store.PeerByID(ctx, id)
		if err != nil {
			return err
		}
		if err := a.testPeerConnection(ctx, peer); err != nil {
			a.auditPeer(r, admin, "peer.tested", id, "failure", map[string]any{"reason": "connection failed"})
			return errors.New("peer connectivity test failed")
		}
		a.auditPeer(r, admin, "peer.tested", id, "success", nil)
	default:
		return errors.New("choose a peer action")
	}
	return nil
}

func peerFormInput(r *http.Request) (peerAPIInput, error) {
	port, err := strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
	if err != nil {
		return peerAPIInput{}, errors.New("peer port must be a number")
	}
	hostname, direction := strings.TrimSpace(r.FormValue("hostname")), strings.TrimSpace(r.FormValue("direction"))
	authUser, wildmat := strings.TrimSpace(r.FormValue("auth_user")), strings.TrimSpace(r.FormValue("wildmat"))
	tlsEnabled, enabled := r.FormValue("tls") == "1", r.FormValue("enabled") == "1"
	var password *string
	if value := r.FormValue("password"); value != "" {
		password = &value
	}
	return peerAPIInput{
		Hostname: &hostname, Port: &port,
		TLS: &tlsEnabled, Direction: &direction,
		AuthUser: &authUser, Password: password,
		Wildmat: &wildmat, Enabled: &enabled,
		ClearPassword: r.FormValue("clear_password") == "1",
	}, nil
}

type peerAPIInput struct {
	ID            string  `json:"-"`
	Hostname      *string `json:"hostname"`
	Port          *int    `json:"port"`
	TLS           *bool   `json:"tls"`
	Direction     *string `json:"direction"`
	AuthUser      *string `json:"auth_user"`
	Password      *string `json:"password"`
	Wildmat       *string `json:"wildmat"`
	Enabled       *bool   `json:"enabled"`
	ClearPassword bool    `json:"clear_password,omitempty"`
}

func (a *App) createPeer(ctx context.Context, input peerAPIInput) (store.Peer, error) {
	peer, err := mergePeerInput(store.Peer{}, input, false)
	if err != nil {
		return store.Peer{}, err
	}
	if (peer.AuthUser == "") != (input.Password == nil || *input.Password == "") {
		return store.Peer{}, errors.New("peer username and password must be configured together")
	}
	if peer.AuthUser != "" && !peer.TLS {
		return store.Peer{}, errors.New("peer authentication requires TLS")
	}
	if input.Password != nil && *input.Password != "" {
		if len(a.installationKey) != 32 {
			return store.Peer{}, errors.New("peer credential encryption is unavailable")
		}
		peer.CredentialCiphertext, err = service.EncryptSecret(a.installationKey, []byte(*input.Password))
		if err != nil {
			return store.Peer{}, fmt.Errorf("encrypt peer credential: %w", err)
		}
	}
	return a.Store.CreatePeer(ctx, peer)
}

func (a *App) updatePeer(ctx context.Context, current store.Peer, input peerAPIInput) (store.Peer, error) {
	peer, err := mergePeerInput(current, input, true)
	if err != nil {
		return store.Peer{}, err
	}
	if input.AuthUser != nil && *input.AuthUser == "" && !input.ClearPassword && input.Password == nil && len(peer.CredentialCiphertext) > 0 {
		return store.Peer{}, errors.New("clear the stored peer password when removing its username")
	}
	if peer.AuthUser != "" && !peer.TLS {
		return store.Peer{}, errors.New("peer authentication requires TLS")
	}
	if input.ClearPassword {
		peer.CredentialCiphertext = []byte{}
	} else if input.Password != nil {
		if *input.Password == "" {
			peer.CredentialCiphertext = nil
		} else {
			if len(a.installationKey) != 32 {
				return store.Peer{}, errors.New("peer credential encryption is unavailable")
			}
			peer.CredentialCiphertext, err = service.EncryptSecret(a.installationKey, []byte(*input.Password))
			if err != nil {
				return store.Peer{}, fmt.Errorf("encrypt peer credential: %w", err)
			}
		}
	}
	if peer.AuthUser != "" && len(peer.CredentialCiphertext) == 0 {
		return store.Peer{}, errors.New("peer username and password must be configured together")
	}
	return a.Store.UpdatePeer(ctx, peer)
}

func mergePeerInput(current store.Peer, input peerAPIInput, partial bool) (store.Peer, error) {
	peer := current
	if input.Hostname != nil {
		peer.Hostname = *input.Hostname
	} else if !partial {
		return store.Peer{}, errors.New("hostname is required")
	}
	if input.Port != nil {
		peer.Port = *input.Port
	} else if !partial {
		return store.Peer{}, errors.New("port is required")
	}
	if input.TLS != nil {
		peer.TLS = *input.TLS
	} else if !partial {
		peer.TLS = true
	}
	if input.Direction != nil {
		peer.Direction = *input.Direction
	} else if !partial {
		peer.Direction = "both"
	}
	if input.AuthUser != nil {
		peer.AuthUser = *input.AuthUser
	} else if !partial {
		peer.AuthUser = ""
	}
	if input.Wildmat != nil {
		peer.Wildmat = *input.Wildmat
	} else if !partial {
		peer.Wildmat = "*"
	}
	if input.Enabled != nil {
		peer.Enabled = *input.Enabled
	} else if !partial {
		peer.Enabled = true
	}
	return peer, nil
}

func (a *App) adminPeersAPI(w http.ResponseWriter, r *http.Request) {
	token, ok := a.authenticatePeerAdminAPI(w, r)
	if !ok {
		return
	}
	peerID := chi.URLParam(r, "peer")
	isTest := strings.HasSuffix(r.URL.Path, "/test") && r.Method == http.MethodPost
	if r.Method != http.MethodGet && token.Scope == "read" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
		return
	}
	if err := a.Store.TouchAdminAPIToken(r.Context(), token.TokenHash, time.Now()); err != nil {
		a.internalError(w, r, err)
		return
	}
	admin, err := a.Store.AdminByID(r.Context(), token.AdminID)
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, "TOKEN_INVALID", "Administrator authentication is required.")
		return
	}
	if isTest {
		a.testPeerAPI(w, r, peerID, admin)
		return
	}
	if peerID == "" {
		a.adminPeersCollectionAPI(w, r, admin)
		return
	}
	a.adminPeerItemAPI(w, r, peerID, admin)
}

func (a *App) authenticatePeerAdminAPI(w http.ResponseWriter, r *http.Request) (store.AdminAPIToken, bool) {
	if a.Store == nil {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return store.AdminAPIToken{}, false
	}
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") || !strings.HasPrefix(fields[1], "adm_") {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return store.AdminAPIToken{}, false
	}
	token, err := a.Store.AdminAPITokenByHash(r.Context(), service.HashToken(fields[1]), time.Now())
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, "TOKEN_INVALID", "Administrator authentication is required.")
		return store.AdminAPIToken{}, false
	}
	return token, true
}

func (a *App) adminPeersCollectionAPI(w http.ResponseWriter, r *http.Request, admin store.Admin) {
	switch r.Method {
	case http.MethodGet:
		peers, err := a.Store.ListPeers(r.Context())
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		limit, offset, err := peerPagination(r)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid pagination values.")
			return
		}
		count := len(peers)
		if offset > count {
			offset = count
		}
		end := offset + limit
		if end > count {
			end = count
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": peers[offset:end], "count": count, "limit": limit, "offset": offset})
	case http.MethodPost:
		var input peerAPIInput
		if err := decodeEmailAdminRequest(w, r, &input); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid peer request.")
			return
		}
		peer, err := a.createPeer(r.Context(), input)
		if err != nil {
			writePeerAPIError(w, err)
			return
		}
		a.auditPeer(r, admin, "peer.created", peer.ID, "success", nil)
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": peer})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func (a *App) adminPeerItemAPI(w http.ResponseWriter, r *http.Request, id string, admin store.Admin) {
	switch r.Method {
	case http.MethodGet:
		peer, err := a.Store.PeerByID(r.Context(), id)
		if errors.Is(err, store.ErrPeerNotFound) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": peer, "status": "unknown"})
	case http.MethodPatch:
		current, err := a.Store.PeerByID(r.Context(), id)
		if errors.Is(err, store.ErrPeerNotFound) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		var input peerAPIInput
		if err := decodeEmailAdminRequest(w, r, &input); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid peer request.")
			return
		}
		updated, err := a.updatePeer(r.Context(), current, input)
		if err != nil {
			writePeerAPIError(w, err)
			return
		}
		a.auditPeer(r, admin, "peer.updated", updated.ID, "success", nil)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": updated})
	case http.MethodDelete:
		if err := a.Store.DeletePeer(r.Context(), id); err != nil {
			if errors.Is(err, store.ErrPeerNotFound) {
				http.NotFound(w, r)
				return
			}
			a.internalError(w, r, err)
			return
		}
		a.auditPeer(r, admin, "peer.deleted", id, "success", nil)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "deleted"}})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func peerPagination(r *http.Request) (int, int, error) {
	limit, offset := 50, 0
	var err error
	if value := r.URL.Query().Get("limit"); value != "" {
		limit, err = strconv.Atoi(value)
		if err != nil || limit < 1 || limit > 200 {
			return 0, 0, errors.New("invalid limit")
		}
	}
	if value := r.URL.Query().Get("offset"); value != "" {
		offset, err = strconv.Atoi(value)
		if err != nil || offset < 0 {
			return 0, 0, errors.New("invalid offset")
		}
	}
	return limit, offset, nil
}

func (a *App) testPeerAPI(w http.ResponseWriter, r *http.Request, id string, admin store.Admin) {
	peer, err := a.Store.PeerByID(r.Context(), id)
	if errors.Is(err, store.ErrPeerNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if err := a.testPeerConnection(r.Context(), peer); err != nil {
		a.auditPeer(r, admin, "peer.tested", id, "failure", map[string]any{"reason": "connection failed"})
		writeAPIError(w, http.StatusUnprocessableEntity, "PEER_TEST_FAILED", "Peer connectivity test failed.")
		return
	}
	a.auditPeer(r, admin, "peer.tested", id, "success", nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "connected"}})
}

func (a *App) testPeerConnection(parent context.Context, peer store.Peer) (resultErr error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	address := net.JoinHostPort(peer.Hostname, strconv.Itoa(peer.Port))
	connection, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	defer func() {
		if err := connection.Close(); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("close peer test connection: %w", err))
		}
	}()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	if peer.TLS {
		tlsConnection := tls.Client(connection, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: peer.Hostname})
		if err := tlsConnection.HandshakeContext(ctx); err != nil {
			return err
		}
		connection = tlsConnection
	}
	reader := bufio.NewReaderSize(connection, 4096)
	code, err := readPeerResponse(reader)
	if err != nil || code != 200 && code != 201 {
		return errors.New("peer did not send a valid NNTP greeting")
	}
	if peer.AuthUser != "" {
		if !peer.TLS {
			return errors.New("peer authentication requires TLS")
		}
		if len(a.installationKey) != 32 {
			return errors.New("peer credential decryption is unavailable")
		}
		password, err := service.DecryptSecret(a.installationKey, peer.CredentialCiphertext)
		if err != nil || strings.ContainsAny(string(password), "\r\n") {
			return errors.New("peer credential is invalid")
		}
		defer func() {
			for i := range password {
				password[i] = 0
			}
		}()
		if _, err := fmt.Fprintf(connection, "AUTHINFO USER %s\r\n", peer.AuthUser); err != nil {
			return err
		}
		code, err = readPeerResponse(reader)
		if err != nil || code != 381 {
			return errors.New("peer authentication was rejected")
		}
		if _, err := fmt.Fprintf(connection, "AUTHINFO PASS %s\r\n", password); err != nil {
			return err
		}
		code, err = readPeerResponse(reader)
		if err != nil || code != 281 {
			return errors.New("peer authentication was rejected")
		}
	}
	if _, err := fmt.Fprint(connection, "CAPABILITIES\r\n"); err != nil {
		return err
	}
	code, err = readPeerResponse(reader)
	if err != nil || code != 101 {
		return errors.New("peer did not accept NNTP capabilities")
	}
	return nil
}

func readPeerResponse(reader *bufio.Reader) (int, error) {
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return 0, err
	}
	if len(line) > 4096 {
		return 0, errors.New("NNTP response is too long")
	}
	fields := strings.Fields(string(line))
	if len(fields) == 0 || len(fields[0]) != 3 {
		return 0, errors.New("invalid NNTP response")
	}
	return strconv.Atoi(fields[0])
}

func (a *App) auditPeer(r *http.Request, admin store.Admin, event, id, result string, details map[string]any) {
	actorType, actorID := "admin_token", "api"
	if admin.ID != "" {
		actorType, actorID = "admin", admin.Username
	}
	a.recordAudit(r, audit.Entry{
		Event: event, Category: "server", Severity: "info", Actor: audit.Actor{Type: actorType, ID: actorID},
		Target: map[string]any{"type": "peer", "id": id}, Details: details, Result: result,
	})
}

func writePeerAPIError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrPeerNotFound):
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Peer not found.")
	case strings.Contains(err.Error(), "peer ") || strings.Contains(err.Error(), "wildmat") || strings.Contains(err.Error(), "hostname") || strings.Contains(err.Error(), "direction"):
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", err.Error())
	default:
		writeAPIError(w, http.StatusConflict, "PEER_SAVE_FAILED", "Peer settings could not be saved.")
	}
}

func peerAdminError(err error) string {
	if errors.Is(err, store.ErrPeerNotFound) {
		return "Peer not found."
	}
	return err.Error()
}

var peerAdminTemplate = template.Must(template.New("peer-admin").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><title>NNTP peers · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/admin.css"></head>
<body><a class="skip-link" href="#main-content">Skip to main content</a><a class="skip-link" href="#admin-navigation">Skip to navigation</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="Toggle administration navigation"><header class="topbar"><label for="nav-toggle" class="nav-toggle" aria-label="Toggle administration navigation">☰</label><a href="/server/{{.AdminPath}}" class="site-brand">usenexus</a><span class="status status-ok" aria-label="Signed in as {{.Username}}">{{.Username}}</span><form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Sign out</button></form></header><div class="grid"><nav id="admin-navigation" class="sidebar" aria-label="Administration"><label for="nav-toggle" class="nav-toggle" aria-label="Close administration navigation">Close</label><a class="dropdown-item" href="/server/{{.AdminPath}}">Dashboard</a><strong>Server</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/groups">Groups</a><a class="dropdown-item" href="/server/{{.AdminPath}}/users">Users</a><a class="dropdown-item" href="/server/{{.AdminPath}}/domains">Domains</a><a class="dropdown-item" href="/server/{{.AdminPath}}/scheduler">Scheduler</a><a class="dropdown-item" href="/server/{{.AdminPath}}/email">Email</a><a class="dropdown-item" href="/server/{{.AdminPath}}/backup">Backup</a><a class="dropdown-item" href="/server/{{.AdminPath}}/info">Information</a><strong>Security</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/security/ratelimit">Rate limits</a><a class="dropdown-item" href="/server/{{.AdminPath}}/network/geoip">GeoIP</a><a class="dropdown-item" href="/server/{{.AdminPath}}/logs/audit">Audit log</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peers">NNTP peers</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peer-controls">Peer control review</a></nav><main id="main-content" class="site-main"><div class="container container-lg"><header class="page-header"><h1 class="page-title">NNTP peers</h1></header><p>Signed in as {{.Username}}</p>{{if .Status}}<p role="status">{{.Status}}</p>{{end}}{{if .Error}}<p role="alert" class="error">{{.Error}}</p>{{end}}
<section class="section-card"><h2>Add peer</h2><form method="post"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="create"><label for="new-hostname">Hostname</label><input id="new-hostname" name="hostname" type="text" required maxlength="253"><label for="new-port">Port</label><input id="new-port" name="port" type="number" min="1" max="65535" value="563" required><label><input name="tls" type="checkbox" value="1" checked> Use TLS</label><label for="new-direction">Feed direction</label><select id="new-direction" name="direction"><option value="both">Both</option><option value="in">Inbound</option><option value="out">Outbound</option></select><label for="new-user">NNTP username (optional)</label><input id="new-user" name="auth_user" type="text" maxlength="255"><label for="new-password">NNTP password (optional; encrypted at rest)</label><input id="new-password" name="password" type="password" autocomplete="new-password" maxlength="4096"><label for="new-wildmat">Group filter</label><input id="new-wildmat" name="wildmat" value="*" maxlength="2048" required><label><input name="enabled" type="checkbox" value="1" checked> Enable peer</label><button type="submit">Add peer</button></form></section>
<section class="section-card"><h2>Configured peers</h2>{{if .Peers}}<div class="table-wrapper"><table class="data-table"><thead><tr><th scope="col">Peer</th><th scope="col">Direction</th><th scope="col">Groups</th><th scope="col">Security</th><th scope="col">State</th><th scope="col">Actions</th></tr></thead><tbody>{{range .Peers}}
<tr><th scope="row">{{.Hostname}}:{{.Port}}</th><td>{{.Direction}}</td><td><code>{{.Wildmat}}</code></td><td>{{if .TLS}}TLS{{else}}Plaintext{{end}}{{if .HasCredentials}} · Authenticated{{end}}</td><td>{{if .Enabled}}Enabled{{else}}Disabled{{end}}</td><td>
<details><summary>Edit settings</summary><form method="post"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="action" value="update"><input type="hidden" name="id" value="{{.ID}}"><label for="host-{{.ID}}">Hostname</label><input id="host-{{.ID}}" name="hostname" value="{{.Hostname}}" maxlength="253" required><label for="port-{{.ID}}">Port</label><input id="port-{{.ID}}" name="port" type="number" min="1" max="65535" value="{{.Port}}" required><label><input name="tls" type="checkbox" value="1" {{if .TLS}}checked{{end}}> Use TLS</label><label for="direction-{{.ID}}">Feed direction</label><select id="direction-{{.ID}}" name="direction"><option value="both" {{if eq .Direction "both"}}selected{{end}}>Both</option><option value="in" {{if eq .Direction "in"}}selected{{end}}>Inbound</option><option value="out" {{if eq .Direction "out"}}selected{{end}}>Outbound</option></select><label for="user-{{.ID}}">NNTP username</label><input id="user-{{.ID}}" name="auth_user" value="{{.AuthUser}}" maxlength="255"><label for="password-{{.ID}}">New NNTP password (leave blank to keep saved password)</label><input id="password-{{.ID}}" name="password" type="password" autocomplete="new-password" maxlength="4096"><label><input name="clear_password" type="checkbox" value="1"> Clear saved password</label><label for="wildmat-{{.ID}}">Group filter</label><input id="wildmat-{{.ID}}" name="wildmat" value="{{.Wildmat}}" maxlength="2048" required><label><input name="enabled" type="checkbox" value="1" {{if .Enabled}}checked{{end}}> Enable peer</label><button type="submit">Save peer</button></form></details>
<form method="post"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><input type="hidden" name="action" value="test"><button type="submit">Test connection</button></form><form method="post"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><input type="hidden" name="action" value="delete"><button type="submit">Remove peer</button></form></td></tr>{{end}}</tbody></table></div>{{else}}<p>No peers are configured.</p>{{end}}</section></div></main></div><footer class="admin-footer"><div class="admin-footer-content"><span><a href="/server/{{.AdminPath}}/info">usenexus server information</a></span><span class="admin-footer-separator">·</span><span>Server administration</span></div></footer></body></html>`))

func urlQueryEscape(value string) string { return url.QueryEscape(value) }
