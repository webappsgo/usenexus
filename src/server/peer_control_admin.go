package server

import (
	"context"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/mail"
	"strings"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/server/peering"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type peerControlPageData struct {
	AdminPath string
	Username  string
	CSRF      string
	GuestCSRF string
	Theme     string
	Lang      string
	Dir       string
	NextTheme string
	ThemeIcon string
	Controls  []store.PeerControlMessage
	Error     string
	Status    string
}

func (a *App) adminPeerControlsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if parseLimitedForm(w, r, 1<<20) != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		if err := a.reviewPeerControl(r, admin); err != nil {
			http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/peer-controls?error="+urlQueryEscape(err.Error()), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/peer-controls?status=Control+message+reviewed", http.StatusSeeOther)
		return
	}
	data := peerControlPageData{
		AdminPath: a.configSnapshot().Server.AdminPath, Username: admin.Username,
		Theme: a.adminPreferenceTheme(r), NextTheme: nextPreferenceTheme(a.adminPreferenceTheme(r)),
		Lang: requestLanguage(r), Dir: i18n.Direction(requestLanguage(r)),
		ThemeIcon: themeIcon(a.adminPreferenceTheme(r)), GuestCSRF: ensurePreferenceCSRF(w, r),
		Error: r.URL.Query().Get("error"), Status: r.URL.Query().Get("status"),
	}
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		data.CSRF = cookie.Value
	}
	var err error
	data.Controls, err = a.Store.ListPeerControlMessages(r.Context(), "pending")
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := peerControlPageTemplate.Execute(w, data); err != nil {
		a.Logger.Error("render peer control review page", "request_id", RequestIDFromContext(r.Context()), "error", err)
	}
}

func (a *App) reviewPeerControl(r *http.Request, admin store.Admin) error {
	id := strings.TrimSpace(r.FormValue("id"))
	decision := strings.TrimSpace(r.FormValue("status"))
	message, err := a.Store.PeerControlMessageByID(r.Context(), id)
	if err != nil {
		return store.ErrPeerControlNotFound
	}
	if decision == "approved" {
		if err := a.applyPeerControl(r.Context(), message); err != nil {
			return err
		}
	}
	if err := a.Store.ReviewPeerControlMessage(r.Context(), message.ID, decision, admin.Username); err != nil {
		return err
	}
	a.recordAudit(r, audit.Entry{
		Event: "peer.control.reviewed", Category: "server", Severity: "info",
		Actor:   audit.Actor{Type: "admin", ID: admin.Username},
		Target:  map[string]any{"type": "peer_control_message", "id": message.ID},
		Details: map[string]any{"message_id": message.MessageID, "control_type": message.ControlType, "decision": decision}, Result: "success",
	})
	return nil
}

func (a *App) applyPeerControl(ctx context.Context, message store.PeerControlMessage) error {
	fields := strings.Fields(message.ControlValue)
	peer, err := a.Store.PeerByID(ctx, message.PeerID)
	if err != nil {
		return errors.New("source peer no longer exists")
	}
	switch message.ControlType {
	case "newgroup":
		if len(fields) < 1 || !validGroupName(fields[0]) || !peering.MatchWildmat(peer.Wildmat, fields[0]) {
			return errors.New("approved newgroup control has an invalid group name")
		}
		groups, err := a.Store.ListGroups(ctx)
		if err != nil {
			return err
		}
		for _, group := range groups {
			if group.Name == fields[0] {
				return nil
			}
		}
		posting := "open"
		if len(fields) > 1 && strings.EqualFold(fields[1], "moderated") {
			posting = "moderated"
		}
		return a.Store.CreateGroup(ctx, store.Group{Name: fields[0], Description: "Created from an administrator-approved peer control message.", Visibility: "public", Posting: posting, Peering: true})
	case "rmgroup":
		if len(fields) != 1 || !validGroupName(fields[0]) || !peering.MatchWildmat(peer.Wildmat, fields[0]) {
			return errors.New("approved rmgroup control has an invalid group name")
		}
		groups, err := a.Store.ListGroups(ctx)
		if err != nil {
			return err
		}
		for _, group := range groups {
			if group.Name == fields[0] {
				return a.Store.DeleteGroup(ctx, fields[0])
			}
		}
		return nil
	case "checkgroups":
		parsed, err := mail.ReadMessage(strings.NewReader(message.Article))
		if err != nil {
			return errors.New("approved checkgroups control is malformed")
		}
		body, err := io.ReadAll(io.LimitReader(parsed.Body, 1<<20))
		if err != nil {
			return err
		}
		groups, err := a.Store.ListGroups(ctx)
		if err != nil {
			return err
		}
		existing := make(map[string]struct{}, len(groups))
		for _, group := range groups {
			existing[group.Name] = struct{}{}
		}
		for _, line := range strings.Split(string(body), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 || !validGroupName(fields[0]) || !peering.MatchWildmat(peer.Wildmat, fields[0]) {
				continue
			}
			if _, ok := existing[fields[0]]; ok {
				continue
			}
			if err := a.Store.CreateGroup(ctx, store.Group{Name: fields[0], Description: strings.TrimSpace(strings.TrimPrefix(line, fields[0])), Visibility: "public", Posting: "open", Peering: true}); err != nil {
				return err
			}
			existing[fields[0]] = struct{}{}
		}
		return nil
	default:
		return errors.New("unsupported peer control message")
	}
}

var peerControlPageTemplate = template.Must(template.New("peer-control-review").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><title>Peer control review · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/admin.css"></head>
<body><a class="skip-link" href="#main-content">Skip to main content</a><a class="skip-link" href="#admin-navigation">Skip to navigation</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="Toggle administration navigation"><header class="topbar"><label for="nav-toggle" class="nav-toggle" aria-label="Toggle administration navigation">☰</label><a href="/server/{{.AdminPath}}" class="site-brand">usenexus</a><span class="status status-ok" aria-label="Signed in as {{.Username}}">{{.Username}}</span><form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Sign out</button></form></header><div class="grid"><nav id="admin-navigation" class="sidebar" aria-label="Administration"><label for="nav-toggle" class="nav-toggle" aria-label="Close administration navigation">Close</label><a class="dropdown-item" href="/server/{{.AdminPath}}">Dashboard</a><strong>Server</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/groups">Groups</a><a class="dropdown-item" href="/server/{{.AdminPath}}/users">Users</a><a class="dropdown-item" href="/server/{{.AdminPath}}/domains">Domains</a><a class="dropdown-item" href="/server/{{.AdminPath}}/scheduler">Scheduler</a><a class="dropdown-item" href="/server/{{.AdminPath}}/email">Email</a><a class="dropdown-item" href="/server/{{.AdminPath}}/backup">Backup</a><a class="dropdown-item" href="/server/{{.AdminPath}}/info">Information</a><strong>Security</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/security/ratelimit">Rate limits</a><a class="dropdown-item" href="/server/{{.AdminPath}}/network/geoip">GeoIP</a><a class="dropdown-item" href="/server/{{.AdminPath}}/logs/audit">Audit log</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peers">NNTP peers</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peer-controls">Peer control review</a></nav><main id="main-content" class="site-main"><div class="container container-lg"><header class="page-header"><h1 class="page-title">Peer control messages</h1></header><p>Signed in as {{.Username}}</p>{{if .Status}}<p role="status">{{.Status}}</p>{{end}}{{if .Error}}<p role="alert" class="error">{{.Error}}</p>{{end}}<p>Peer controls are never applied automatically. Approving a newgroup creates the group, rmgroup removes it, and checkgroups adds missing listed groups. Every action is recorded in the audit log.</p>
{{if .Controls}}{{range .Controls}}<article class="section-card"><h2>{{.ControlType}} {{.ControlValue}}</h2><p>Peer {{.PeerID}} · <code>{{.MessageID}}</code> · received {{.CreatedAt}}</p><details><summary>View control article</summary><pre>{{.Article}}</pre></details><div class="form-actions"><form method="post"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><input type="hidden" name="status" value="approved"><button type="submit">Approve</button></form><form method="post"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><input type="hidden" name="status" value="rejected"><button type="submit">Reject</button></form><form method="post"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><input type="hidden" name="status" value="ignored"><button type="submit">Ignore</button></form></div></article>{{end}}{{else}}<p>No peer control messages await review.</p>{{end}}</div></main></div><footer class="admin-footer"><div class="admin-footer-content"><span><a href="/server/{{.AdminPath}}/info">usenexus server information</a></span><span class="admin-footer-separator">·</span><span>Server administration</span></div></footer></body></html>`))
