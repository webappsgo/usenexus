package server

import (
	"database/sql"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/server/store"
)

type moderationPageData struct {
	AdminPath       string
	Theme           string
	Lang            string
	Dir             string
	NextTheme       string
	ThemeIcon       string
	CSRF            string
	GuestCSRF       string
	Username        string
	Group           store.Group
	Items           []store.ModerationItem
	Requests        []store.SubscriptionRequest
	RequestOffset   int
	HasMoreRequests bool
	Error           string
	Status          string
}

func (a *App) groupModerationPage(w http.ResponseWriter, r *http.Request) {
	group, err := a.Store.GroupByName(r.Context(), chi.URLParam(r, "group"))
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	adminSession, admin, isAdmin := a.currentAdmin(r)
	_, user, isUser := a.currentUser(r)
	if !isAdmin && !isUser {
		http.Redirect(w, r, "/server/auth/login?return="+urlQueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return
	}
	if isUser {
		moderator, checkErr := a.Store.IsGroupModerator(r.Context(), user.ID, group.ID)
		if checkErr != nil {
			a.internalError(w, r, checkErr)
			return
		}
		if !moderator && !isAdmin {
			http.NotFound(w, r)
			return
		}
	}
	if r.Method == http.MethodPost {
		validCSRF := isAdmin && a.validSessionCSRF(r, adminSession) || isUser && a.validUserCSRF(r)
		if parseLimitedForm(w, r, 1<<20) != nil || !validCSRF {
			http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		id := strings.TrimSpace(r.FormValue("id"))
		if r.FormValue("operation") == "subscription_request" {
			decision := strings.TrimSpace(r.FormValue("decision"))
			if decision != "approve" && decision != "reject" {
				http.Redirect(w, r, "/groups/"+urlQueryEscape(group.Name)+"/queue?error=Choose+approve+or+reject", http.StatusSeeOther)
				return
			}
			pending, pendingErr := a.Store.SubscriptionByID(r.Context(), id)
			if pendingErr != nil || pending.GroupID != group.ID {
				http.Redirect(w, r, "/groups/"+urlQueryEscape(group.Name)+"/queue?error=Membership+request+not+found", http.StatusSeeOther)
				return
			}
			request, reviewErr := a.Store.DecideSubscriptionRequest(r.Context(), group.ID, id, decision == "approve")
			if reviewErr != nil {
				http.Redirect(w, r, "/groups/"+urlQueryEscape(group.Name)+"/queue?error="+urlQueryEscape(reviewErr.Error()), http.StatusSeeOther)
				return
			}
			actor := audit.Actor{Type: "user", ID: user.ID}
			if isAdmin {
				actor = audit.Actor{Type: "admin", ID: admin.Username}
			}
			a.recordAudit(r, audit.Entry{Event: "subscription.request.reviewed", Category: "subscriptions", Severity: "info", Actor: actor, Target: map[string]any{"type": "subscription_request", "id": request.ID, "group": group.Name}, Details: map[string]any{"decision": decision}, Result: "success"})
			if decision == "approve" {
				a.notifySubscriptionJoined(r.Context(), r, group, pending.UserID)
			}
			http.Redirect(w, r, "/groups/"+urlQueryEscape(group.Name)+"/queue?status=Membership+request+"+decision, http.StatusSeeOther)
			return
		}
		decision := strings.TrimSpace(r.FormValue("status"))
		reason := strings.TrimSpace(r.FormValue("reason"))
		if decision == "rejected" && reason == "" {
			http.Redirect(w, r, "/groups/"+urlQueryEscape(group.Name)+"/queue?error=A+rejection+reason+is+required", http.StatusSeeOther)
			return
		}
		item, reviewErr := a.Store.ReviewModeration(r.Context(), id, group.ID, decision, reason)
		if reviewErr != nil {
			http.Redirect(w, r, "/groups/"+urlQueryEscape(group.Name)+"/queue?error="+urlQueryEscape(reviewErr.Error()), http.StatusSeeOther)
			return
		}
		a.queueWebhookSummary(r.Context(), "article."+decision, fmt.Sprintf("Article %s %s", item.MessageID, decision), fmt.Sprintf("Article %s was %s in %s.", item.MessageID, decision, group.Name), "info")
		if decision == "approved" {
			if _, fanoutErr := a.Store.ProcessArticleFanout(r.Context(), 100); fanoutErr != nil {
				a.Logger.Error("process approved moderation article fanout", "message_id", item.MessageID, "error", fanoutErr)
			}
		} else if mailErr := a.notifyRejectedSender(r.Context(), item, reason); mailErr != nil {
			a.Logger.Error("send moderation rejection email", "message_id", item.MessageID, "error", mailErr)
		}
		actor := audit.Actor{Type: "user", ID: user.ID}
		if isAdmin {
			actor = audit.Actor{Type: "admin", ID: admin.Username}
		}
		a.recordAudit(r, audit.Entry{Event: "moderation.article.reviewed", Category: "moderation", Severity: "info", Actor: actor, Target: map[string]any{"type": "moderation_item", "id": item.ID, "group": group.Name, "message_id": item.MessageID}, Details: map[string]any{"decision": decision, "reason": reason}, Result: "success"})
		http.Redirect(w, r, "/groups/"+urlQueryEscape(group.Name)+"/queue?status=Article+"+urlQueryEscape(decision), http.StatusSeeOther)
		return
	}
	data := moderationPageData{
		AdminPath: a.configSnapshot().Server.AdminPath, Theme: a.adminPreferenceTheme(r),
		Lang: requestLanguage(r), Dir: i18n.Direction(requestLanguage(r)),
		NextTheme: nextPreferenceTheme(a.adminPreferenceTheme(r)), ThemeIcon: themeIcon(a.adminPreferenceTheme(r)),
		GuestCSRF: ensurePreferenceCSRF(w, r, a), Username: user.Username, Group: group,
		Error: r.URL.Query().Get("error"), Status: r.URL.Query().Get("status"),
	}
	if isAdmin {
		data.Username = admin.Username
		if cookie, cookieErr := r.Cookie(csrfCookieName); cookieErr == nil {
			data.CSRF = cookie.Value
		}
	} else if cookie, cookieErr := r.Cookie(userCSRFCookie); cookieErr == nil {
		data.CSRF = cookie.Value
	}
	data.Items, err = a.Store.ListPendingModeration(r.Context(), group.Name, 100)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	data.RequestOffset, err = parseRequestPageInt(r.URL.Query().Get("request_offset"), 0, 1<<31-1)
	if err != nil {
		http.Error(w, "Invalid membership request page.", http.StatusBadRequest)
		return
	}
	if group.MembershipModerated {
		data.Requests, err = a.Store.ListPendingSubscriptionRequests(r.Context(), group.ID, 50, data.RequestOffset)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		data.HasMoreRequests = len(data.Requests) == 50 && data.RequestOffset <= 1<<31-1-50
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := moderationPageTemplate.Execute(w, data); err != nil {
		a.Logger.Error("render article moderation queue", "error", err)
	}
}

var moderationPageTemplate = template.Must(template.New("moderation-queue").Funcs(serverPageTemplateFuncs()).Funcs(template.FuncMap{
	"add":      func(value, delta int) int { return value + delta },
	"subtract": func(value, delta int) int { return value - delta },
}).Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light"><title>{{.Group.Name}} moderation · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/public.css"><link rel="stylesheet" href="/static/css/admin.css"></head>
<body><a class="skip-link" href="#main-content">Skip to content</a><header><a href="/groups/{{.Group.Name}}">{{.Group.Name}}</a><nav><a href="/groups/{{.Group.Name}}/articles">Archive</a><a href="/server/preferences">Preferences</a></nav><form action="/server/preferences" method="post"><input type="hidden" name="csrf_token" value="{{.GuestCSRF}}"><input type="hidden" name="theme" value="{{.NextTheme}}"><button type="submit" aria-label="Switch theme (currently {{.Theme}})" title="Switch theme">{{.ThemeIcon}}</button></form></header>
<main id="main-content" class="site-main"><h1 class="page-title">{{.Group.Name}} moderation queue</h1><p>Signed in as {{.Username}}. Decisions are recorded in the audit log.</p>{{if .Status}}<p role="status">{{.Status}}</p>{{end}}{{if .Error}}<p role="alert" class="error">{{.Error}}</p>{{end}}{{if .Group.MembershipModerated}}<section aria-labelledby="membership-requests"><h2 id="membership-requests">{{t .Lang "Membership requests"}}</h2>{{if .Requests}}{{range .Requests}}<article class="section-card"><h3>{{.Username}}</h3><p>{{t $.Lang "Requested"}} {{.CreatedAt}}</p>{{if .Comment}}<p>{{.Comment}}</p>{{end}}<form method="post"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="operation" value="subscription_request"><input type="hidden" name="id" value="{{.ID}}"><button name="decision" value="approve" type="submit">{{t $.Lang "Approve request"}}</button><button name="decision" value="reject" type="submit">{{t $.Lang "Reject request"}}</button></form></article>{{end}}{{if gt .RequestOffset 0}}<a href="?request_offset={{subtract .RequestOffset 50}}#membership-requests">{{t .Lang "Previous requests"}}</a>{{end}}{{if .HasMoreRequests}}<a href="?request_offset={{add .RequestOffset 50}}#membership-requests">{{t .Lang "Next requests"}}</a>{{end}}{{else}}<p>{{t .Lang "No membership requests await review."}}</p>{{end}}</section>{{end}}{{if .Items}}{{range .Items}}<article class="section-card"><h2>{{.Subject}}</h2><p>From {{.Sender}} · {{.CreatedAt}} · <code>{{.MessageID}}</code></p><details><summary>View held article</summary><pre>{{.Article}}</pre></details><form method="post"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><label>Rejection reason<input name="reason" maxlength="500"></label><div class="form-actions"><button name="status" value="approved" type="submit">Approve</button><button name="status" value="rejected" type="submit">Reject</button></div></form></article>{{end}}{{else}}<p>No articles await moderation in this group.</p>{{end}}</main></body></html>`))
