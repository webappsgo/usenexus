package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

const moderationLinkTTL = 48 * time.Hour

type moderationLinkClaims struct {
	QueueID  string `json:"q"`
	GroupID  string `json:"g"`
	UserID   string `json:"u"`
	Decision string `json:"d"`
	Expires  int64  `json:"e"`
}

func (a *App) issueModerationLink(ctx context.Context, claims moderationLinkClaims) (string, error) {
	if claims.QueueID == "" || claims.GroupID == "" || claims.UserID == "" || (claims.Decision != "approved" && claims.Decision != "rejected") || claims.Expires <= time.Now().Unix() {
		return "", errors.New("moderation link claims are invalid")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate moderation link: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	link := store.ModerationLink{QueueID: claims.QueueID, GroupID: claims.GroupID, UserID: claims.UserID, Decision: claims.Decision, Expires: time.Unix(claims.Expires, 0).UTC()}
	if err := a.Store.CreateModerationLink(ctx, service.HashToken(token), link); err != nil {
		return "", err
	}
	return token, nil
}

func (a *App) NotifyModerationHeld(ctx context.Context, notice service.ModerationNotice) error {
	if !a.emailConfigured() {
		return nil
	}
	appURL, absolute := a.BuildAbsoluteURL(nil, "/")
	if !absolute {
		a.reportMissingPublicOrigin(ctx, "moderation notification email")
		return errors.New("public URL is unavailable for moderation notification")
	}
	fqdn := a.requestFQDN(nil)
	moderators, err := a.Store.ListGroupModerators(ctx, notice.GroupID)
	if err != nil {
		return err
	}
	for _, moderator := range moderators {
		user, err := a.Store.UserByID(ctx, moderator.UserID)
		if errors.Is(err, sql.ErrNoRows) || err == nil && (!user.Verified || user.Suspended) {
			continue
		}
		if err != nil {
			return err
		}
		recipient := user.Email
		if user.NotificationEmailVerified && user.NotificationEmail != "" {
			recipient = user.NotificationEmail
		}
		links := make(map[string]string, 2)
		for _, decision := range []string{"approved", "rejected"} {
			claims := moderationLinkClaims{QueueID: notice.ID, GroupID: notice.GroupID, UserID: user.ID, Decision: decision, Expires: time.Now().Add(moderationLinkTTL).Unix()}
			token, err := a.issueModerationLink(ctx, claims)
			if err != nil {
				return err
			}
			path := "/groups/" + url.PathEscape(notice.GroupName) + "/moderation/" + url.PathEscape(notice.ID) + "/" + decision + "?token=" + url.QueryEscape(token)
			links[decision], _ = a.BuildAbsoluteURL(nil, path)
		}
		content, _, err := (emailTemplates{directory: a.EmailTemplateDir, logger: a.Logger}).content("moderation_hold")
		if err != nil {
			return err
		}
		message, err := renderEmailTemplateWithVariables("moderation_hold", content, "", recipient, user.Username, "usenexus", appURL, fqdn, moderationLinkTTL.String(), "", map[string]string{
			"group_name": notice.GroupName, "message_id": notice.MessageID, "article_subject": notice.Subject,
			"sender": notice.Sender, "excerpt": notice.Excerpt, "approve_link": links["approved"], "reject_link": links["rejected"],
		})
		if err != nil {
			return err
		}
		for _, link := range links {
			escaped := html.EscapeString(link)
			message.HTML = strings.ReplaceAll(message.HTML, escaped, `<a href="`+escaped+`">`+escaped+`</a>`)
		}
		message.To = recipient
		if err := a.sendEmail(ctx, message); err != nil {
			return fmt.Errorf("send moderation hold email to moderator %s: %w", user.ID, err)
		}
	}
	return nil
}

func (a *App) groupEmailModeration(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if a.Store == nil {
		http.NotFound(w, r)
		return
	}
	link, err := a.Store.ConsumeModerationLink(r.Context(), service.HashToken(r.URL.Query().Get("token")), time.Now())
	if err != nil || link.QueueID != chi.URLParam(r, "id") || link.Decision != chi.URLParam(r, "decision") {
		http.NotFound(w, r)
		return
	}
	group, err := a.Store.GroupByName(r.Context(), chi.URLParam(r, "group"))
	if err != nil || group.ID != link.GroupID {
		http.NotFound(w, r)
		return
	}
	user, err := a.Store.UserByID(r.Context(), link.UserID)
	if err != nil || !user.Verified || user.Suspended {
		http.NotFound(w, r)
		return
	}
	moderator, err := a.Store.IsGroupModerator(r.Context(), user.ID, group.ID)
	if err != nil || !moderator {
		http.NotFound(w, r)
		return
	}
	reason := ""
	if link.Decision == "rejected" {
		reason = "Rejected by a group moderator using the email review link."
	}
	item, err := a.Store.ReviewModeration(r.Context(), link.QueueID, group.ID, link.Decision, reason)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	a.queueWebhookSummary(r.Context(), "article."+link.Decision, fmt.Sprintf("Article %s %s", item.MessageID, link.Decision), fmt.Sprintf("Article %s was %s in %s.", item.MessageID, link.Decision, group.Name), "info")
	if link.Decision == "approved" {
		if _, err := a.Store.ProcessArticleFanout(r.Context(), 100); err != nil && a.Logger != nil {
			a.Logger.Error("process approved moderation article fanout", "message_id", item.MessageID, "error", err)
		}
	} else if err := a.notifyRejectedSender(r.Context(), item, reason); err != nil && a.Logger != nil {
		a.Logger.Error("send moderation rejection email", "message_id", item.MessageID, "error", err)
	}
	a.recordAudit(r, audit.Entry{Event: "moderation.article.reviewed", Category: "moderation", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "moderation_item", "id": item.ID, "group": group.Name, "message_id": item.MessageID}, Details: map[string]any{"decision": link.Decision, "reason": reason, "method": "email_link"}, Result: "success"})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = moderationEmailResultTemplate.Execute(w, struct{ Group, Decision string }{group.Name, link.Decision})
}

func (a *App) notifyRejectedSender(ctx context.Context, item store.ModerationItem, reason string) error {
	if !a.emailConfigured() {
		return nil
	}
	group, err := a.Store.GroupByID(ctx, item.GroupID)
	if err != nil || !group.NotifyRejections {
		return err
	}
	address, err := mail.ParseAddress(item.Sender)
	if err != nil {
		return nil
	}
	appURL, absolute := a.BuildAbsoluteURL(nil, "/")
	if !absolute {
		a.reportMissingPublicOrigin(ctx, "moderation rejection email")
		return errors.New("public URL is unavailable for moderation rejection")
	}
	content, _, err := (emailTemplates{directory: a.EmailTemplateDir, logger: a.Logger}).content("moderation_rejection")
	if err != nil {
		return err
	}
	message, err := renderEmailTemplateWithVariables("moderation_rejection", content, "", address.Address, "", "usenexus", appURL, a.requestFQDN(nil), "", "", map[string]string{
		"group_name": item.GroupName, "message_id": item.MessageID, "article_subject": item.Subject, "reason": reason,
	})
	if err != nil {
		return err
	}
	message.To = address.Address
	return a.sendEmail(ctx, message)
}

var moderationEmailResultTemplate = template.Must(template.New("moderation-email-result").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Moderation decision recorded</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/public.css"></head><body><main id="main-content" class="site-main"><h1 class="page-title">Article {{.Decision}}</h1><p>Your decision for an article held in {{.Group}} was recorded. This link can only be used once.</p><p><a href="/groups/{{.Group}}/queue">Open the group moderation queue</a></p></main></body></html>`))
