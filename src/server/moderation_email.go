package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/json"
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

func (a *App) signModerationLink(claims moderationLinkClaims) (string, error) {
	if len(a.installationKey) < 32 || claims.QueueID == "" || claims.GroupID == "" || claims.UserID == "" || (claims.Decision != "approved" && claims.Decision != "rejected") || claims.Expires <= time.Now().Unix() {
		return "", errors.New("moderation link claims are invalid")
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, a.installationKey)
	_, _ = mac.Write([]byte(encoded))
	return encoded + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (a *App) verifyModerationLink(value string, now time.Time) (moderationLinkClaims, error) {
	var claims moderationLinkClaims
	parts := strings.Split(value, ".")
	if len(parts) != 2 || len(a.installationKey) < 32 {
		return claims, errors.New("moderation link is invalid")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims, errors.New("moderation link is invalid")
	}
	mac := hmac.New(sha256.New, a.installationKey)
	_, _ = mac.Write([]byte(parts[0]))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return claims, errors.New("moderation link is invalid")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(payload, &claims) != nil || claims.QueueID == "" || claims.GroupID == "" || claims.UserID == "" || (claims.Decision != "approved" && claims.Decision != "rejected") {
		return moderationLinkClaims{}, errors.New("moderation link is invalid")
	}
	if claims.Expires <= now.Unix() {
		return moderationLinkClaims{}, errors.New("moderation link has expired")
	}
	return claims, nil
}

func (a *App) NotifyModerationHeld(ctx context.Context, notice service.ModerationNotice) error {
	if !a.emailConfigured() {
		return nil
	}
	moderators, err := a.Store.ListGroupModerators(ctx, notice.GroupID)
	if err != nil {
		return err
	}
	baseRequest := &http.Request{Host: a.configSnapshot().Server.FQDN}
	if a.configSnapshot().Server.SSL.Enabled || a.configSnapshot().Server.HTTPSPort > 0 {
		baseRequest.TLS = &tls.ConnectionState{}
	}
	appURL := a.BuildURL(baseRequest, "/")
	if appURL == "" {
		return errors.New("public URL is unavailable for moderation notification")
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
			token, err := a.signModerationLink(claims)
			if err != nil {
				return err
			}
			path := "/groups/" + url.PathEscape(notice.GroupName) + "/moderation/" + url.PathEscape(notice.ID) + "/" + decision + "?token=" + url.QueryEscape(token)
			links[decision] = a.BuildURL(baseRequest, path)
		}
		content, _, err := (emailTemplates{directory: a.EmailTemplateDir, logger: a.Logger}).content("moderation_hold")
		if err != nil {
			return err
		}
		message, err := renderEmailTemplateWithVariables("moderation_hold", content, "", recipient, user.Username, "usenexus", appURL, a.configSnapshot().Server.FQDN, moderationLinkTTL.String(), "", map[string]string{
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
	claims, err := a.verifyModerationLink(r.URL.Query().Get("token"), time.Now())
	if err != nil || claims.QueueID != chi.URLParam(r, "id") || claims.Decision != chi.URLParam(r, "decision") {
		http.Error(w, "This moderation link is invalid or expired.", http.StatusForbidden)
		return
	}
	group, err := a.Store.GroupByName(r.Context(), chi.URLParam(r, "group"))
	if err != nil || group.ID != claims.GroupID {
		http.NotFound(w, r)
		return
	}
	user, err := a.Store.UserByID(r.Context(), claims.UserID)
	if err != nil || !user.Verified || user.Suspended {
		http.Error(w, "This moderator account is no longer active.", http.StatusForbidden)
		return
	}
	moderator, err := a.Store.IsGroupModerator(r.Context(), user.ID, group.ID)
	if err != nil || !moderator {
		http.Error(w, "This moderator link is no longer authorized.", http.StatusForbidden)
		return
	}
	reason := ""
	if claims.Decision == "rejected" {
		reason = "Rejected by a group moderator using the email review link."
	}
	item, err := a.Store.ReviewModeration(r.Context(), claims.QueueID, group.ID, claims.Decision, reason)
	if err != nil {
		http.Error(w, "This article has already been reviewed or is no longer available.", http.StatusConflict)
		return
	}
	a.queueWebhookSummary(r.Context(), "article."+claims.Decision, fmt.Sprintf("Article %s %s", item.MessageID, claims.Decision), fmt.Sprintf("Article %s was %s in %s.", item.MessageID, claims.Decision, group.Name), "info")
	if claims.Decision == "approved" {
		if _, err := a.Store.ProcessArticleFanout(r.Context(), 100); err != nil && a.Logger != nil {
			a.Logger.Error("process approved moderation article fanout", "message_id", item.MessageID, "error", err)
		}
	} else if err := a.notifyRejectedSender(r.Context(), item, reason); err != nil && a.Logger != nil {
		a.Logger.Error("send moderation rejection email", "message_id", item.MessageID, "error", err)
	}
	a.recordAudit(r, audit.Entry{Event: "moderation.article.reviewed", Category: "moderation", Severity: "info", Actor: audit.Actor{Type: "user", ID: user.ID}, Target: map[string]any{"type": "moderation_item", "id": item.ID, "group": group.Name, "message_id": item.MessageID}, Details: map[string]any{"decision": claims.Decision, "reason": reason, "method": "email_link"}, Result: "success"})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = moderationEmailResultTemplate.Execute(w, struct{ Group, Decision string }{group.Name, claims.Decision})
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
	baseRequest := &http.Request{Host: a.configSnapshot().Server.FQDN}
	if a.configSnapshot().Server.SSL.Enabled || a.configSnapshot().Server.HTTPSPort > 0 {
		baseRequest.TLS = &tls.ConnectionState{}
	}
	appURL := a.BuildURL(baseRequest, "/")
	content, _, err := (emailTemplates{directory: a.EmailTemplateDir, logger: a.Logger}).content("moderation_rejection")
	if err != nil {
		return err
	}
	message, err := renderEmailTemplateWithVariables("moderation_rejection", content, "", address.Address, "", "usenexus", appURL, a.configSnapshot().Server.FQDN, "", "", map[string]string{
		"group_name": item.GroupName, "message_id": item.MessageID, "article_subject": item.Subject, "reason": reason,
	})
	if err != nil {
		return err
	}
	message.To = address.Address
	return a.sendEmail(ctx, message)
}

var moderationEmailResultTemplate = template.Must(template.New("moderation-email-result").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Moderation decision recorded</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/public.css"></head><body><main id="main-content" class="site-main"><h1 class="page-title">Article {{.Decision}}</h1><p>Your decision for an article held in {{.Group}} was recorded. This link can only be used once.</p><p><a href="/groups/{{.Group}}/queue">Open the group moderation queue</a></p></main></body></html>`))
