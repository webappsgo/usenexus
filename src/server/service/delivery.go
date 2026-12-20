package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"math"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/server/store"
)

type DeliverySender interface {
	Send(context.Context, EmailMessage) error
}

type OutboundDeliveryWorker struct {
	Store                  *store.Store
	Sender                 DeliverySender
	Logger                 *slog.Logger
	FQDN                   string
	PublicOrigin           string
	OneClickUnsubscribeURL func(context.Context, string, string) (string, bool)
}

func (w *OutboundDeliveryWorker) Run(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		if w.Sender != nil {
			if _, err := w.DeliverBatch(ctx, 50); err != nil && ctx.Err() == nil {
				w.logger().Error("process subscriber email queue", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (w *OutboundDeliveryWorker) DeliverBatch(ctx context.Context, limit int) (int, error) {
	if w.Store == nil || w.Sender == nil {
		return 0, errors.New("outbound delivery store and sender are required")
	}
	if limit < 1 || limit > 500 {
		limit = 50
	}
	if _, err := w.Store.ProcessArticleFanout(ctx, limit); err != nil {
		return 0, fmt.Errorf("process pending article subscriber fanout: %w", err)
	}
	processed := 0
	for processed < limit {
		delivery, err := w.Store.NextOutboundDelivery(ctx)
		if errors.Is(err, sql.ErrNoRows) {
			return processed, nil
		}
		if err != nil {
			return processed, err
		}
		message, formatErr := formatOutboundArticle(delivery, w.FQDN)
		if formatErr != nil {
			return processed, fmt.Errorf("format article delivery %s: %w", delivery.ID, formatErr)
		}
		unsubscribeURL := w.oneClickURL(ctx, delivery.UserID, delivery.GroupID)
		message.Headers = mailingListHeaders(delivery.GroupName, w.FQDN, w.PublicOrigin, delivery.ReplyTo, unsubscribeURL)
		if err := w.Sender.Send(ctx, message); err != nil {
			delay := time.Minute * time.Duration(math.Pow(2, float64(min(delivery.Attempts, 10))))
			if delay > 24*time.Hour {
				delay = 24 * time.Hour
			}
			if retryErr := w.Store.RetryOutboundDelivery(ctx, delivery.ID, delivery.Attempts, time.Now().Add(delay), err.Error()); retryErr != nil {
				return processed, fmt.Errorf("delivery failed (%v) and retry could not be saved: %w", err, retryErr)
			}
			w.logger().Warn("subscriber email delivery failed; retry scheduled", "delivery_id", delivery.ID, "message_id", delivery.MessageID, "group", delivery.GroupName, "attempt", delivery.Attempts+1, "error", err)
			processed++
			continue
		}
		if err := w.Store.CompleteOutboundDelivery(ctx, delivery.ID); err != nil {
			return processed, err
		}
		processed++
	}
	return processed, nil
}

func formatOutboundArticle(delivery store.OutboundDelivery, fqdn string) (EmailMessage, error) {
	parsed, err := mail.ReadMessage(strings.NewReader(delivery.Article))
	if err != nil {
		return EmailMessage{}, err
	}
	body, err := io.ReadAll(parsed.Body)
	if err != nil {
		return EmailMessage{}, err
	}
	replyTo := parsed.Header.Get("Reply-To")
	if delivery.ReplyTo == "list" && fqdn != "" {
		replyTo = "list+" + delivery.GroupName + "@" + fqdn
	} else if delivery.ReplyTo != "" && delivery.ReplyTo != "original" && delivery.ReplyTo != "list" {
		replyTo = delivery.ReplyTo
	}
	text := strings.TrimRight(string(body), "\r\n")
	if delivery.FooterText != "" {
		if text != "" {
			text += "\n\n"
		}
		text += delivery.FooterText
	}
	return EmailMessage{To: delivery.To, Subject: delivery.HeaderPrefix + delivery.Subject, ReplyTo: replyTo, Text: text}, nil
}

func (w *OutboundDeliveryWorker) DeliverDigestBatch(ctx context.Context, limit int) (int, error) {
	if w.Store == nil || w.Sender == nil {
		return 0, errors.New("digest store and sender are required")
	}
	if limit < 1 || limit > 100 {
		limit = 25
	}
	if _, err := w.Store.CleanupInactiveDigestQueue(ctx, 500); err != nil {
		return 0, fmt.Errorf("clean inactive digest queue entries: %w", err)
	}
	processed := 0
	for processed < limit {
		now := time.Now().UTC()
		delivery, err := w.Store.NextDigestDelivery(ctx, now, now.Add(-24*time.Hour), 10000)
		if errors.Is(err, sql.ErrNoRows) {
			return processed, nil
		}
		if err != nil {
			return processed, err
		}
		if len(delivery.Articles) == 0 {
			if err := w.Store.CompleteDigestDelivery(ctx, delivery.ItemIDs); err != nil {
				return processed, fmt.Errorf("remove digest with expired articles: %w", err)
			}
			processed++
			continue
		}
		var plain strings.Builder
		var rich strings.Builder
		windowName := strings.ToUpper(delivery.Window[:1]) + delivery.Window[1:]
		fmt.Fprintf(&plain, "%s digest for %s\n\n", windowName, delivery.Group)
		fmt.Fprintf(&rich, "<h1>%s digest for %s</h1><ol>", html.EscapeString(windowName), html.EscapeString(delivery.Group))
		digestArticles := make([]DigestArticle, 0, len(delivery.Articles))
		for _, article := range delivery.Articles {
			fmt.Fprintf(&plain, "Subject: %s\nFrom: %s\nDate: %s\nMessage-ID: %s\n\n", article.Subject, article.Sender, article.Date.UTC().Format(time.RFC1123Z), article.MessageID)
			fmt.Fprintf(&rich, "<li><strong>%s</strong><br>From: %s<br>Date: %s<br><code>%s</code></li>", html.EscapeString(article.Subject), html.EscapeString(article.Sender), html.EscapeString(article.Date.UTC().Format(time.RFC1123Z)), html.EscapeString(article.MessageID))
			digestArticles = append(digestArticles, DigestArticle{Raw: article.Raw})
		}
		rich.WriteString("</ol><p>The original articles are included as message/rfc822 parts in the digest.</p>")
		if delivery.FooterText != "" {
			fmt.Fprintf(&plain, "\n%s\n", delivery.FooterText)
			fmt.Fprintf(&rich, "<p>%s</p>", html.EscapeString(delivery.FooterText))
		}
		replyTo := ""
		if delivery.ReplyTo == "list" && w.FQDN != "" {
			replyTo = "list+" + delivery.Group + "@" + w.FQDN
		} else if delivery.ReplyTo != "" && delivery.ReplyTo != "original" {
			replyTo = delivery.ReplyTo
		}
		unsubscribeURL := w.oneClickURL(ctx, delivery.UserID, delivery.GroupID)
		message := EmailMessage{
			To: delivery.To, Subject: delivery.HeaderPrefix + delivery.Group + " " + delivery.Window + " digest",
			Text: plain.String(), HTML: rich.String(), ReplyTo: replyTo, Digest: digestArticles,
			Headers: mailingListHeaders(delivery.Group, w.FQDN, w.PublicOrigin, delivery.ReplyTo, unsubscribeURL),
		}
		if err := w.Sender.Send(ctx, message); err != nil {
			delay := time.Minute * time.Duration(math.Pow(2, float64(min(delivery.Attempts, 10))))
			if delay > 24*time.Hour {
				delay = 24 * time.Hour
			}
			if retryErr := w.Store.RetryDigestDelivery(ctx, delivery.ItemIDs, time.Now().UTC().Add(delay), err.Error()); retryErr != nil {
				return processed, fmt.Errorf("digest delivery failed (%v) and retry could not be saved: %w", err, retryErr)
			}
			w.logger().Warn("subscriber digest delivery failed; retry scheduled", "user_id", delivery.UserID, "group", delivery.Group, "articles", len(delivery.Articles), "attempt", delivery.Attempts+1, "error", err)
			processed++
			continue
		}
		if err := w.Store.CompleteDigestDelivery(ctx, delivery.ItemIDs); err != nil {
			return processed, fmt.Errorf("remove sent digest queue entries: %w", err)
		}
		processed++
	}
	return processed, nil
}

func mailingListHeaders(group, fqdn, publicOrigin, owner, unsubscribeURL string) map[string]string {
	group = strings.TrimSpace(group)
	fqdn = strings.TrimSpace(fqdn)
	if group == "" || fqdn == "" {
		return nil
	}
	requestAddress := "group-request@" + fqdn
	listAddress := "list+" + group + "@" + fqdn
	commandURI := func(command string) string {
		query := url.Values{}
		query.Set("subject", command+" "+group)
		query.Set("body", command+" "+group)
		return "<mailto:" + requestAddress + "?" + query.Encode() + ">"
	}
	ownerAddress := requestAddress
	if parsed, err := mail.ParseAddress(owner); err == nil && parsed.Address == owner && !strings.ContainsAny(owner, "\r\n") {
		ownerAddress = owner
	}
	headers := map[string]string{
		"List-Id":          "<" + group + "." + fqdn + ">",
		"List-Unsubscribe": commandURI("UNSUBSCRIBE"),
		"List-Subscribe":   commandURI("SUBSCRIBE"),
		"List-Post":        "<mailto:" + listAddress + ">",
		"List-Help":        "<mailto:" + requestAddress + "?" + url.Values{"body": {"HELP"}}.Encode() + ">",
		"List-Owner":       "<mailto:" + ownerAddress + ">",
	}
	if origin, err := url.Parse(strings.TrimRight(strings.TrimSpace(publicOrigin), "/")); err == nil && origin.IsAbs() && origin.Host != "" && (origin.Scheme == "http" || origin.Scheme == "https") {
		headers["List-Archive"] = "<" + origin.String() + "/groups/" + url.PathEscape(group) + "/articles>"
	}
	if parsed, err := url.Parse(unsubscribeURL); unsubscribeURL != "" && err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.RawQuery == "" && parsed.Fragment == "" {
		headers["List-Unsubscribe"] += ", <" + parsed.String() + ">"
		headers["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click"
	}
	return headers
}

func (w *OutboundDeliveryWorker) oneClickURL(ctx context.Context, userID, groupID string) string {
	if w.OneClickUnsubscribeURL == nil || userID == "" || groupID == "" {
		return ""
	}
	value, ok := w.OneClickUnsubscribeURL(ctx, userID, groupID)
	if !ok {
		return ""
	}
	return value
}

func (w *OutboundDeliveryWorker) logger() *slog.Logger {
	if w.Logger != nil {
		return w.Logger
	}
	return slog.Default()
}
