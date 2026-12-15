package server

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
)

const emailCommandConfirmationTTL = 24 * time.Hour

func (a *App) HandleSMTPEmailCommand(ctx context.Context, sender, recipientGroup, commandLine string) error {
	parsedSender, err := mail.ParseAddress(sender)
	if err != nil || parsedSender.Address != sender {
		return nil
	}
	user, err := a.Store.UserByEmail(ctx, parsedSender.Address)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (!user.Verified || user.Suspended) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("find verified email command account: %w", err)
	}
	if !a.emailConfigured() {
		return errors.New("outbound email is unavailable")
	}
	fields := strings.Fields(commandLine)
	if len(fields) == 0 {
		return a.sendEmailCommandHelp(ctx, user.Email)
	}
	command := strings.ToUpper(fields[0])
	if command == "HELP" && len(fields) == 1 {
		return a.sendEmailCommandHelp(ctx, user.Email)
	}
	if command != "SUBSCRIBE" && command != "UNSUBSCRIBE" && command != "DIGEST" || len(fields) > 2 {
		return a.sendEmailCommandHelp(ctx, user.Email)
	}
	groupName := recipientGroup
	if len(fields) == 2 {
		groupName = fields[1]
	}
	if groupName == "" {
		return a.sendEmailCommandHelp(ctx, user.Email)
	}
	group, err := a.Store.PublicGroup(ctx, groupName)
	if errors.Is(err, sql.ErrNoRows) {
		return a.sendEmailCommandUnavailable(ctx, user.Email)
	}
	if err != nil {
		return fmt.Errorf("find email command group: %w", err)
	}
	action := strings.ToLower(command)
	deliveryMode := ""
	if action == "subscribe" {
		deliveryMode = group.DefaultDeliveryMode
		if deliveryMode == "" {
			deliveryMode = "realtime"
		}
	}
	token, err := service.NewSecret(32)
	if err != nil {
		return fmt.Errorf("create email command confirmation token: %w", err)
	}
	expiresAt := time.Now().Add(emailCommandConfirmationTTL)
	if err := a.Store.CreateEmailCommandConfirmation(ctx, user.ID, group.ID, action, deliveryMode, service.HashToken(token), expiresAt); err != nil {
		return fmt.Errorf("save email command confirmation: %w", err)
	}
	link, err := a.emailCommandConfirmationURL(token)
	if err != nil {
		return err
	}
	message := service.EmailMessage{
		To: user.Email, ReplyTo: a.emailCommandReplyAddress(),
		Subject: "Confirm " + command + " for " + group.Name,
		Text:    fmt.Sprintf("Confirm your %s request for %s by opening this link:\n\n%s\n\nThis link expires in 24 hours. If you did not request this change, ignore this message.\n", strings.ToLower(command), group.Name, link),
	}
	if err := a.sendEmail(ctx, message); err != nil {
		return fmt.Errorf("send email command confirmation: %w", err)
	}
	return nil
}

func (a *App) sendEmailCommandHelp(ctx context.Context, recipient string) error {
	if !a.emailConfigured() {
		return errors.New("outbound email is unavailable")
	}
	fqdn := strings.TrimSpace(a.configSnapshot().Server.FQDN)
	if fqdn == "" {
		return errors.New("server FQDN is required for email commands")
	}
	message := service.EmailMessage{
		To: recipient, ReplyTo: a.emailCommandReplyAddress(), Subject: "usenexus email commands",
		Text: fmt.Sprintf("Send one of these commands as the first non-empty line of a plain-text email:\n\nSUBSCRIBE [group]\nUNSUBSCRIBE [group]\nDIGEST [group]\nHELP\n\nThe standard address for a group is group-request@%s; the group name may be omitted in the command. You can also use commands@%s or list+commands@%s with a group name in the command. The existing list+group@%s posting address accepts these commands too; other messages there are posted as articles. Each change requires a single-use confirmation link.\n", fqdn, fqdn, fqdn, fqdn),
	}
	return a.sendEmail(ctx, message)
}

func (a *App) sendEmailCommandUnavailable(ctx context.Context, recipient string) error {
	if !a.emailConfigured() {
		return errors.New("outbound email is unavailable")
	}
	message := service.EmailMessage{
		To: recipient, ReplyTo: a.emailCommandReplyAddress(), Subject: "Email command not completed",
		Text: "The requested group is unavailable. Check the group name and try again. No subscription change was made.\n",
	}
	return a.sendEmail(ctx, message)
}

func (a *App) emailCommandConfirmationURL(token string) (string, error) {
	if !a.emailConfigured() {
		return "", errors.New("outbound email is unavailable")
	}
	hostname := strings.TrimSpace(a.configSnapshot().Server.FQDN)
	if hostname == "" || !validPublicHost(hostname) {
		return "", errors.New("a valid server FQDN is required for email commands")
	}
	request := &http.Request{Host: hostname}
	if a.configSnapshot().Server.SSL.Enabled {
		request.TLS = &tls.ConnectionState{}
	}
	link := a.BuildURL(request, "/server/auth/subscriptions/confirm/"+url.PathEscape(token))
	if link == "" {
		return "", errors.New("could not build an absolute email command confirmation URL")
	}
	return link, nil
}

func (a *App) emailCommandReplyAddress() string {
	if address := strings.TrimSpace(a.configSnapshot().Server.Notifications.Email.From.Email); address != "" {
		return address
	}
	if fqdn := strings.TrimSpace(a.configSnapshot().Server.FQDN); fqdn != "" {
		return "no-reply@" + fqdn
	}
	return ""
}

func (a *App) confirmEmailCommand(w http.ResponseWriter, r *http.Request) bool {
	token := chi.URLParam(r, "token")
	if token == "" {
		return false
	}
	command, err := a.Store.ConfirmEmailCommand(r.Context(), service.HashToken(token), time.Now())
	if errors.Is(err, sql.ErrNoRows) {
		return false
	}
	if err != nil {
		a.internalError(w, r, err)
		return true
	}
	group, err := a.Store.GroupByID(r.Context(), command.GroupID)
	if err != nil {
		a.internalError(w, r, err)
		return true
	}
	if command.Applied {
		switch command.Action {
		case "subscribe":
			a.queueWebhookSummary(r.Context(), "subscriber.joined", "Subscriber joined "+group.Name, "A subscriber joined group "+group.Name+".", "info")
		case "unsubscribe":
			a.queueWebhookSummary(r.Context(), "subscriber.left", "Subscriber left "+group.Name, "A subscriber left group "+group.Name+".", "info")
			a.notifySubscriptionLeft(r.Context(), r, group, command.UserID)
		}
		events := map[string]string{"subscribe": "subscriber.joined", "unsubscribe": "subscriber.left", "digest": "subscriber.delivery_mode_changed"}
		a.recordAudit(r, audit.Entry{
			Event: events[command.Action], Category: "users", Severity: "info",
			Actor:   audit.Actor{Type: "user", ID: command.UserID},
			Target:  map[string]any{"type": "group", "id": group.Name},
			Details: map[string]any{"source": "email_command", "action": command.Action},
			Result:  "success", Source: "email",
		})
	}
	if a.emailConfigured() {
		if user, userErr := a.Store.UserByID(r.Context(), command.UserID); userErr == nil {
			text := fmt.Sprintf("Your %s request for %s is confirmed.\n", command.Action, group.Name)
			if !command.Applied {
				text = fmt.Sprintf("No active subscription to %s matched your request, so no change was made.\n", group.Name)
			}
			if sendErr := a.sendEmail(r.Context(), service.EmailMessage{To: user.Email, ReplyTo: a.emailCommandReplyAddress(), Subject: "Email command confirmed", Text: text}); sendErr != nil {
				a.Logger.Warn("email command confirmation notice failed", "request_id", RequestIDFromContext(r.Context()), "error", sendErr)
			}
		}
	}
	http.Redirect(w, r, "/groups/"+url.PathEscape(group.Name), http.StatusSeeOther)
	return true
}
