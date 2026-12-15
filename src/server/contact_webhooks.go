package server

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
)

func contactWebhookTransports(config config.ContactWebhooksConfig) []struct{ name, endpoint, secret string } {
	return []struct{ name, endpoint, secret string }{
		{"telegram", config.Telegram, config.TelegramSecret},
		{"discord", config.Discord, config.DiscordSecret},
		{"slack", config.Slack, config.SlackSecret},
		{"generic", config.Generic, config.GenericSecret},
	}
}

func (a *App) queueContactRoleWebhooks(ctx context.Context, role, event, subject, body, severity, trackingID string, includeContent bool) error {
	if a.Store == nil {
		return nil
	}
	roles := map[string]config.ContactRoleConfig{
		"admin":    a.configSnapshot().Server.Contact.Admin,
		"security": a.configSnapshot().Server.Contact.Security,
		"abuse":    a.configSnapshot().Server.Contact.Abuse,
		"general":  a.configSnapshot().Server.Contact.General,
	}
	selected := roles[role]
	for _, transport := range contactWebhookTransports(selected.Webhooks) {
		if strings.TrimSpace(transport.endpoint) == "" {
			continue
		}
		if transport.secret == "" {
			return fmt.Errorf("contact webhook signing secret is unavailable for %s.%s", role, transport.name)
		}
		payloadBody := body
		if !includeContent {
			payloadBody = "A security report was received. Read it in Security → Reports or with usenexus --maintenance security show " + trackingID + "."
		}
		payload := map[string]any{
			"role": role, "event": event, "subject": subject, "body": payloadBody,
			"severity": severity, "timestamp": time.Now().UTC().Truncate(time.Second).Format(time.RFC3339),
			"project_name": "usenexus", "project_version": a.version,
			"app_url": "https://" + a.configSnapshot().Server.FQDN,
		}
		if trackingID != "" {
			payload["tracking_id"] = trackingID
		}
		ciphertext, err := service.EncryptSecret(a.installationKey, []byte(transport.secret))
		if err != nil {
			return fmt.Errorf("encrypt contact webhook signing key: %w", err)
		}
		if err := a.Store.EnqueueContactWebhook(ctx, role, transport.name, transport.endpoint, event, ciphertext, payload); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) queueContactReportWebhooks(ctx context.Context, kind string, request generalContactRequest) {
	role := "abuse"
	if kind == "privacy" {
		role = "general"
	}
	if !contactRoleHasWebhook(a.configSnapshot().Server.Contact, role) {
		role = "general"
	}
	if !contactRoleHasWebhook(a.configSnapshot().Server.Contact, role) {
		role = "admin"
	}
	body := fmt.Sprintf("Type: %s\nName: %s\nEmail: %s\nReported URL: %s\nSubject: %s\n\n%s", kind, request.Name, request.Email, request.ReportedURL, request.Subject, request.Message)
	if err := a.queueContactRoleWebhooks(ctx, role, "contact."+kind, request.Subject, body, "info", "", true); err != nil && a.Logger != nil {
		a.Logger.Warn("notify contact webhook", "role", role, "error", err)
	}
}

func contactRoleHasWebhook(contact config.ContactConfig, role string) bool {
	var selected config.ContactRoleConfig
	switch role {
	case "admin":
		selected = contact.Admin
	case "security":
		selected = contact.Security
	case "abuse":
		selected = contact.Abuse
	case "general":
		selected = contact.General
	}
	for _, item := range contactWebhookTransports(selected.Webhooks) {
		if strings.TrimSpace(item.endpoint) != "" {
			return true
		}
	}
	return false
}
