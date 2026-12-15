package server

import (
	"context"
	"errors"
	"net/mail"
	"strings"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
)

func (a *App) UpdateOutboundEmail(ctx context.Context, smtpSettings config.SMTPOutConfig, from config.EmailFromConfig, fqdn string) (bool, error) {
	if a.SMTPConfigPath == "" {
		return false, errors.New("SMTP configuration path is unavailable")
	}
	if smtpSettings.TLS == "" {
		smtpSettings.TLS = "auto"
	}
	if smtpSettings.Port == 0 {
		smtpSettings.Port = 587
	}
	if smtpSettings.TLS != "auto" && smtpSettings.TLS != "starttls" && smtpSettings.TLS != "tls" && smtpSettings.TLS != "none" {
		return false, errors.New("TLS mode must be auto, starttls, tls, or none")
	}
	if strings.ContainsAny(from.Name, "\r\n") {
		return false, errors.New("sender name must not contain line breaks")
	}
	if from.Email != "" {
		parsed, err := mail.ParseAddress(from.Email)
		if err != nil || parsed.Address != from.Email {
			return false, errors.New("sender email address is invalid")
		}
	}
	if from.Name == "" {
		from.Name = "usenexus"
	}
	if from.Email == "" {
		if fqdn == "" {
			return false, errors.New("a public FQDN is required to set the default sender address")
		}
		from.Email = "no-reply@" + fqdn
	}
	if err := config.SaveSMTPSettings(a.SMTPConfigPath, smtpSettings.Host, smtpSettings.Port, smtpSettings.Username, smtpSettings.Password, smtpSettings.TLS, from.Name, from.Email); err != nil {
		return false, err
	}
	a.updateConfig(func(cfg *appConfig) { cfg.Server.Notifications.Email.SMTP = smtpSettings })
	a.updateConfig(func(cfg *appConfig) { cfg.Server.Notifications.Email.From = from })
	if smtpSettings.Host == "" {
		a.setEmailSender(nil)
		a.updateConfig(func(cfg *appConfig) { cfg.Users.RequireEmailVerification = false })
		return false, nil
	}
	sender := service.EmailSender{Config: service.SMTPConfig{
		Host: smtpSettings.Host, Port: smtpSettings.Port, Username: smtpSettings.Username, Password: smtpSettings.Password,
		TLS: smtpSettings.TLS, FromName: from.Name, FromEmail: from.Email, FQDN: fqdn,
	}}
	if err := sender.Test(ctx); err != nil {
		a.Logger.Warn("outbound SMTP unavailable after settings update; email features disabled", "host", smtpSettings.Host, "port", smtpSettings.Port, "error", err)
		a.setEmailSender(nil)
		a.updateConfig(func(cfg *appConfig) { cfg.Users.RequireEmailVerification = false })
		return false, nil
	}
	a.setEmailSender(sender)
	a.updateConfig(func(cfg *appConfig) { cfg.Users.RequireEmailVerification = a.EmailVerificationRequested })
	return true, nil
}

func safeEmailSettings(settings config.SMTPOutConfig, from config.EmailFromConfig, enabled bool) map[string]any {
	password := ""
	if settings.Password != "" {
		password = "configured"
	}
	return map[string]any{
		"enabled":             enabled,
		"smtp":                map[string]any{"host": settings.Host, "port": settings.Port, "username": settings.Username, "password": password, "tls": settings.TLS},
		"from":                map[string]string{"name": from.Name, "email": from.Email},
		"password_configured": settings.Password != "",
		"message":             "Email delivery is enabled only after the SMTP greeting and EHLO handshake succeeds.",
	}
}

func (a *App) deliverTestEmail(ctx context.Context, recipient, fqdn, appURL string) error {
	if !a.emailConfigured() {
		return errors.New("SMTP is not configured")
	}
	if err := validateEmailRecipient(recipient); err != nil {
		return err
	}
	if fqdn == "" || appURL == "" {
		return errors.New("a valid public server address is required")
	}
	message, err := (emailTemplates{directory: a.EmailTemplateDir, logger: a.Logger}).message("test", appURL, recipient, "Administrator", "usenexus", appURL, fqdn, "", "")
	if err != nil {
		return err
	}
	message.To = recipient
	message.Subject = "[TEST] " + message.Subject
	if err := a.sendEmail(ctx, message); err != nil {
		a.Logger.Warn("test email delivery failed", "error", err)
		return errors.New("test email could not be delivered")
	}
	a.Logger.Info("test email sent", "template", "test")
	return nil
}
