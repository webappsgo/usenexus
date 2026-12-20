package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func (a *App) notifyAdmins(ctx context.Context, event, kind, title, message, link string, allowEmail bool) {
	admins, err := a.Store.AdminNotificationRecipients(ctx)
	if err != nil {
		a.Logger.Error("list notification recipients", "error", err)
		return
	}
	for _, admin := range admins {
		a.notifyAdmin(ctx, admin.ID, event, kind, title, message, link, allowEmail)
	}
}

// HandleDatabaseMirrorEvent records and announces mirror state transitions.
func (a *App) HandleDatabaseMirrorEvent(event store.MirrorEvent) {
	if a == nil {
		return
	}
	ctx := context.Background()
	cfg := a.configSnapshot()
	adminLink := "/server/" + cfg.Server.AdminPath + "/notifications"
	switch event.Type {
	case "database.degraded":
		failure := event.Error
		if failure == "" {
			failure = "remote database connection failed"
		}
		message := fmt.Sprintf("Database degraded: the remote database is unreachable (%s); running from the local SQLite mirror. Fix the remote database now: writes are kept locally and synced when it returns.", failure)
		now := time.Now().UTC()
		a.notificationMonitorMu.Lock()
		a.databaseMonitor = databaseNotificationState{failures: 1, since: now, lastSent: now, lastLogged: now}
		a.notificationMonitorMu.Unlock()
		if a.Logger != nil {
			a.Logger.Error(message)
		}
		if a.AuditLog != nil {
			_ = a.AuditLog.Append(ctx, audit.Entry{Event: event.Type, Category: "database", Severity: "error", Actor: audit.Actor{Type: "system"}, Details: map[string]any{"fallback": true}, Result: "degraded"})
		}
		if cfg.Server.Notifications.DatabaseError.Enabled {
			a.notifyAdminsWithTemplateDetails(ctx, "database_error", "error", "Database connection problem", message, adminLink, map[string]string{
				"since": now.Format(time.RFC3339), "error": failure, "timestamp": now.Format(time.RFC3339),
			})
		}
	case "database.sync_conflict":
		if a.AuditLog != nil {
			_ = a.AuditLog.Append(ctx, audit.Entry{Event: event.Type, Category: "database", Severity: "warn", Actor: audit.Actor{Type: "system"}, Details: map[string]any{
				"table": event.Table, "row_key": event.RowKey, "local_updated_at": event.LocalUpdatedAt, "remote_updated_at": event.RemoteUpdatedAt,
			}, Result: "conflict"})
		}
	case "database.recovered":
		a.notificationMonitorMu.Lock()
		a.databaseMonitor.recovered()
		a.notificationMonitorMu.Unlock()
		if a.Logger != nil {
			a.Logger.Info("Database connection recovered, mirror synced", "conflicts", event.Conflicts)
		}
		if a.AuditLog != nil {
			_ = a.AuditLog.Append(ctx, audit.Entry{Event: event.Type, Category: "database", Severity: "info", Actor: audit.Actor{Type: "system"}, Details: map[string]any{"conflicts": event.Conflicts}, Result: "success"})
		}
		message := "The remote database connection has recovered and the local mirror has been synchronized."
		a.notifyAdminsWithTemplateDetails(ctx, "database_recovered", "success", "Database connection recovered", message, adminLink, map[string]string{"timestamp": time.Now().UTC().Format(time.RFC3339)})
	}
}

func (a *App) NotifyUpdateAvailable(ctx context.Context, currentVersion, version, channel, manualCommand string) {
	message := fmt.Sprintf("Server update %s is available. Install it with `%s`; use an elevated prompt for a system install.", version, manualCommand)
	a.notifyAdminsWithTemplate(ctx, "update_available", "Update available", message, map[string]string{"version": currentVersion, "expires_in": version, "mode": channel})
}

func (a *App) NotifyUpdateStaged(ctx context.Context, version string) {
	message := fmt.Sprintf("Server update %s is staged and will apply after a restart.", version)
	a.notifyAdminsWithTemplate(ctx, "update_staged", "Update staged", message, map[string]string{"version": version})
}

func (a *App) NotifyUpdateFailed(ctx context.Context, version string) {
	message := fmt.Sprintf("Server update %s could not be staged. Review the server update log for details.", version)
	a.notifyAdminsWithTemplate(ctx, "update_failed", "Update failed", message, map[string]string{"version": version, "error": "The update could not be staged. Review the server update log for details."})
}

// NotifyUpdateRolledBack tells Server Admins which candidate failed and why.
func (a *App) NotifyUpdateRolledBack(ctx context.Context, previousVersion, attemptedVersion, failureStage, reason string) {
	message := fmt.Sprintf("Server update %s was rolled back to %s during %s: %s", attemptedVersion, previousVersion, failureStage, reason)
	cfg := a.configSnapshot()
	link := "/server/" + cfg.Server.AdminPath + "/settings"
	a.notifyAdminsWithTemplateDetails(ctx, "update_failed", "error", "Update failed", message, link, map[string]string{
		"version": attemptedVersion, "previous_version": previousVersion, "attempted_version": attemptedVersion,
		"failure_stage": failureStage, "reason": reason, "error": message,
	})
}

func (a *App) notifyAdminsWithTemplate(ctx context.Context, event, title, message string, variables map[string]string) {
	cfg := a.configSnapshot()
	link := "/server/" + cfg.Server.AdminPath + "/settings"
	kind := "info"
	if event == "update_failed" {
		kind = "error"
	}
	a.notifyAdminsWithTemplateDetails(ctx, event, kind, title, message, link, variables)
}

func (a *App) notifyAdminsWithTemplateDetails(ctx context.Context, event, kind, title, message, link string, variables map[string]string) {
	cfg := a.configSnapshot()
	a.notifyAdmins(ctx, event, kind, title, message, link, false)
	if !a.emailConfigured() {
		return
	}
	appURL, absolute := a.BuildAbsoluteURL(nil, "/")
	if !absolute {
		a.reportMissingPublicOrigin(ctx, "administrator notification email")
		return
	}
	fqdn := a.requestFQDN(nil)
	admins, err := a.Store.AdminNotificationRecipients(ctx)
	if err != nil {
		a.Logger.Warn("list notification recipients", "event", event, "error", err)
		return
	}
	for _, admin := range admins {
		if strings.TrimSpace(admin.Email) == "" {
			continue
		}
		preferences, err := a.Store.AdminPreferencesByIDWithEmailDefaults(ctx, admin.ID, cfg.Server.Notifications.Email.Events)
		if err != nil {
			a.Logger.Warn("read update notification preferences", "admin_id", admin.ID, "error", err)
			continue
		}
		if !preferences.Notifications.Email[event] {
			continue
		}
		mail, err := (emailTemplates{directory: a.EmailTemplateDir, logger: a.Logger}).messageWithVariables(
			event, "", admin.Email, admin.Username, "usenexus", appURL, fqdn, "", "", variables,
		)
		if err != nil {
			a.Logger.Warn("render notification email", "admin_id", admin.ID, "event", event, "error", err)
			continue
		}
		mail.To = admin.Email
		if err := a.sendEmail(ctx, mail); err != nil {
			a.Logger.Warn("notification email delivery failed", "admin_id", admin.ID, "event", event, "error", err)
		}
	}
}

func (a *App) notifyOtherAdminsOfLogin(ctx context.Context, actor store.Admin) {
	admins, err := a.Store.AdminNotificationRecipients(ctx)
	if err != nil {
		a.Logger.Error("list administrator login notification recipients", "error", err)
		return
	}
	link := "/server/" + a.configSnapshot().Server.AdminPath + "/notifications"
	message := actor.Username + " signed in to the server administration area."
	for _, admin := range admins {
		if admin.ID == actor.ID {
			continue
		}
		a.notifyAdmin(ctx, admin.ID, "admin.login", "info", "Administrator signed in", message, link, false)
	}
}

func (a *App) notifyAdmin(ctx context.Context, adminID, event, kind, title, message, link string, allowEmail bool) {
	admin, err := a.Store.AdminByID(ctx, adminID)
	if err != nil {
		a.Logger.Error("load administrator notification recipient", "admin_id", adminID, "error", err)
		return
	}
	preferences, err := a.Store.AdminPreferencesByIDWithEmailDefaults(ctx, admin.ID, a.configSnapshot().Server.Notifications.Email.Events)
	if err != nil {
		a.Logger.Error("read administrator notification preferences", "admin_id", admin.ID, "error", err)
		return
	}
	if preferences.Notifications.WebUI[event] {
		if _, err := a.Store.CreateAdminNotification(ctx, admin.ID, store.NotificationInput{Type: kind, Title: title, Message: message, Link: link}); err != nil {
			a.Logger.Error("create administrator notification", "admin_id", admin.ID, "event", event, "error", err)
		}
	}
	if allowEmail && a.emailConfigured() && preferences.Notifications.Email[event] && strings.TrimSpace(admin.Email) != "" {
		a.sendNotificationEmail(ctx, admin.Email, event, title, message)
	}
}

func (a *App) notifyUser(ctx context.Context, user store.User, event, kind, title, message, link string, allowEmail bool) {
	preferences, err := a.Store.UserNotificationPreferences(ctx, user.ID)
	if err != nil {
		a.Logger.Error("read user notification preferences", "user_id", user.ID, "error", err)
		return
	}
	if preferences.WebUI[event] {
		if _, err := a.Store.CreateUserNotification(ctx, user.ID, store.NotificationInput{Type: kind, Title: title, Message: message, Link: link}); err != nil {
			a.Logger.Error("create user notification", "user_id", user.ID, "event", event, "error", err)
		}
	}
	if !allowEmail || !a.emailConfigured() || !preferences.Email[event] {
		return
	}
	recipient := ""
	if user.NotificationEmailVerified {
		recipient = user.NotificationEmail
	}
	if recipient == "" && user.Verified {
		recipient = user.Email
	}
	if recipient != "" {
		a.sendNotificationEmail(ctx, recipient, event, title, message)
	}
}

func (a *App) notifyUserLoginIfNew(ctx context.Context, r *http.Request, user store.User) {
	ip := a.clientIP(r)
	device := strings.TrimSpace(r.UserAgent())
	sessions, err := a.Store.ListUserSessions(ctx, user.ID, time.Now())
	if err != nil {
		a.Logger.Warn("list prior user sessions for login alert", "user_id", user.ID, "error", err)
		return
	}
	knownIP, knownDevice := false, device == ""
	for _, session := range sessions {
		knownIP = knownIP || session.IPAddress == ip
		knownDevice = knownDevice || session.UserAgent == device
	}
	if len(sessions) > 0 && knownIP && knownDevice {
		return
	}
	if ip == "" && device == "" {
		return
	}

	loggedAt := time.Now().UTC()
	message := fmt.Sprintf("A new login was detected. Time: %s. IP address: %s. Device: %s.", loggedAt.Format(time.RFC3339), ip, device)
	link := "/users/security/sessions"
	a.notifyUser(ctx, user, "login_alert", "security", "New login detected", message, link, false)

	preferences, err := a.Store.UserNotificationPreferences(ctx, user.ID)
	if err != nil {
		a.Logger.Warn("read user login alert email preferences", "user_id", user.ID, "error", err)
		return
	}
	if !a.emailConfigured() || !preferences.Email["login_alert"] {
		return
	}
	recipient := ""
	if user.NotificationEmailVerified {
		recipient = user.NotificationEmail
	}
	if recipient == "" && user.Verified {
		recipient = user.Email
	}
	if recipient == "" {
		return
	}
	appURL, absolute := a.BuildAbsoluteURL(r, "/")
	if !absolute {
		a.warnMissingPublicOrigin(r, "login alert email")
		return
	}
	device = truncateNotificationText(device, 256)
	email, err := (emailTemplates{directory: a.EmailTemplateDir, logger: a.Logger}).messageWithVariables(
		"login_alert", "", recipient, user.Username, "usenexus", appURL, a.requestFQDN(r), "", ip,
		map[string]string{"device": device, "location": "", "time": loggedAt.Format(time.RFC3339)},
	)
	if err != nil {
		a.Logger.Warn("render user login alert email", "user_id", user.ID, "error", err)
		return
	}
	email.To = recipient
	if err := a.sendEmail(ctx, email); err != nil {
		a.Logger.Warn("user login alert email delivery failed", "user_id", user.ID, "error", err)
	}
}

func truncateNotificationText(value string, max int) string {
	runes := []rune(value)
	if len(runes) > max {
		return string(runes[:max])
	}
	return value
}

func (a *App) notifyRecoveryKeyUsed(ctx context.Context, accountType, accountID string, remaining int) {
	title := "Recovery key used"
	message := "A recovery key was used to sign in. " + recoveryKeyRemainingMessage(remaining)
	switch accountType {
	case "admin":
		admin, err := a.Store.AdminByID(ctx, accountID)
		if err != nil {
			a.Logger.Warn("load administrator for recovery-key notification", "admin_id", accountID, "error", err)
			return
		}
		link := "/server/" + a.configSnapshot().Server.AdminPath + "/" + admin.Username + "/profile/security"
		a.notifyAdmin(ctx, admin.ID, "recovery_key_used", "security", title, message, link, true)
		if remaining >= 0 && remaining <= 3 {
			a.notifyAdmin(ctx, admin.ID, "recovery_keys_low", "security", "Recovery keys running low", "Only "+recoveryKeyRemainingMessage(remaining)+" Regenerate your recovery keys to restore your backup access.", link, true)
		}
	case "user":
		user, err := a.Store.UserByID(ctx, accountID)
		if err != nil {
			a.Logger.Warn("load user for recovery-key notification", "user_id", accountID, "error", err)
			return
		}
		a.notifyUser(ctx, user, "recovery_key_used", "security", title, message, "/users/security", true)
		if remaining >= 0 && remaining <= 3 {
			a.notifyUser(ctx, user, "recovery_keys_low", "security", "Recovery keys running low", "Only "+recoveryKeyRemainingMessage(remaining)+" Regenerate your recovery keys to restore your backup access.", "/users/security", true)
		}
	}
}

func recoveryKeyRemainingMessage(remaining int) string {
	if remaining == 1 {
		return "1 recovery key remains."
	}
	return fmt.Sprintf("%d recovery keys remain.", remaining)
}

func (a *App) sendNotificationEmail(ctx context.Context, recipient, event, title, message string) {
	if err := a.sendEmail(ctx, service.EmailMessage{To: recipient, Subject: title, Text: message}); err != nil {
		a.Logger.Warn("notification email delivery failed", "event", event, "error", err)
	}
}

func (a *App) runBackupNotificationTask(ctx context.Context, taskName string, run func(context.Context, string) error) error {
	err := run(ctx, taskName)
	if err != nil {
		a.notifyAdmins(ctx, "backup_failed", "error", "Backup failed", "The scheduled backup could not be created. Review the backup page for details.", "/server/"+a.configSnapshot().Server.AdminPath+"/backup", true)
		return err
	}
	a.notifyAdmins(ctx, "backup_complete", "success", "Backup completed", "The scheduled backup was created successfully.", "/server/"+a.configSnapshot().Server.AdminPath+"/backup", true)
	return nil
}

func (a *App) notifyServerCertificateRenewalFailure(ctx context.Context) {
	a.notifyAdmins(ctx, "ssl_renewal_failed", "error", "SSL certificate renewal failed", "The server certificate could not be renewed. Review SSL settings and scheduler details.", "/server/"+a.configSnapshot().Server.AdminPath+"/ssl", true)
}

func (a *App) notifyScheduledTaskFailure(ctx context.Context, taskName string) {
	if taskName == "backup_daily" || taskName == "backup_hourly" || taskName == "ssl_renewal" {
		return
	}
	a.notifyAdmins(ctx, "scheduler_error", "error", "Scheduled task failed", "A scheduled task failed. Review the scheduler page for task details.", "/server/"+a.configSnapshot().Server.AdminPath+"/scheduler", true)
}
