package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type notificationEmailCapture struct {
	messages []service.EmailMessage
}

func (s *notificationEmailCapture) Configured() bool           { return true }
func (s *notificationEmailCapture) Test(context.Context) error { return nil }
func (s *notificationEmailCapture) Send(_ context.Context, message service.EmailMessage) error {
	s.messages = append(s.messages, message)
	return nil
}

func TestNotifyAdminsHonorsPerOwnerChannelPreferences(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test store: %v", err)
		}
	})
	for _, username := range []string{"notice-enabled", "notice-disabled"} {
		if err := database.CreateAdmin(ctx, store.Admin{Username: username, Email: username + "@example.test", PasswordHash: "unused"}); err != nil {
			t.Fatal(err)
		}
	}
	disabled, err := database.AdminByUsername(ctx, "notice-disabled")
	if err != nil {
		t.Fatal(err)
	}
	preferences, err := database.AdminPreferencesByID(ctx, disabled.ID)
	if err != nil {
		t.Fatal(err)
	}
	preferences.Notifications.WebUI["backup_complete"] = false
	preferences.Notifications.Email["backup_complete"] = true
	if err := database.SaveAdminPreferences(ctx, disabled.ID, preferences); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	sender := &notificationEmailCapture{}
	app.setEmailSender(sender)

	app.notifyAdmins(ctx, "backup_complete", "success", "Backup completed", "A verified backup was created.", "/server/administration/backup", true)

	disabledItems, err := database.ListAdminNotifications(ctx, disabled.ID, false)
	if err != nil || len(disabledItems) != 0 {
		t.Fatalf("notifications for disabled owner = %+v, %v; want none", disabledItems, err)
	}
	enabled, err := database.AdminByUsername(ctx, "notice-enabled")
	if err != nil {
		t.Fatal(err)
	}
	enabledItems, err := database.ListAdminNotifications(ctx, enabled.ID, false)
	if err != nil || len(enabledItems) != 1 || enabledItems[0].Title != "Backup completed" {
		t.Fatalf("notifications for enabled owner = %+v, %v; want one backup notice", enabledItems, err)
	}
	if len(sender.messages) != 1 || sender.messages[0].To != disabled.Email {
		t.Fatalf("notification email deliveries = %+v; want one message to the enabled email recipient", sender.messages)
	}
}

func TestUpdateAvailableUsesEmbeddedEmailTemplateAndAdminNotice(t *testing.T) {
	t.Setenv("DOMAIN", "usenexus.example.com")
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.CreatePrimaryAdmin(ctx, store.Admin{Username: "update-admin", Email: "admin@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(ctx, "update-admin")
	if err != nil {
		t.Fatal(err)
	}
	preferences, err := database.AdminPreferencesByID(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"update_available", "update_staged", "update_failed"} {
		preferences.Notifications.Email[event] = true
		preferences.Notifications.WebUI[event] = true
	}
	if err := database.SaveAdminPreferences(ctx, admin.ID, preferences); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	sender := &notificationEmailCapture{}
	app.setEmailSender(sender)
	app.NotifyUpdateAvailable(ctx, "v1.0.0", "v1.1.0", "stable", "usenexus --update yes")
	app.NotifyUpdateStaged(ctx, "v1.1.0")
	app.NotifyUpdateFailed(ctx, "v1.2.0")
	app.NotifyUpdateRolledBack(ctx, "v1.1.0", "v1.2.0", "readiness", "candidate did not report a matching readiness marker")
	if len(sender.messages) != 4 {
		t.Fatalf("update notification emails = %+v; want one for each lifecycle event", sender.messages)
	}
	message := sender.messages[0]
	if message.To != admin.Email {
		t.Fatalf("update notification recipient = %q; want %q", message.To, admin.Email)
	}
	for _, expected := range []string{"v1.0.0", "v1.1.0", "stable"} {
		if !strings.Contains(message.Text, expected) {
			t.Errorf("update email omitted %q: %s", expected, message.Text)
		}
	}
	if !strings.Contains(sender.messages[1].Text, "v1.1.0") || !strings.Contains(sender.messages[2].Text, "v1.2.0") {
		t.Fatalf("staged/failed update template values = %+v", sender.messages[1:])
	}
	rollbackMessage := sender.messages[3].Text
	for _, expected := range []string{"v1.1.0", "v1.2.0", "readiness", "matching readiness marker"} {
		if !strings.Contains(rollbackMessage, expected) {
			t.Errorf("rollback notification omitted %q: %s", expected, rollbackMessage)
		}
	}
	for _, path := range []string{"/usr/local/", "/root/", "/tmp/"} {
		if strings.Contains(rollbackMessage, path) {
			t.Errorf("rollback notification exposed a filesystem path: %s", rollbackMessage)
		}
	}
	notifications, err := database.ListAdminNotifications(ctx, admin.ID, false)
	if err != nil || len(notifications) != 4 {
		t.Fatalf("update notification center item = %+v, %v", notifications, err)
	}
	failedFound := false
	for _, item := range notifications {
		failedFound = failedFound || item.Type == "error" && strings.Contains(item.Message, "v1.2.0")
	}
	if !failedFound {
		t.Fatalf("update failure notification missing error severity: %+v", notifications)
	}
}

func TestNotifyAdminKeepsAccountSecurityEventOwnerScoped(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test store: %v", err)
		}
	})
	for _, username := range []string{"token-owner", "token-other"} {
		if err := database.CreateAdmin(ctx, store.Admin{Username: username, Email: username + "@example.test", PasswordHash: "unused"}); err != nil {
			t.Fatal(err)
		}
	}
	owner, err := database.AdminByUsername(ctx, "token-owner")
	if err != nil {
		t.Fatal(err)
	}
	other, err := database.AdminByUsername(ctx, "token-other")
	if err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	sender := &notificationEmailCapture{}
	app.setEmailSender(sender)

	app.notifyAdmin(ctx, owner.ID, "token_regenerated", "security", "Administrator API token rotated", "A token was rotated for this account.", "/server/administration/security/tokens", true)

	ownerItems, err := database.ListAdminNotifications(ctx, owner.ID, false)
	if err != nil || len(ownerItems) != 1 {
		t.Fatalf("owner security notifications = %+v, %v; want one", ownerItems, err)
	}
	otherItems, err := database.ListAdminNotifications(ctx, other.ID, false)
	if err != nil || len(otherItems) != 0 {
		t.Fatalf("other administrator security notifications = %+v, %v; want none", otherItems, err)
	}
	if len(sender.messages) != 1 || sender.messages[0].To != owner.Email {
		t.Fatalf("security email deliveries = %+v; want only the account owner", sender.messages)
	}
}

func TestNotifyOtherAdminsOfLoginExcludesSigningInAdministrator(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test store: %v", err)
		}
	})
	for _, username := range []string{"login-actor", "login-observer"} {
		if err := database.CreateAdmin(ctx, store.Admin{Username: username, Email: username + "@example.test", PasswordHash: "unused"}); err != nil {
			t.Fatal(err)
		}
	}
	actor, err := database.AdminByUsername(ctx, "login-actor")
	if err != nil {
		t.Fatal(err)
	}
	observer, err := database.AdminByUsername(ctx, "login-observer")
	if err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.notifyOtherAdminsOfLogin(ctx, actor)

	actorItems, err := database.ListAdminNotifications(ctx, actor.ID, false)
	if err != nil || len(actorItems) != 0 {
		t.Fatalf("signing-in administrator notifications = %+v, %v; want none", actorItems, err)
	}
	observerItems, err := database.ListAdminNotifications(ctx, observer.ID, false)
	if err != nil || len(observerItems) != 1 || observerItems[0].Type != "info" || observerItems[0].Title != "Administrator signed in" {
		t.Fatalf("other administrator notifications = %+v, %v; want one login notice", observerItems, err)
	}
}

func TestNotifyUserUsesVerifiedAddressAndRequiredSecurityDefaults(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test store: %v", err)
		}
	})
	if err := database.CreateUser(ctx, store.User{Username: "security-notice", Email: "account@example.test", NotificationEmail: "alerts@example.test", NotificationEmailVerified: true, PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "security-notice")
	if err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	sender := &notificationEmailCapture{}
	app.setEmailSender(sender)

	app.notifyUser(ctx, user, "password_changed", "security", "Password changed", "Your password was changed.", "/users/security/password", true)

	items, err := database.ListUserNotifications(ctx, user.ID, false)
	if err != nil || len(items) != 1 || items[0].Type != "security" {
		t.Fatalf("security notifications = %+v, %v; want one security notice", items, err)
	}
	if len(sender.messages) != 1 || sender.messages[0].To != user.NotificationEmail {
		t.Fatalf("notification email deliveries = %+v; want the verified notification address", sender.messages)
	}
}

func TestScheduledBackupAndGenericFailuresCreateDistinctNotifications(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test store: %v", err)
		}
	})
	if err := database.CreateAdmin(ctx, store.Admin{Username: "scheduled-notice", Email: "scheduled@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(ctx, "scheduled-notice")
	if err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))

	if err := app.runBackupNotificationTask(ctx, "backup_daily", func(context.Context, string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	wantFailure := errors.New("backup failed")
	if err := app.runBackupNotificationTask(ctx, "backup_hourly", func(context.Context, string) error { return wantFailure }); !errors.Is(err, wantFailure) {
		t.Fatalf("backup task error = %v; want original error", err)
	}
	app.notifyScheduledTaskFailure(ctx, "backup_daily")
	app.notifyScheduledTaskFailure(ctx, "geoip_update")

	items, err := database.ListAdminNotifications(ctx, admin.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 {
		t.Fatalf("scheduled notifications = %+v; want backup success, backup failure, and generic task failure", items)
	}
	wantTitles := map[string]bool{"Backup completed": false, "Backup failed": false, "Scheduled task failed": false}
	for _, item := range items {
		if _, ok := wantTitles[item.Title]; !ok {
			t.Errorf("unexpected scheduled notification title %q", item.Title)
			continue
		}
		wantTitles[item.Title] = true
	}
	for title, found := range wantTitles {
		if !found {
			t.Errorf("missing scheduled notification %q", title)
		}
	}
}

func TestRecoveryKeyLowNotificationsFireForEachRemainingCountThroughZero(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test store: %v", err)
		}
	})
	if err := database.CreateAdmin(ctx, store.Admin{Username: "low-key-admin", Email: "low-admin@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	admin, err := database.AdminByUsername(ctx, "low-key-admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "low-key-user", Email: "low-user@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "low-key-user")
	if err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	for _, remaining := range []int{4, 3, 2, 1, 0} {
		app.notifyRecoveryKeyUsed(ctx, "admin", admin.ID, remaining)
		app.notifyRecoveryKeyUsed(ctx, "user", user.ID, remaining)
	}
	for _, owner := range []struct {
		name string
		list func(context.Context, any, bool) ([]store.Notification, error)
		id   string
	}{{"admin", func(ctx context.Context, id any, unread bool) ([]store.Notification, error) {
		return database.ListAdminNotifications(ctx, id.(string), unread)
	}, admin.ID}, {"user", database.ListUserNotifications, user.ID}} {
		items, err := owner.list(ctx, owner.id, false)
		if err != nil {
			t.Fatal(err)
		}
		lowCount := 0
		for _, item := range items {
			if item.Title == "Recovery keys running low" {
				lowCount++
			}
		}
		if lowCount != 4 {
			t.Errorf("%s low-key notices = %d; want one each at 3, 2, 1, and 0 remaining", owner.name, lowCount)
		}
	}
}

func TestUserLoginAlertTriggersForNewIPOrDeviceAndUsesTemplate(t *testing.T) {
	for _, test := range []struct {
		name       string
		priorIP    string
		priorAgent string
		currentIP  string
		currentUA  string
		wantAlert  bool
	}{
		{name: "first login", currentIP: "192.0.2.10", currentUA: "Browser/1", wantAlert: true},
		{name: "new IP", priorIP: "192.0.2.10", priorAgent: "Browser/1", currentIP: "192.0.2.11", currentUA: "Browser/1", wantAlert: true},
		{name: "new device", priorIP: "192.0.2.10", priorAgent: "Browser/1", currentIP: "192.0.2.10", currentUA: "Browser/2", wantAlert: true},
		{name: "known IP and device", priorIP: "192.0.2.10", priorAgent: "Browser/1", currentIP: "192.0.2.10", currentUA: "Browser/1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			app := newPreferenceTestApp(t)
			ctx := t.Context()
			if err := app.Store.CreateUser(ctx, store.User{Username: "login-alert", Email: "account@example.test", NotificationEmail: "alerts@example.test", NotificationEmailVerified: true, PasswordHash: "unused", Verified: true}); err != nil {
				t.Fatal(err)
			}
			user, err := app.Store.UserByUsername(ctx, "login-alert")
			if err != nil {
				t.Fatal(err)
			}
			if test.priorIP != "" || test.priorAgent != "" {
				if err := app.Store.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken("prior-session"), CSRFHash: service.HashToken("prior-csrf"), UserID: user.ID, IPAddress: test.priorIP, UserAgent: test.priorAgent, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
					t.Fatal(err)
				}
			}
			sender := &notificationEmailCapture{}
			app.setEmailSender(sender)
			request := httptest.NewRequest("GET", "/users", nil)
			request.RemoteAddr = test.currentIP + ":4321"
			request.Header.Set("User-Agent", test.currentUA)
			app.notifyUserLoginIfNew(ctx, request, user)

			notifications, err := app.Store.ListUserNotifications(ctx, user.ID, false)
			if err != nil {
				t.Fatal(err)
			}
			wantCount := 0
			if test.wantAlert {
				wantCount = 1
			}
			if len(notifications) != wantCount || len(sender.messages) != wantCount {
				t.Fatalf("login alerts = %d notifications and %d emails; want %d", len(notifications), len(sender.messages), wantCount)
			}
			if test.wantAlert {
				if notifications[0].Title != "New login detected" || !strings.Contains(sender.messages[0].Text, test.currentIP) || !strings.Contains(sender.messages[0].Text, test.currentUA) || sender.messages[0].To != user.NotificationEmail {
					t.Fatalf("login alert did not use current origin and verified destination: notice=%+v email=%+v", notifications[0], sender.messages[0])
				}
			}
		})
	}
}
