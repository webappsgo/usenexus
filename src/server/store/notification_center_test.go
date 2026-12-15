package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func openNotificationTestStore(t *testing.T) *Store {
	t.Helper()
	data, err := Open(context.Background(), "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := data.Close(); err != nil {
			t.Errorf("close notification store: %v", err)
		}
	})
	return data
}

func TestAdminNotificationsAreOwnerScopedAndReadOperationsWork(t *testing.T) {
	ctx := context.Background()
	data := openNotificationTestStore(t)
	first, err := data.CreateAdminNotification(ctx, "11", NotificationInput{Type: "warning", Title: "Certificate", Message: "Expires soon", Link: "/server/admin/ssl"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := data.CreateAdminNotification(ctx, "12", NotificationInput{Type: "success", Title: "Backup", Message: "Finished"}); err != nil {
		t.Fatal(err)
	}
	items, err := data.ListAdminNotifications(ctx, "11", false)
	if err != nil || len(items) != 1 || items[0].ID != first.ID || items[0].Read {
		t.Fatalf("admin notification list = %+v, %v", items, err)
	}
	if count, err := data.UnreadAdminNotificationCount(ctx, "11"); err != nil || count != 1 {
		t.Fatalf("unread count = %d, %v", count, err)
	}
	if changed, err := data.MarkAdminNotificationRead(ctx, "12", first.ID); err != nil || changed {
		t.Fatalf("cross-owner read = %v, %v; want false, nil", changed, err)
	}
	if changed, err := data.MarkAdminNotificationRead(ctx, "11", first.ID); err != nil || !changed {
		t.Fatalf("owned read = %v, %v; want true, nil", changed, err)
	}
	if changed, err := data.MarkAdminNotificationRead(ctx, "11", first.ID); err != nil || changed {
		t.Fatalf("repeated read = %v, %v; want false, nil", changed, err)
	}
	if count, err := data.UnreadAdminNotificationCount(ctx, "11"); err != nil || count != 0 {
		t.Fatalf("unread count after read = %d, %v", count, err)
	}
	if err := data.MarkAllAdminNotificationsRead(ctx, "12"); err != nil {
		t.Fatal(err)
	}
	if err := data.ClearAdminNotifications(ctx, "11"); err != nil {
		t.Fatal(err)
	}
	items, err = data.ListAdminNotifications(ctx, "11", false)
	if err != nil || len(items) != 0 {
		t.Fatalf("cleared owner notifications = %+v, %v", items, err)
	}
	items, err = data.ListAdminNotifications(ctx, "12", false)
	if err != nil || len(items) != 1 || !items[0].Read {
		t.Fatalf("other owner notifications changed = %+v, %v", items, err)
	}
}

func TestUserNotificationsAreOwnerScoped(t *testing.T) {
	ctx := context.Background()
	data := openNotificationTestStore(t)
	created, err := data.CreateUserNotification(ctx, 21, NotificationInput{Type: "security", Title: "Password changed", Message: "Your password was changed."})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := data.CreateUserNotification(ctx, 22, NotificationInput{Type: "info", Title: "Profile updated", Message: "Your profile was updated."}); err != nil {
		t.Fatal(err)
	}
	items, err := data.ListUserNotifications(ctx, 21, true)
	if err != nil || len(items) != 1 || items[0].ID != created.ID {
		t.Fatalf("unread user notifications = %+v, %v", items, err)
	}
	if changed, err := data.MarkUserNotificationRead(ctx, 22, created.ID); err != nil || changed {
		t.Fatalf("cross-owner read = %v, %v; want false, nil", changed, err)
	}
	if err := data.MarkAllUserNotificationsRead(ctx, 21); err != nil {
		t.Fatal(err)
	}
	if count, err := data.UnreadUserNotificationCount(ctx, 21); err != nil || count != 0 {
		t.Fatalf("unread count after mark-all = %d, %v", count, err)
	}
	if err := data.ClearUserNotifications(ctx, 21); err != nil {
		t.Fatal(err)
	}
	items, err = data.ListUserNotifications(ctx, 21, false)
	if err != nil || len(items) != 0 {
		t.Fatalf("cleared user notifications = %+v, %v", items, err)
	}
	items, err = data.ListUserNotifications(ctx, 22, false)
	if err != nil || len(items) != 1 {
		t.Fatalf("other user notifications changed = %+v, %v", items, err)
	}
}

func TestCreateNotificationValidatesFieldsAndCapsOwnerHistory(t *testing.T) {
	ctx := context.Background()
	data := openNotificationTestStore(t)
	invalid := []NotificationInput{
		{Type: "urgent", Title: "Title", Message: "Message"},
		{Type: "info", Title: "", Message: "Message"},
		{Type: "info", Title: "Title", Message: ""},
		{Type: "info", Title: "Title", Message: "Message", Link: "/one\nLocation: https://elsewhere.test"},
	}
	for _, input := range invalid {
		if _, err := data.CreateAdminNotification(ctx, "31", input); err == nil {
			t.Fatalf("invalid notification accepted: %+v", input)
		}
	}
	base := time.Now().UTC().Add(-time.Hour)
	for i := 0; i < 102; i++ {
		id := fmt.Sprintf("notif-seed-%03d", i)
		_, err := data.usersWriteDB.ExecContext(ctx, `INSERT INTO admin_notifications (id, admin_id, type, title, message, created_at) VALUES (?, ?, 'info', ?, 'seeded', ?)`, id, 31, id, base.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatalf("seed notification %d: %v", i, err)
		}
	}
	created, err := data.CreateAdminNotification(ctx, "31", NotificationInput{Type: "success", Title: "Current", Message: "Current notification"})
	if err != nil {
		t.Fatal(err)
	}
	items, err := data.ListAdminNotifications(ctx, "31", false)
	if err != nil || len(items) != maxNotificationsPerOwner {
		t.Fatalf("capped notification history = %d records, %v", len(items), err)
	}
	if items[0].ID != created.ID {
		t.Fatalf("newest notification ID = %q, want %q", items[0].ID, created.ID)
	}
	for _, item := range items {
		if item.ID == "notif-seed-000" || item.ID == "notif-seed-001" || item.ID == "notif-seed-002" {
			t.Fatalf("old notification survived cap: %q", item.ID)
		}
	}
}

func TestPruneNotificationsUsesRetentionDays(t *testing.T) {
	ctx := context.Background()
	data := openNotificationTestStore(t)
	admin, err := data.CreateAdminNotification(ctx, "41", NotificationInput{Type: "warning", Title: "Old admin notice", Message: "Old"})
	if err != nil {
		t.Fatal(err)
	}
	user, err := data.CreateUserNotification(ctx, 42, NotificationInput{Type: "info", Title: "Old user notice", Message: "Old"})
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-31 * 24 * time.Hour)
	if _, err := data.usersWriteDB.ExecContext(ctx, `UPDATE admin_notifications SET created_at = ? WHERE id = ?`, old, admin.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := data.usersWriteDB.ExecContext(ctx, `UPDATE user_notifications SET created_at = ? WHERE id = ?`, old, user.ID); err != nil {
		t.Fatal(err)
	}
	if err := data.PruneNotifications(ctx, 30); err != nil {
		t.Fatal(err)
	}
	admins, err := data.ListAdminNotifications(ctx, "41", false)
	if err != nil || len(admins) != 0 {
		t.Fatalf("expired admin notifications = %+v, %v", admins, err)
	}
	users, err := data.ListUserNotifications(ctx, 42, false)
	if err != nil || len(users) != 0 {
		t.Fatalf("expired user notifications = %+v, %v", users, err)
	}
	for _, days := range []int{0, 3651} {
		if err := data.PruneNotifications(ctx, days); err == nil {
			t.Fatalf("retention %d days was accepted", days)
		}
	}
}
