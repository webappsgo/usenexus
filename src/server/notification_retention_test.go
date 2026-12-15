package server

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestScheduledNotificationCleanupUsesConfiguredRetention(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close test store: %v", err)
		}
	})
	admin := store.Admin{Username: "retention-admin", Email: "retention@example.test", PasswordHash: "unused"}
	if err := database.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	admin, err = database.AdminByUsername(ctx, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	old, err := database.CreateAdminNotification(ctx, admin.ID, store.NotificationInput{Type: "warning", Title: "Old notice", Message: "This notice expires."})
	if err != nil {
		t.Fatal(err)
	}
	current, err := database.CreateAdminNotification(ctx, admin.ID, store.NotificationInput{Type: "info", Title: "Current notice", Message: "This notice remains."})
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, database.Bind("UPDATE admin_notifications SET created_at = ? WHERE id = ?"), time.Now().UTC().Add(-48*time.Hour), old.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Server.Notifications.RetentionDays = 1
	app := New(cfg, database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	if err := app.cleanupNotifications(ctx); err != nil {
		t.Fatal(err)
	}
	items, err := database.ListAdminNotifications(ctx, admin.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].ID != current.ID {
		t.Fatalf("notifications after cleanup = %+v; want only %q", items, current.ID)
	}
}
