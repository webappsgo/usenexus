package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestEmailCommandConfirmationAppliesOnlyAfterSingleUseConfirmation(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "email-command.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, User{Username: "email-command", Email: "commands@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "email-command")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateGroup(ctx, Group{Name: "comp.email-command", Visibility: "public", Posting: "open"}); err != nil {
		t.Fatal(err)
	}
	group, err := database.GroupByName(ctx, "comp.email-command")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := database.CreateEmailCommandConfirmation(ctx, user.ID, group.ID, "subscribe", "realtime", "subscribe-token", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.SubscriptionByUserGroup(ctx, user.ID, group.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("subscription changed before confirmation: %v", err)
	}
	command, err := database.ConfirmEmailCommand(ctx, "subscribe-token", now)
	if err != nil || command.Action != "subscribe" || command.DeliveryMode != "realtime" {
		t.Fatalf("confirmed command = %+v, %v", command, err)
	}
	subscription, err := database.SubscriptionByUserGroup(ctx, user.ID, group.ID)
	if err != nil || !subscription.Confirmed || subscription.DeliveryMode != "realtime" {
		t.Fatalf("confirmed subscription = %+v, %v", subscription, err)
	}
	if _, err := database.ConfirmEmailCommand(ctx, "subscribe-token", now); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("reused confirmation token error = %v", err)
	}
	if err := database.CreateEmailCommandConfirmation(ctx, user.ID, group.ID, "digest", "", "digest-token", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ConfirmEmailCommand(ctx, "digest-token", now); err != nil {
		t.Fatal(err)
	}
	subscription, err = database.SubscriptionByUserGroup(ctx, user.ID, group.ID)
	if err != nil || subscription.DeliveryMode != "digest" {
		t.Fatalf("digest subscription = %+v, %v", subscription, err)
	}
	if err := database.CreateEmailCommandConfirmation(ctx, user.ID, group.ID, "unsubscribe", "", "unsubscribe-token", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.SubscriptionByUserGroup(ctx, user.ID, group.ID); err != nil {
		t.Fatalf("subscription disappeared before unsubscribe confirmation: %v", err)
	}
	if _, err := database.ConfirmEmailCommand(ctx, "unsubscribe-token", now); err != nil {
		t.Fatal(err)
	}
	if _, err := database.SubscriptionByUserGroup(ctx, user.ID, group.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("subscription remains after confirmed unsubscribe: %v", err)
	}
}

func TestEmailCommandConfirmationRejectsExpiredAndInvalidRequests(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "email-command-expired.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, User{Username: "expired-command", Email: "expired@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "expired-command")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateGroup(ctx, Group{Name: "comp.expired-command", Visibility: "public", Posting: "open"}); err != nil {
		t.Fatal(err)
	}
	group, err := database.GroupByName(ctx, "comp.expired-command")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := database.CreateEmailCommandConfirmation(ctx, user.ID, group.ID, "subscribe", "realtime", "expired-token", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ConfirmEmailCommand(ctx, "expired-token", now.Add(2*time.Minute)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expired confirmation error = %v", err)
	}
	if err := database.CleanupExpiredTokens(ctx, now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	var pending int
	if err := database.usersRead().QueryRowContext(ctx, `SELECT COUNT(*) FROM email_command_confirmations WHERE token_hash = 'expired-token'`).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("expired email command cleanup count = %d, %v", pending, err)
	}
	if err := database.CreateEmailCommandConfirmation(ctx, user.ID, group.ID, "remove-everything", "", "invalid-token", now.Add(time.Hour)); err == nil {
		t.Fatal("invalid email command action was accepted")
	}
}

func TestDeletingGroupRemovesEmailCommandConfirmations(t *testing.T) {
	ctx := context.Background()
	database, err := Open(ctx, "sqlite", "", filepath.Join(t.TempDir(), "email-command-delete.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateGroup(ctx, Group{Name: "comp.email-command-delete", Visibility: "public", Posting: "open"}); err != nil {
		t.Fatal(err)
	}
	group, err := database.GroupByName(ctx, "comp.email-command-delete")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.usersWriteDB.ExecContext(ctx, database.Bind(`INSERT INTO email_command_confirmations (token_hash, user_id, group_id, action, expires_at) VALUES ('pending-delete', 'user', ?, 'subscribe', ?)`), group.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := database.DeleteGroup(ctx, group.Name); err != nil {
		t.Fatal(err)
	}
	var pending int
	if err := database.usersRead().QueryRowContext(ctx, `SELECT COUNT(*) FROM email_command_confirmations WHERE group_id = ?`, group.ID).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("deleted group retained email command confirmations: count=%d error=%v", pending, err)
	}
}
