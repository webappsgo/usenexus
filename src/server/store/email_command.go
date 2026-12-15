package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type EmailCommandConfirmation struct {
	UserID       string
	GroupID      string
	Action       string
	DeliveryMode string
	Applied      bool
}

func (s *Store) CreateEmailCommandConfirmation(ctx context.Context, userID, groupID, action, deliveryMode, tokenHash string, expiresAt time.Time) error {
	if userID == "" || groupID == "" || tokenHash == "" || !expiresAt.After(time.Now()) {
		return errors.New("email command confirmation is incomplete")
	}
	if action != "subscribe" && action != "unsubscribe" && action != "digest" {
		return errors.New("email command action is invalid")
	}
	if action == "subscribe" && !validDeliveryMode(deliveryMode) {
		return errors.New("email command delivery mode is invalid")
	}
	group, err := s.GroupByID(ctx, groupID)
	if err != nil {
		return fmt.Errorf("find email command group: %w", err)
	}
	if group.Visibility != "public" {
		return errors.New("email commands cannot change private group membership")
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin email command confirmation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var activeUserID string
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT id FROM users WHERE id = ? AND verified = 1 AND suspended = 0`), userID).Scan(&activeUserID); err != nil {
		return fmt.Errorf("verify email command account: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM email_command_confirmations WHERE user_id = ? AND group_id = ?`), userID, groupID); err != nil {
		return fmt.Errorf("replace email command confirmation: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO email_command_confirmations (token_hash, user_id, group_id, action, delivery_mode, expires_at) VALUES (?, ?, ?, ?, ?, ?)`), tokenHash, userID, groupID, action, deliveryMode, expiresAt); err != nil {
		return fmt.Errorf("save email command confirmation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit email command confirmation: %w", err)
	}
	return nil
}

func (s *Store) ConfirmEmailCommand(ctx context.Context, tokenHash string, now time.Time) (EmailCommandConfirmation, error) {
	if tokenHash == "" {
		return EmailCommandConfirmation{}, sql.ErrNoRows
	}
	groupID, err := s.emailCommandGroup(ctx, tokenHash, now)
	if err != nil {
		return EmailCommandConfirmation{}, err
	}
	group, err := s.GroupByID(ctx, groupID)
	if err != nil {
		return EmailCommandConfirmation{}, fmt.Errorf("find confirmed email command group: %w", err)
	}
	if group.Visibility != "public" {
		return EmailCommandConfirmation{}, sql.ErrNoRows
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return EmailCommandConfirmation{}, fmt.Errorf("begin email command confirmation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var command EmailCommandConfirmation
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT user_id, group_id, action, delivery_mode FROM email_command_confirmations WHERE token_hash = ? AND expires_at > ?`), tokenHash, now).Scan(&command.UserID, &command.GroupID, &command.Action, &command.DeliveryMode); err != nil {
		return EmailCommandConfirmation{}, err
	}
	var activeUserID string
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT id FROM users WHERE id = ? AND verified = 1 AND suspended = 0`), command.UserID).Scan(&activeUserID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return EmailCommandConfirmation{}, sql.ErrNoRows
		}
		return EmailCommandConfirmation{}, fmt.Errorf("verify confirmed email command account: %w", err)
	}
	switch command.Action {
	case "subscribe":
		var subscriptionID string
		err := tx.QueryRowContext(ctx, s.Bind(`SELECT id FROM subscriptions WHERE user_id = ? AND group_id = ?`), command.UserID, command.GroupID).Scan(&subscriptionID)
		if errors.Is(err, sql.ErrNoRows) {
			subscriptionID, err = newID()
			if err != nil {
				return EmailCommandConfirmation{}, fmt.Errorf("generate email subscription id: %w", err)
			}
			if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, tag_preferences, confirmed) VALUES (?, ?, ?, ?, '[]', 1)`), subscriptionID, command.UserID, command.GroupID, command.DeliveryMode); err != nil {
				return EmailCommandConfirmation{}, fmt.Errorf("create email subscription: %w", err)
			}
			command.Applied = true
		} else if err != nil {
			return EmailCommandConfirmation{}, fmt.Errorf("find existing email subscription: %w", err)
		} else if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE subscriptions SET delivery_mode = ?, confirmed = 1 WHERE id = ?`), command.DeliveryMode, subscriptionID); err != nil {
			return EmailCommandConfirmation{}, fmt.Errorf("confirm existing email subscription: %w", err)
		} else {
			command.Applied = true
		}
	case "unsubscribe":
		if err := s.rehomeOutboundDeliveries(ctx, tx, command.GroupID, command.UserID); err != nil {
			return EmailCommandConfirmation{}, err
		}
		for _, query := range []string{
			`DELETE FROM digest_queue WHERE user_id = ? AND group_id = ?`,
			`DELETE FROM outbound_deliveries WHERE user_id = ? AND group_id = ?`,
			`DELETE FROM subscription_confirmations WHERE subscription_id IN (SELECT id FROM subscriptions WHERE user_id = ? AND group_id = ?)`,
		} {
			if _, err := tx.ExecContext(ctx, s.Bind(query), command.UserID, command.GroupID); err != nil {
				return EmailCommandConfirmation{}, fmt.Errorf("apply email unsubscribe command: %w", err)
			}
		}
		result, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM subscriptions WHERE user_id = ? AND group_id = ?`), command.UserID, command.GroupID)
		if err != nil {
			return EmailCommandConfirmation{}, fmt.Errorf("apply email unsubscribe command: %w", err)
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return EmailCommandConfirmation{}, fmt.Errorf("check email unsubscribe result: %w", err)
		}
		command.Applied = rows > 0
	case "digest":
		result, err := tx.ExecContext(ctx, s.Bind(`UPDATE subscriptions SET delivery_mode = 'digest' WHERE user_id = ? AND group_id = ? AND confirmed = 1`), command.UserID, command.GroupID)
		if err != nil {
			return EmailCommandConfirmation{}, fmt.Errorf("apply email digest command: %w", err)
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return EmailCommandConfirmation{}, fmt.Errorf("check email digest command result: %w", err)
		}
		command.Applied = rows > 0
	default:
		return EmailCommandConfirmation{}, errors.New("stored email command action is invalid")
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM email_command_confirmations WHERE token_hash = ?`), tokenHash); err != nil {
		return EmailCommandConfirmation{}, fmt.Errorf("consume email command confirmation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return EmailCommandConfirmation{}, fmt.Errorf("commit email command action: %w", err)
	}
	return command, nil
}

func (s *Store) emailCommandGroup(ctx context.Context, tokenHash string, now time.Time) (string, error) {
	var groupID string
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT group_id FROM email_command_confirmations WHERE token_hash = ? AND expires_at > ?`), tokenHash, now).Scan(&groupID)
	return groupID, err
}
