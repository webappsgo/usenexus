package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

type Subscription struct {
	ID               string    `json:"id"`
	UserID           string    `json:"user_id"`
	Username         string    `json:"username,omitempty"`
	GroupID          string    `json:"group_id"`
	GroupName        string    `json:"group_name,omitempty"`
	DeliveryMode     string    `json:"delivery_mode"`
	TagPreferences   []string  `json:"tag_preferences"`
	Confirmed        bool      `json:"confirmed"`
	RequestComment   string    `json:"comment,omitempty"`
	MembershipStatus string    `json:"status"`
	CreatedAt        time.Time `json:"created_at"`
}

type SubscriptionRequest struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Comment   string    `json:"comment,omitempty"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Store) CreatePendingSubscription(ctx context.Context, userID, groupID, deliveryMode, tags, tokenHash string, expiresAt time.Time) (Subscription, error) {
	return s.CreatePendingSubscriptionWithComment(ctx, userID, groupID, deliveryMode, tags, tokenHash, expiresAt, "")
}

func (s *Store) CreatePendingSubscriptionWithComment(ctx context.Context, userID, groupID, deliveryMode, tags, tokenHash string, expiresAt time.Time, comment string) (Subscription, error) {
	if userID == "" || groupID == "" || tokenHash == "" || !expiresAt.After(time.Now()) {
		return Subscription{}, errors.New("subscription confirmation is incomplete")
	}
	comment = strings.TrimSpace(comment)
	if !utf8.ValidString(comment) || utf8.RuneCountInString(comment) > 500 {
		return Subscription{}, errors.New("subscription request comment must be at most 500 characters")
	}
	if !validDeliveryMode(deliveryMode) {
		return Subscription{}, errors.New("subscription delivery mode is invalid")
	}
	if tags == "" {
		tags = "[]"
	}
	group, err := s.GroupByID(ctx, groupID)
	if err != nil {
		return Subscription{}, fmt.Errorf("find subscription group: %w", err)
	}
	if group.Visibility != "public" {
		return Subscription{}, errors.New("private groups do not accept subscription requests")
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return Subscription{}, fmt.Errorf("begin subscription: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var subscriptionID string
	err = tx.QueryRowContext(ctx, s.Bind(`SELECT id FROM subscriptions WHERE user_id = ? AND group_id = ?`), userID, groupID).Scan(&subscriptionID)
	if errors.Is(err, sql.ErrNoRows) {
		subscriptionID, err = newID()
		if err != nil {
			return Subscription{}, fmt.Errorf("generate subscription id: %w", err)
		}
		result, insertErr := tx.ExecContext(ctx, s.Bind(`INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, tag_preferences, confirmed, request_comment, membership_status) SELECT ?, id, ?, ?, ?, 0, ?, 'pending_confirmation' FROM users WHERE id = ? AND verified = 1 AND suspended = 0`), subscriptionID, groupID, deliveryMode, tags, comment, userID)
		err = insertErr
		if err != nil {
			return Subscription{}, fmt.Errorf("create pending subscription: %w", err)
		}
		if err := requireOneRow(result); err != nil {
			return Subscription{}, err
		}
	} else if err != nil {
		return Subscription{}, fmt.Errorf("find existing subscription: %w", err)
	} else {
		result, updateErr := tx.ExecContext(ctx, s.Bind(`UPDATE subscriptions SET delivery_mode = ?, tag_preferences = ?, confirmed = 0, request_comment = ?, membership_status = 'pending_confirmation' WHERE id = ?`), deliveryMode, tags, comment, subscriptionID)
		if updateErr != nil {
			return Subscription{}, fmt.Errorf("reset pending subscription: %w", updateErr)
		}
		if err := requireOneRow(result); err != nil {
			return Subscription{}, err
		}
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM subscription_confirmations WHERE subscription_id = ?`), subscriptionID); err != nil {
		return Subscription{}, fmt.Errorf("replace subscription confirmation: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO subscription_confirmations (token_hash, subscription_id, expires_at) VALUES (?, ?, ?)`), tokenHash, subscriptionID, expiresAt); err != nil {
		return Subscription{}, fmt.Errorf("save subscription confirmation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Subscription{}, fmt.Errorf("commit subscription: %w", err)
	}
	return s.SubscriptionByID(ctx, subscriptionID)
}

func (s *Store) SubscriptionByID(ctx context.Context, id string) (Subscription, error) {
	return scanSubscription(s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT id, user_id, group_id, delivery_mode, tag_preferences, confirmed, request_comment, membership_status, created_at FROM subscriptions WHERE id = ?`), id))
}

func (s *Store) SubscriptionByUserGroup(ctx context.Context, userID, groupID string) (Subscription, error) {
	return scanSubscription(s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT id, user_id, group_id, delivery_mode, tag_preferences, confirmed, request_comment, membership_status, created_at FROM subscriptions WHERE user_id = ? AND group_id = ?`), userID, groupID))
}

func scanSubscription(row *sql.Row) (Subscription, error) {
	var subscription Subscription
	var confirmed int
	var tags string
	err := row.Scan(&subscription.ID, &subscription.UserID, &subscription.GroupID, &subscription.DeliveryMode, &tags, &confirmed, &subscription.RequestComment, &subscription.MembershipStatus, &subscription.CreatedAt)
	if err != nil {
		return Subscription{}, err
	}
	if err := json.Unmarshal([]byte(tags), &subscription.TagPreferences); err != nil {
		return Subscription{}, fmt.Errorf("decode subscription tags: %w", err)
	}
	subscription.Confirmed = confirmed != 0
	return subscription, nil
}

func (s *Store) ConfirmSubscription(ctx context.Context, tokenHash string, now time.Time) (Subscription, error) {
	var subscriptionID, groupID string
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT sc.subscription_id, s.group_id FROM subscription_confirmations sc JOIN subscriptions s ON s.id = sc.subscription_id WHERE sc.token_hash = ? AND sc.expires_at > ?`), tokenHash, now).Scan(&subscriptionID, &groupID)
	if err != nil {
		return Subscription{}, err
	}
	group, err := s.GroupByID(ctx, groupID)
	if err != nil {
		return Subscription{}, fmt.Errorf("find subscription group during confirmation: %w", err)
	}
	status := "active"
	confirmed := true
	if group.MembershipModerated {
		status = "pending_review"
		confirmed = false
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return Subscription{}, fmt.Errorf("begin subscription confirmation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT subscription_id FROM subscription_confirmations WHERE token_hash = ? AND expires_at > ?`), tokenHash, now).Scan(&subscriptionID); err != nil {
		return Subscription{}, err
	}
	result, err := tx.ExecContext(ctx, s.Bind(`UPDATE subscriptions SET confirmed = ?, membership_status = ? WHERE id = ? AND membership_status = 'pending_confirmation'`), confirmed, status, subscriptionID)
	if err != nil {
		return Subscription{}, fmt.Errorf("confirm subscription: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return Subscription{}, err
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM subscription_confirmations WHERE token_hash = ?`), tokenHash); err != nil {
		return Subscription{}, fmt.Errorf("consume subscription confirmation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Subscription{}, fmt.Errorf("commit subscription confirmation: %w", err)
	}
	return s.SubscriptionByID(ctx, subscriptionID)
}

func (s *Store) UpdateSubscription(ctx context.Context, userID, groupID, deliveryMode, tags string) (Subscription, error) {
	if !validDeliveryMode(deliveryMode) {
		return Subscription{}, errors.New("subscription delivery mode is invalid")
	}
	if tags == "" {
		tags = "[]"
	}
	result, err := s.execWriteUsers(ctx, s.Bind(`UPDATE subscriptions SET delivery_mode = ?, tag_preferences = ? WHERE user_id = ? AND group_id = ? AND confirmed = 1 AND membership_status = 'active'`), deliveryMode, tags, userID, groupID)
	if err != nil {
		return Subscription{}, fmt.Errorf("update subscription: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return Subscription{}, err
	}
	return s.SubscriptionByUserGroup(ctx, userID, groupID)
}

func (s *Store) DeleteSubscription(ctx context.Context, userID, groupID string) error {
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin subscription removal: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.rehomeOutboundDeliveries(ctx, tx, groupID, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM digest_queue WHERE user_id = ? AND group_id = ?`), userID, groupID); err != nil {
		return fmt.Errorf("remove pending digests for unsubscribed member: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM outbound_deliveries WHERE user_id = ? AND group_id = ?`), userID, groupID); err != nil {
		return fmt.Errorf("remove pending deliveries for unsubscribed member: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM subscription_confirmations WHERE subscription_id IN (SELECT id FROM subscriptions WHERE user_id = ? AND group_id = ?)`), userID, groupID); err != nil {
		return fmt.Errorf("remove subscription confirmation: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM subscriptions WHERE user_id = ? AND group_id = ?`), userID, groupID); err != nil {
		return fmt.Errorf("delete subscription: %w", err)
	}
	return tx.Commit()
}

func (s *Store) DeleteSubscriptionByID(ctx context.Context, id string) error {
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return fmt.Errorf("begin subscription removal: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var userID, groupID string
	if err := tx.QueryRowContext(ctx, s.Bind(`SELECT user_id, group_id FROM subscriptions WHERE id = ?`), id).Scan(&userID, &groupID); err != nil {
		return err
	}
	if err := s.rehomeOutboundDeliveries(ctx, tx, groupID, userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM digest_queue WHERE user_id = ? AND group_id = ?`), userID, groupID); err != nil {
		return fmt.Errorf("remove pending digests for removed member: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM outbound_deliveries WHERE user_id = ? AND group_id = ?`), userID, groupID); err != nil {
		return fmt.Errorf("remove pending deliveries for removed member: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM subscription_confirmations WHERE subscription_id = ?`), id); err != nil {
		return fmt.Errorf("remove subscription confirmation: %w", err)
	}
	if _, err := tx.ExecContext(ctx, s.Bind(`DELETE FROM subscriptions WHERE id = ?`), id); err != nil {
		return fmt.Errorf("delete subscription: %w", err)
	}
	return tx.Commit()
}

func (s *Store) IsGroupModerator(ctx context.Context, userID, groupID string) (bool, error) {
	var exists bool
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT EXISTS (SELECT 1 FROM moderators WHERE user_id = ? AND group_id = ?)`), userID, groupID).Scan(&exists)
	return exists, err
}

func (s *Store) ListUserSubscriptions(ctx context.Context, userID string) ([]Subscription, error) {
	query := `SELECT s.id, s.user_id, s.group_id, g.name, s.delivery_mode, s.tag_preferences, s.confirmed, s.request_comment, s.membership_status, s.created_at FROM subscriptions s JOIN groups g ON g.id = s.group_id WHERE s.user_id = ? ORDER BY g.name`
	var rows *sql.Rows
	var err error
	if s.combinedRead != nil {
		s.combinedMu.Lock()
		defer s.combinedMu.Unlock()
		rows, err = s.combinedRead.QueryContext(ctx, s.BindCombined(query), userID)
	} else {
		rows, err = s.serverRead().QueryContext(ctx, s.Bind(query), userID)
	}
	if err != nil {
		return nil, fmt.Errorf("list user subscriptions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	subscriptions := make([]Subscription, 0)
	for rows.Next() {
		var subscription Subscription
		var confirmed int
		var tags string
		if err := rows.Scan(&subscription.ID, &subscription.UserID, &subscription.GroupID, &subscription.GroupName, &subscription.DeliveryMode, &tags, &confirmed, &subscription.RequestComment, &subscription.MembershipStatus, &subscription.CreatedAt); err != nil {
			return nil, fmt.Errorf("read user subscription: %w", err)
		}
		if err := json.Unmarshal([]byte(tags), &subscription.TagPreferences); err != nil {
			return nil, fmt.Errorf("decode user subscription tags: %w", err)
		}
		subscription.Confirmed = confirmed != 0
		subscriptions = append(subscriptions, subscription)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate user subscriptions: %w", err)
	}
	return subscriptions, nil
}

func (s *Store) ListGroupSubscriptions(ctx context.Context, groupID string, limit, offset int) ([]Subscription, error) {
	if limit < 1 || limit > 100 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT id, user_id, group_id, delivery_mode, tag_preferences, confirmed, request_comment, membership_status, created_at FROM subscriptions WHERE group_id = ? AND confirmed = 1 AND membership_status = 'active' ORDER BY created_at DESC LIMIT ? OFFSET ?`), groupID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list group subscriptions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	subscriptions := make([]Subscription, 0)
	for rows.Next() {
		var subscription Subscription
		var confirmed int
		var tags string
		if err := rows.Scan(&subscription.ID, &subscription.UserID, &subscription.GroupID, &subscription.DeliveryMode, &tags, &confirmed, &subscription.RequestComment, &subscription.MembershipStatus, &subscription.CreatedAt); err != nil {
			return nil, fmt.Errorf("read group subscription: %w", err)
		}
		if err := json.Unmarshal([]byte(tags), &subscription.TagPreferences); err != nil {
			return nil, fmt.Errorf("decode group subscription tags: %w", err)
		}
		subscription.Confirmed = confirmed != 0
		subscriptions = append(subscriptions, subscription)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate group subscriptions: %w", err)
	}
	return subscriptions, nil
}

func (s *Store) ListPendingSubscriptionRequests(ctx context.Context, groupID string, limit, offset int) ([]SubscriptionRequest, error) {
	if limit < 1 || limit > 100 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.usersRead().QueryContext(ctx, s.Bind(`SELECT s.id, u.username, s.request_comment, s.membership_status, s.created_at FROM subscriptions s JOIN users u ON u.id = s.user_id WHERE s.group_id = ? AND s.confirmed = 0 AND s.membership_status = 'pending_review' ORDER BY s.created_at ASC LIMIT ? OFFSET ?`), groupID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("list pending subscription requests: %w", err)
	}
	defer func() { _ = rows.Close() }()
	requests := make([]SubscriptionRequest, 0)
	for rows.Next() {
		var request SubscriptionRequest
		if err := rows.Scan(&request.ID, &request.Username, &request.Comment, &request.Status, &request.CreatedAt); err != nil {
			return nil, fmt.Errorf("read pending subscription request: %w", err)
		}
		requests = append(requests, request)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pending subscription requests: %w", err)
	}
	return requests, nil
}

func (s *Store) DecideSubscriptionRequest(ctx context.Context, groupID, subscriptionID string, approve bool) (SubscriptionRequest, error) {
	if groupID == "" || subscriptionID == "" {
		return SubscriptionRequest{}, errors.New("subscription request identity is incomplete")
	}
	tx, err := s.beginWrite(ctx, UsersOwner)
	if err != nil {
		return SubscriptionRequest{}, fmt.Errorf("begin subscription request decision: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var currentStatus string
	err = tx.QueryRowContext(ctx, s.Bind(`SELECT membership_status FROM subscriptions WHERE id = ? AND group_id = ? AND confirmed = 0`), subscriptionID, groupID).Scan(&currentStatus)
	if err != nil {
		return SubscriptionRequest{}, err
	}
	if currentStatus != "pending_review" {
		return SubscriptionRequest{}, sql.ErrNoRows
	}
	status := "rejected"
	confirmed := false
	if approve {
		status = "active"
		confirmed = true
	}
	result, err := tx.ExecContext(ctx, s.Bind(`UPDATE subscriptions SET confirmed = ?, membership_status = ? WHERE id = ? AND group_id = ? AND confirmed = 0 AND membership_status = 'pending_review'`), confirmed, status, subscriptionID, groupID)
	if err != nil {
		return SubscriptionRequest{}, fmt.Errorf("save subscription request decision: %w", err)
	}
	if err := requireOneRow(result); err != nil {
		return SubscriptionRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return SubscriptionRequest{}, fmt.Errorf("commit subscription request decision: %w", err)
	}
	return s.SubscriptionRequestByID(ctx, groupID, subscriptionID)
}

func (s *Store) SubscriptionRequestByID(ctx context.Context, groupID, subscriptionID string) (SubscriptionRequest, error) {
	var request SubscriptionRequest
	err := s.usersRead().QueryRowContext(ctx, s.Bind(`SELECT s.id, u.username, s.request_comment, s.membership_status, s.created_at FROM subscriptions s JOIN users u ON u.id = s.user_id WHERE s.id = ? AND s.group_id = ?`), subscriptionID, groupID).Scan(&request.ID, &request.Username, &request.Comment, &request.Status, &request.CreatedAt)
	if err != nil {
		return SubscriptionRequest{}, err
	}
	return request, nil
}

func validDeliveryMode(mode string) bool {
	return mode == "realtime" || mode == "digest" || mode == "nomail" || mode == "announcement"
}
