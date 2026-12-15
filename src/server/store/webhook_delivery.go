package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// WebhookDelivery is one durable delivery attempt series for a subscribed endpoint.
type WebhookDelivery struct {
	ID          string
	WebhookID   string
	Event       string
	Payload     []byte
	Status      string
	Attempts    int
	NextAttempt time.Time
	LastStatus  int
	LastError   string
	CreatedAt   time.Time
	Endpoint    string
	Secret      []byte
}

// EnqueueWebhookEvent snapshots matching endpoints and a summary payload in durable storage.
func (s *Store) EnqueueWebhookEvent(ctx context.Context, event string, envelope map[string]any) error {
	if event == "" || envelope == nil {
		return fmt.Errorf("webhook event and payload are required")
	}
	payload, err := json.Marshal(envelope)
	if err != nil {
		return fmt.Errorf("encode webhook event: %w", err)
	}
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		return s.EnqueueWebhookEventTx(ctx, tx, event, payload)
	})
}

// EnqueueContactWebhook persists one contact-role webhook delivery in the shared retry queue.
func (s *Store) EnqueueContactWebhook(ctx context.Context, role, transport, endpoint, event string, secretCiphertext []byte, envelope map[string]any) error {
	if role == "" || transport == "" || endpoint == "" || event == "" || len(secretCiphertext) == 0 || envelope == nil {
		return fmt.Errorf("contact webhook role, transport, endpoint, event, secret, and payload are required")
	}
	payload, err := json.Marshal(envelope)
	if err != nil {
		return fmt.Errorf("encode contact webhook event: %w", err)
	}
	events, err := json.Marshal([]string{event})
	if err != nil {
		return fmt.Errorf("encode contact webhook subscription: %w", err)
	}
	identity := sha256.Sum256([]byte(role + "\x00" + transport + "\x00" + endpoint))
	webhookID := "contact_" + transport + "_" + hex.EncodeToString(identity[:])
	deliveryID, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("generate contact webhook delivery ID: %w", err)
	}
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		_, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO webhooks (id, endpoint_url, secret_ciphertext, events, enabled) VALUES (?, ?, ?, ?, 1) ON CONFLICT(id) DO UPDATE SET endpoint_url = excluded.endpoint_url, secret_ciphertext = excluded.secret_ciphertext, events = excluded.events, enabled = 1`), webhookID, endpoint, secretCiphertext, string(events))
		if err != nil {
			return fmt.Errorf("store contact webhook destination: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO webhook_deliveries (id, webhook_id, event, payload) VALUES (?, ?, ?, ?)`), deliveryID.String(), webhookID, event, string(payload)); err != nil {
			return fmt.Errorf("queue contact webhook delivery: %w", err)
		}
		return nil
	})
}

// EnqueueWebhookEventTx adds one event to matching webhooks inside its caller's transaction.
func (s *Store) EnqueueWebhookEventTx(ctx context.Context, tx WriteTx, event string, payload []byte) error {
	if tx == nil || event == "" || len(payload) == 0 {
		return fmt.Errorf("webhook transaction, event, and payload are required")
	}
	rows, err := tx.QueryContext(ctx, s.Bind(`SELECT id FROM webhooks WHERE enabled = 1 AND events LIKE ?`), "%\""+event+"\"%")
	if err != nil {
		return fmt.Errorf("find subscribed webhooks: %w", err)
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read webhook subscription: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate webhook subscriptions: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close webhook subscriptions: %w", err)
	}
	for _, webhookID := range ids {
		id, err := uuid.NewV7()
		if err != nil {
			return fmt.Errorf("generate webhook delivery ID: %w", err)
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`INSERT INTO webhook_deliveries (id, webhook_id, event, payload) VALUES (?, ?, ?, ?)`), id.String(), webhookID, event, string(payload)); err != nil {
			return fmt.Errorf("queue webhook delivery: %w", err)
		}
	}
	return nil
}

// WebhookEventState reads durable deduplication state for a monitored event.
func (s *Store) WebhookEventState(ctx context.Context, name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("webhook event state name is required")
	}
	secret, err := s.AppSecret(ctx, "webhook_state_"+name)
	if err != nil {
		return "", err
	}
	return secret.Value, nil
}

// SetWebhookEventState persists deduplication state for scheduled event producers.
func (s *Store) SetWebhookEventState(ctx context.Context, name, value string) error {
	if name == "" || value == "" {
		return fmt.Errorf("webhook event state name and value are required")
	}
	return s.SetAppSecret(ctx, AppSecret{Name: "webhook_state_" + name, Value: value, Version: 1})
}

// DueWebhookDeliveries returns a bounded set of deliveries whose retry time has arrived.
func (s *Store) DueWebhookDeliveries(ctx context.Context, limit int) ([]WebhookDelivery, error) {
	if limit < 1 || limit > 100 {
		limit = 25
	}
	rows, err := s.serverRead().QueryContext(ctx, s.Bind(`SELECT d.id, d.webhook_id, d.event, d.payload, d.status, d.attempts, d.next_attempt_at, d.last_status, d.last_error, d.created_at, w.endpoint_url, w.secret_ciphertext FROM webhook_deliveries d JOIN webhooks w ON w.id = d.webhook_id WHERE d.status = 'pending' AND d.next_attempt_at <= ? AND w.enabled = 1 ORDER BY d.next_attempt_at, d.created_at, d.id LIMIT ?`), time.Now().UTC(), limit)
	if err != nil {
		return nil, fmt.Errorf("list due webhook deliveries: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]WebhookDelivery, 0)
	for rows.Next() {
		var item WebhookDelivery
		if err := rows.Scan(&item.ID, &item.WebhookID, &item.Event, &item.Payload, &item.Status, &item.Attempts, &item.NextAttempt, &item.LastStatus, &item.LastError, &item.CreatedAt, &item.Endpoint, &item.Secret); err != nil {
			return nil, fmt.Errorf("read due webhook delivery: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate due webhook deliveries: %w", err)
	}
	return items, nil
}

// CompleteWebhookDelivery records successful delivery or schedules the next bounded retry.
func (s *Store) CompleteWebhookDelivery(ctx context.Context, id string, statusCode int, deliveryErr string, now time.Time) error {
	return s.Write(ctx, ServerOwner, func(ctx context.Context, tx WriteTx) error {
		var attempts int
		if err := tx.QueryRowContext(ctx, s.Bind(`SELECT attempts FROM webhook_deliveries WHERE id = ? AND status = 'pending'`), id).Scan(&attempts); err != nil {
			return fmt.Errorf("read webhook retry state: %w", err)
		}
		if deliveryErr == "" && statusCode >= 200 && statusCode < 300 {
			if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE webhook_deliveries SET status = 'delivered', attempts = attempts + 1, last_status = ?, last_error = '' WHERE id = ?`), statusCode, id); err != nil {
				return fmt.Errorf("complete webhook delivery: %w", err)
			}
			return nil
		}
		delays := []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 6 * time.Hour, 24 * time.Hour}
		attempts++
		if attempts > len(delays) {
			if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE webhook_deliveries SET status = 'failed', attempts = ?, last_status = ?, last_error = ? WHERE id = ?`), attempts, statusCode, deliveryErr, id); err != nil {
				return fmt.Errorf("record terminal webhook failure: %w", err)
			}
			return nil
		}
		if _, err := tx.ExecContext(ctx, s.Bind(`UPDATE webhook_deliveries SET attempts = ?, next_attempt_at = ?, last_status = ?, last_error = ? WHERE id = ?`), attempts, now.Add(delays[attempts-1]), statusCode, deliveryErr, id); err != nil {
			return fmt.Errorf("schedule webhook retry: %w", err)
		}
		return nil
	})
}

// WebhookDeliveryHistory returns recent metadata without exposing payloads or secrets.
func (s *Store) WebhookDeliveryHistory(ctx context.Context, webhookID string, limit int) ([]WebhookDelivery, error) {
	if limit < 1 || limit > 100 {
		limit = 20
	}
	rows, err := s.serverRead().QueryContext(ctx, s.Bind(`SELECT id, webhook_id, event, status, attempts, next_attempt_at, last_status, last_error, created_at FROM webhook_deliveries WHERE webhook_id = ? ORDER BY created_at DESC, id DESC LIMIT ?`), webhookID, limit)
	if err != nil {
		return nil, fmt.Errorf("list webhook delivery history: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]WebhookDelivery, 0)
	for rows.Next() {
		var item WebhookDelivery
		if err := rows.Scan(&item.ID, &item.WebhookID, &item.Event, &item.Status, &item.Attempts, &item.NextAttempt, &item.LastStatus, &item.LastError, &item.CreatedAt); err != nil {
			return nil, fmt.Errorf("read webhook delivery history: %w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate webhook delivery history: %w", err)
	}
	return items, nil
}
