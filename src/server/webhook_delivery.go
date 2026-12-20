package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/server/store"
)

var (
	webhookFailureLogMu sync.Mutex
	webhookFailureLogs  = map[string]time.Time{}
)

func (a *App) deliverWebhookBatch(ctx context.Context) error {
	if a.Store == nil {
		return fmt.Errorf("webhook delivery store is unavailable")
	}
	items, err := a.Store.DueWebhookDeliveries(ctx, 25)
	if err != nil {
		return err
	}
	var failures []string
	for _, item := range items {
		status, deliveryErr := a.deliverWebhook(ctx, item)
		if err := a.Store.CompleteWebhookDelivery(ctx, item.ID, status, deliveryErr, time.Now().UTC()); err != nil {
			failures = append(failures, "record webhook delivery result")
			continue
		}
		if deliveryErr != "" && item.Attempts >= 6 {
			logWebhookFailureOnce(a, item)
		}
	}
	if len(failures) > 0 {
		return fmt.Errorf("%d webhook delivery results could not be saved", len(failures))
	}
	return nil
}

func (a *App) queueWebhookSummary(ctx context.Context, event, subject, summary, severity string) {
	if a.Store == nil {
		return
	}
	if severity == "" {
		severity = "info"
	}
	payload := map[string]any{
		"role": "server", "event": event, "subject": subject, "body": summary,
		"severity": severity, "timestamp": time.Now().UTC().Truncate(time.Second).Format(time.RFC3339),
		"project_name": "usenexus", "project_version": a.version,
		"app_url": a.BuildURL(nil, "/"),
	}
	if err := a.Store.EnqueueWebhookEvent(ctx, event, payload); err != nil {
		if a.Logger != nil {
			a.Logger.Error("queue webhook notification", "event", event, "error", err)
		}
		a.recordAudit(nil, audit.Entry{Event: "notify.webhook_failed", Category: "notification", Severity: "warning", Actor: audit.Actor{Type: "system"}, Target: map[string]any{"type": "webhook_event", "id": event}, Details: map[string]any{"reason": "event could not be queued"}, Result: "failure"})
	}
}

func (a *App) deliverWebhook(ctx context.Context, item store.WebhookDelivery) (int, string) {
	secret, _, err := a.decryptInstallationSecret(ctx, item.Secret)
	if err != nil {
		return 0, "signing secret unavailable"
	}
	defer clear(secret)
	parsed, err := url.Parse(item.Endpoint)
	if err != nil || parsed.Hostname() == "" {
		return 0, "destination URL is invalid"
	}
	allowPrivateTargets := a.configSnapshot().Server.Webhooks.AllowPrivateTargets
	payload := item.Payload
	endpoint := item.Endpoint
	contentType := "application/json"
	if strings.HasPrefix(item.WebhookID, "contact_") {
		transport := strings.SplitN(strings.TrimPrefix(item.WebhookID, "contact_"), "_", 2)[0]
		var adaptErr error
		payload, endpoint, contentType, adaptErr = adaptContactWebhook(transport, endpoint, item.Payload)
		if adaptErr != nil {
			return 0, "contact webhook payload is invalid"
		}
	}
	requestCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := validateClientWebhookURL(requestCtx, item.Endpoint, allowPrivateTargets); err != nil {
		return 0, "destination validation failed"
	}
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, "request could not be created"
	}
	signature := hmac.New(sha256.New, secret)
	_, _ = signature.Write(payload)
	request.Header.Set("Content-Type", contentType)
	request.Header.Set("X-Webhook-Signature", "sha256="+hex.EncodeToString(signature.Sum(nil)))
	request.Header.Set("X-Webhook-Timestamp", strconv.FormatInt(time.Now().UTC().Unix(), 10))
	request.Header.Set("X-Webhook-ID", item.ID)
	request.Header.Set("X-Webhook-Event", item.Event)
	userAgent := "usenexus/" + a.version
	if publicURL, ok := a.BuildStartupURL("/"); ok {
		userAgent += " (+" + strings.TrimRight(publicURL, "/") + ")"
	}
	request.Header.Set("User-Agent", userAgent)
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				return webhookDialContext(ctx, network, address, allowPrivateTargets)
			},
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 5 * time.Second,
			DisableKeepAlives:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Do(request)
	if err != nil {
		return 0, "request failed"
	}
	if err := response.Body.Close(); err != nil {
		return 0, "webhook response could not be closed"
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return response.StatusCode, fmt.Sprintf("remote server returned HTTP %d", response.StatusCode)
	}
	return response.StatusCode, ""
}

func adaptContactWebhook(transport, endpoint string, payload []byte) ([]byte, string, string, error) {
	var event struct {
		Subject  string `json:"subject"`
		Body     string `json:"body"`
		Severity string `json:"severity"`
	}
	if err := json.Unmarshal(payload, &event); err != nil {
		return nil, "", "", err
	}
	switch transport {
	case "telegram":
		parsed, err := url.Parse(endpoint)
		if err != nil {
			return nil, "", "", err
		}
		query := parsed.Query()
		query.Set("text", event.Subject+"\n\n"+event.Body)
		parsed.RawQuery = query.Encode()
		return nil, parsed.String(), "application/x-www-form-urlencoded", nil
	case "discord":
		data, err := json.Marshal(map[string]string{"content": event.Subject + "\n\n" + event.Body, "username": "usenexus"})
		return data, endpoint, "application/json", err
	case "slack", "mattermost":
		data, err := json.Marshal(map[string]string{"text": event.Subject + "\n\n" + event.Body})
		return data, endpoint, "application/json", err
	case "generic":
		return payload, endpoint, "application/json", nil
	default:
		return nil, "", "", fmt.Errorf("unsupported contact webhook transport")
	}
}

func webhookDialContext(ctx context.Context, network, address string, allowPrivateTargets bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("invalid webhook destination")
	}
	var ips []net.IP
	if parsed := net.ParseIP(host); parsed != nil {
		ips = []net.IP{parsed}
	} else {
		resolved, resolveErr := net.DefaultResolver.LookupIPAddr(ctx, host)
		if resolveErr != nil || len(resolved) == 0 {
			return nil, fmt.Errorf("webhook destination did not resolve")
		}
		for _, item := range resolved {
			ips = append(ips, item.IP)
		}
	}
	for _, ip := range ips {
		if !validWebhookDestinationIP(ip, allowPrivateTargets) {
			return nil, fmt.Errorf("webhook destination is not public")
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("webhook destination did not resolve")
	}
	dialer := net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}
	return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
}

func validWebhookDestinationIP(ip net.IP, allowPrivateTargets bool) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalMulticast() {
		return false
	}
	if allowPrivateTargets {
		return true
	}
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
}

func logWebhookFailureOnce(a *App, item store.WebhookDelivery) {
	key := item.WebhookID
	now := time.Now()
	webhookFailureLogMu.Lock()
	last := webhookFailureLogs[key]
	if now.Sub(last) < time.Minute {
		webhookFailureLogMu.Unlock()
		return
	}
	webhookFailureLogs[key] = now
	webhookFailureLogMu.Unlock()
	if a.Logger != nil {
		a.Logger.Warn("notify.webhook_failed", "webhook_id", item.WebhookID, "event_type", item.Event, "delivery_id", item.ID)
	}
	a.recordAudit(nil, audit.Entry{Event: "notify.webhook_failed", Category: "notification", Severity: "warning", Actor: audit.Actor{Type: "system"}, Target: map[string]any{"type": "webhook", "id": item.WebhookID}, Details: map[string]any{"event": item.Event, "delivery_id": item.ID}, Result: "failure"})
}
