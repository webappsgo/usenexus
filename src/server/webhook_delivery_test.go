package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdaptContactWebhookTransports(t *testing.T) {
	payload := []byte(`{"subject":"Report","body":"Summary","severity":"warning"}`)
	tests := []struct {
		name       string
		transport  string
		wantType   string
		wantText   string
		wantBody   bool
		wantChatID string
		wantErr    bool
	}{
		{name: "telegram preserves existing query", transport: "telegram", wantType: "application/x-www-form-urlencoded", wantText: "Report\n\nSummary", wantChatID: "123"},
		{name: "discord adapter", transport: "discord", wantType: "application/json", wantText: "Report\n\nSummary", wantBody: true},
		{name: "slack adapter", transport: "slack", wantType: "application/json", wantText: "Report\n\nSummary", wantBody: true},
		{name: "mattermost adapter", transport: "mattermost", wantType: "application/json", wantText: "Report\n\nSummary", wantBody: true},
		{name: "generic preserves payload", transport: "generic", wantType: "application/json"},
		{name: "unsupported transport", transport: "unknown", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			endpoint := "https://example.test/hook"
			if test.transport == "telegram" {
				endpoint = "https://example.test/hook?chat_id=123"
			}
			body, gotEndpoint, contentType, err := adaptContactWebhook(test.transport, endpoint, payload)
			if (err != nil) != test.wantErr {
				t.Fatalf("adaptContactWebhook error = %v; wantErr %v", err, test.wantErr)
			}
			if test.wantErr {
				return
			}
			if contentType != test.wantType {
				t.Errorf("content type = %q; want %q", contentType, test.wantType)
			}
			if test.transport == "telegram" {
				parsed, parseErr := url.Parse(gotEndpoint)
				if parseErr != nil {
					t.Fatal(parseErr)
				}
				if parsed.Query().Get("chat_id") != test.wantChatID || parsed.Query().Get("text") != test.wantText || len(body) != 0 {
					t.Fatalf("telegram endpoint/body = %q / %q", gotEndpoint, body)
				}
				return
			}
			if test.wantBody {
				var decoded map[string]string
				if err := json.Unmarshal(body, &decoded); err != nil {
					t.Fatal(err)
				}
				text := decoded["text"]
				if test.transport == "discord" {
					text = decoded["content"]
					if decoded["username"] != "usenexus" {
						t.Errorf("discord username = %q", decoded["username"])
					}
				}
				if text != test.wantText {
					t.Errorf("message = %q; want %q", text, test.wantText)
				}
			} else if test.transport == "generic" && string(body) != string(payload) {
				t.Errorf("generic body changed: %s", body)
			}
		})
	}
	if _, _, _, err := adaptContactWebhook("slack", "https://example.test", []byte("{")); err == nil {
		t.Fatal("malformed event payload was accepted")
	}
	if _, _, _, err := adaptContactWebhook("telegram", "%zz", payload); err == nil {
		t.Fatal("malformed Telegram endpoint was accepted")
	}
}

func TestValidWebhookDestinationIPPolicy(t *testing.T) {
	tests := []struct {
		name       string
		ip         net.IP
		allowLocal bool
		want       bool
	}{
		{name: "public IPv4", ip: net.ParseIP("8.8.8.8"), want: true},
		{name: "public IPv6", ip: net.ParseIP("2001:4860:4860::8888"), want: true},
		{name: "private denied", ip: net.ParseIP("192.168.1.1"), want: false},
		{name: "loopback denied", ip: net.ParseIP("127.0.0.1"), want: false},
		{name: "link local denied", ip: net.ParseIP("169.254.1.1"), want: false},
		{name: "unspecified denied even when private allowed", ip: net.ParseIP("0.0.0.0"), allowLocal: true, want: false},
		{name: "multicast denied even when private allowed", ip: net.ParseIP("224.0.0.1"), allowLocal: true, want: false},
		{name: "private allowed by explicit setting", ip: net.ParseIP("192.168.1.1"), allowLocal: true, want: true},
		{name: "loopback allowed by explicit setting", ip: net.ParseIP("::1"), allowLocal: true, want: true},
		{name: "nil denied", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := validWebhookDestinationIP(test.ip, test.allowLocal); got != test.want {
				t.Errorf("validWebhookDestinationIP(%v, %v) = %v; want %v", test.ip, test.allowLocal, got, test.want)
			}
		})
	}
}

func TestValidateClientWebhookURLRejectsUnsafeDestinations(t *testing.T) {
	tests := []string{
		"http://example.test/hook",
		"https://user:pass@example.test/hook",
		"https://example.test/hook#fragment",
		"https://localhost/hook",
		"https://service.local/hook",
		"not a URL",
	}
	for _, endpoint := range tests {
		t.Run(endpoint, func(t *testing.T) {
			if err := validateClientWebhookURL(context.Background(), endpoint, false); err == nil {
				t.Fatalf("unsafe webhook URL %q was accepted", endpoint)
			}
		})
	}
}

func TestWebhookDialContextHonorsIPPolicyAndCancellation(t *testing.T) {
	if conn, err := webhookDialContext(context.Background(), "tcp", "127.0.0.1:80", false); err == nil {
		_ = conn.Close()
		t.Fatal("private destination was dialed while private targets were disabled")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if conn, err := webhookDialContext(ctx, "tcp", "127.0.0.1:80", true); err == nil {
		_ = conn.Close()
		t.Fatal("dial succeeded with an already-canceled context")
	}
	if _, err := webhookDialContext(context.Background(), "tcp", "missing-port", true); err == nil {
		t.Fatal("invalid address was accepted")
	}
}

func TestDeliverWebhookBatchRecordsDestinationValidationFailure(t *testing.T) {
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
	installationKey := []byte("0123456789abcdef0123456789abcdef")
	encryptedSecret, err := service.EncryptSecret(installationKey, []byte("test-signing-secret"))
	if err != nil {
		t.Fatal(err)
	}
	if err := database.EnqueueContactWebhook(ctx, "admin", "generic", "https://127.0.0.1/hook", "test.event", encryptedSecret, map[string]any{"subject": "Test", "body": "Summary"}); err != nil {
		t.Fatal(err)
	}
	queued, err := database.DueWebhookDeliveries(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(queued) != 1 {
		t.Fatalf("queued deliveries = %d; want 1", len(queued))
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", installationKey)
	if err := app.deliverWebhookBatch(ctx); err != nil {
		t.Fatalf("deliverWebhookBatch returned error: %v", err)
	}
	history, err := database.WebhookDeliveryHistory(ctx, queued[0].WebhookID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 {
		t.Fatalf("delivery history = %d entries; want 1", len(history))
	}
	if history[0].Status != "pending" || history[0].Attempts != 1 || history[0].LastError != "destination validation failed" || history[0].LastStatus != 0 {
		t.Errorf("failed delivery history = %+v", history[0])
	}
	due, err := database.DueWebhookDeliveries(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 0 {
		t.Errorf("failed delivery remained immediately due: %+v", due)
	}
	if strings.Contains(history[0].LastError, "127.0.0.1") {
		t.Fatal("delivery history exposed destination address")
	}
}

func TestDeliverWebhookRejectsUnavailableSigningSecret(t *testing.T) {
	app := &App{Config: config.Default(), installationKey: []byte("0123456789abcdef0123456789abcdef")}
	status, message := app.deliverWebhook(context.Background(), store.WebhookDelivery{ID: "delivery", Secret: []byte("not encrypted")})
	if status != 0 || message != "signing secret unavailable" {
		t.Fatalf("deliverWebhook() = (%d, %q); want (0, signing secret unavailable)", status, message)
	}
}
