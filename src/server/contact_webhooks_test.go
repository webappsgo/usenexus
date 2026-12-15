package server

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestContactWebhookAdaptersBuildProviderPayloads(t *testing.T) {
	payload, err := json.Marshal(map[string]string{"subject": "Report", "body": "Summary", "severity": "warning"})
	if err != nil {
		t.Fatal(err)
	}
	discord, endpoint, contentType, err := adaptContactWebhook("discord", "https://discord.example.test/hook", payload)
	if err != nil {
		t.Fatal(err)
	}
	if endpoint != "https://discord.example.test/hook" || contentType != "application/json" || !strings.Contains(string(discord), `"content":"Report\n\nSummary"`) {
		t.Fatalf("unexpected Discord request: %s %s %s", endpoint, contentType, discord)
	}
	telegram, endpoint, _, err := adaptContactWebhook("telegram", "https://api.telegram.org/bot/token/sendMessage?chat_id=123", payload)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Query().Get("chat_id") != "123" || parsed.Query().Get("text") != "Report\n\nSummary" || len(telegram) != 0 {
		t.Fatal("Telegram request did not preserve chat ID and encode its message")
	}
	generic, endpoint, contentType, err := adaptContactWebhook("generic", "https://hooks.example.test/receive", payload)
	if err != nil || endpoint != "https://hooks.example.test/receive" || contentType != "application/json" || string(generic) != string(payload) {
		t.Fatal("generic webhook payload was unexpectedly changed")
	}
}
