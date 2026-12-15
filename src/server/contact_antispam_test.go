package server

import (
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
)

func resetContactAntiSpamForTest() {
	contactAntiSpam.Lock()
	defer contactAntiSpam.Unlock()
	contactAntiSpam.byIP = make(map[string][]time.Time)
	contactAntiSpam.byEmail = make(map[string][]time.Time)
	contactAntiSpam.global = nil
	contactAntiSpam.strikes = make(map[string][]time.Time)
	contactAntiSpam.banned = make(map[string]time.Time)
	contactAntiSpam.duplicates = make(map[string]time.Time)
}

func TestContactRateLimitCountsAcceptedConfirmation(t *testing.T) {
	resetContactAntiSpamForTest()
	app := &App{Config: config.Default()}
	request := httptest.NewRequest("POST", "https://example.test/server/contact", nil)
	request.RemoteAddr = "192.0.2.8:1234"
	for i := 0; i < 5; i++ {
		if reason, _ := app.contactRateLimit(request, fmt.Sprintf("person-%d@example.test", i), true); reason != "" {
			t.Fatalf("submission %d unexpectedly limited: %s", i+1, reason)
		}
	}
	if reason, _ := app.contactRateLimit(request, "person@example.test", false); reason != "rate_ip" {
		t.Fatalf("sixth submission reason = %q, want rate_ip", reason)
	}
}

func TestContactStrikeBansIPAtConfiguredThreshold(t *testing.T) {
	resetContactAntiSpamForTest()
	app := &App{Config: config.Default()}
	request := httptest.NewRequest("POST", "https://example.test/server/contact", nil)
	request.RemoteAddr = "192.0.2.9:1234"
	for i := 0; i < 2; i++ {
		if got := app.addContactStrike(request, "captcha"); got != 0 {
			t.Fatalf("strike %d unexpectedly banned for %s", i+1, got)
		}
	}
	if got := app.addContactStrike(request, "captcha"); got != 24*time.Hour {
		t.Fatalf("third strike ban = %s, want 24h", got)
	}
	if reason, _ := app.contactRateLimit(request, "person@example.test", false); reason != "banned" {
		t.Fatalf("banned IP was not blocked: reason %q", reason)
	}
}

func TestContactDuplicateFingerprintNormalizesText(t *testing.T) {
	resetContactAntiSpamForTest()
	app := &App{Config: config.Default()}
	first := generalContactRequest{Email: " Person@Example.test ", Subject: "  A   subject ", Message: "Line  one\nLINE two"}
	second := generalContactRequest{Email: "person@example.test", Subject: "a subject", Message: "line one line two"}
	if app.isDuplicateContact(first) {
		t.Fatal("first message was treated as a duplicate")
	}
	if !app.isDuplicateContact(second) {
		t.Fatal("normalized duplicate was not suppressed")
	}
}
