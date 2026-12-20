package server

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
)

func TestSMTPListenerSummaryIncludesConfiguredProfiles(t *testing.T) {
	cfg := config.Default()
	withoutTLS := smtpListenerSummary(cfg)
	if !strings.Contains(withoutTLS, "0.0.0.0:25 (MX)") || strings.Contains(withoutTLS, "submission") {
		t.Fatalf("SMTP summary without TLS = %q, want MX only", withoutTLS)
	}
	cfg.Server.SSL.Enabled = true
	withTLS := smtpListenerSummary(cfg)
	for _, expected := range []string{"0.0.0.0:25 (MX)", "0.0.0.0:587 (STARTTLS submission)", "0.0.0.0:465 (implicit TLS submission)"} {
		if !strings.Contains(withTLS, expected) {
			t.Errorf("SMTP summary %q omitted %q", withTLS, expected)
		}
	}
}

func TestNetworkOverviewListsAllEnabledSMTPProfiles(t *testing.T) {
	cfg := config.Default()
	cfg.Server.SSL.Enabled = true
	app := New(cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", nil)
	listeners := app.networkOverview()["listeners"].([]map[string]any)
	protocols := make(map[string]bool)
	for _, listener := range listeners {
		protocol := listener["protocol"].(string)
		protocols[protocol] = true
		if protocol == "smtp-submission-starttls" || protocol == "smtps" {
			if listener["tls_required"] != true || listener["auth_required"] != true {
				t.Errorf("submission listener does not require TLS and AUTH: %+v", listener)
			}
		}
	}
	for _, protocol := range []string{"smtp", "smtp-submission-starttls", "smtps"} {
		if !protocols[protocol] {
			t.Errorf("network overview listeners %v omitted %q", listeners, protocol)
		}
	}
}

func TestSMTPListenerSummaryReportsDisabledProfiles(t *testing.T) {
	cfg := config.Default()
	cfg.SMTPIn.Enabled = false
	cfg.SMTPSubmission.Enabled = false
	cfg.SMTPS.Enabled = false
	if got := smtpListenerSummary(cfg); got != "disabled" {
		t.Fatalf("disabled SMTP summary = %q, want disabled", got)
	}
}
