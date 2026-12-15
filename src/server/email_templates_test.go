package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmailTemplatesUseEmbeddedDefaultsAndLiveCustomOverride(t *testing.T) {
	directory := t.TempDir()
	templates := emailTemplates{directory: directory}
	link := "https://example.test/reset?token=a&next=b"
	message, err := templates.message("password_reset", link, "user@example.test", "sampleuser", "usenexus", "https://example.test/", "example.test", "24 hours", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if message.Subject != "Password Reset Request - usenexus" || !strings.Contains(message.Text, link) || !strings.Contains(message.HTML, "token=a&amp;next=b") || !strings.Contains(message.Text, "user@example.test") {
		t.Fatalf("embedded template did not render expected content: %+v", message)
	}
	custom := "Subject: {app_name} Custom reset\n---\n{app_name}: Sent to {recipient_email}, reset with: {reset_link}\n{fqdn}\n"
	if err := os.WriteFile(filepath.Join(directory, "password_reset.tmpl"), []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	message, err = templates.message("password_reset", link, "user@example.test", "sampleuser", "usenexus", "https://example.test/", "example.test", "24 hours", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if message.Subject != "usenexus Custom reset" || !strings.Contains(message.Text, "reset with: "+link) {
		t.Fatalf("custom template was not loaded immediately: %+v", message)
	}
	if err := os.WriteFile(filepath.Join(directory, "password_reset.tmpl"), []byte("Subject: invalid\n---\nMissing required account details\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	message, err = templates.message("password_reset", link, "user@example.test", "sampleuser", "usenexus", "https://example.test/", "example.test", "24 hours", "192.0.2.1")
	if err != nil || message.Subject != "Password Reset Request - usenexus" {
		t.Fatalf("invalid custom template did not fall back to embedded default: %+v, %v", message, err)
	}
}

func TestAllEmbeddedEmailTemplatesRenderAndRejectUnknownVariables(t *testing.T) {
	templates := emailTemplates{}
	names, err := templates.names()
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 34 {
		t.Fatalf("embedded template count = %d, want 34", len(names))
	}
	if !templates.known("maintenance_recovered") {
		t.Fatal("maintenance_recovered is missing from the embedded template inventory")
	}
	if !templates.known("database_recovered") {
		t.Fatal("database_recovered is missing from the embedded template inventory")
	}
	for _, name := range names {
		content, _, err := templates.content(name)
		if err != nil {
			t.Fatalf("read template %s: %v", name, err)
		}
		if _, err := renderEmailTemplate(name, content, "https://example.test/action", "user@example.test", "sampleuser", "usenexus", "https://example.test/", "example.test", "24 hours", "192.0.2.1"); err != nil {
			t.Errorf("render template %s: %v", name, err)
		}
	}
	invalid := []byte("Subject: {app_name} Test\n---\nA message with {unexpected_value}.\n")
	if err := validateEmailTemplateForName("test", invalid); err == nil || !strings.Contains(err.Error(), "Unknown variable") && !strings.Contains(err.Error(), "unknown variable") {
		t.Fatalf("unknown variable was accepted: %v", err)
	}
}

func TestMaintenanceRecoveryTemplateSupportsOperatorOverride(t *testing.T) {
	directory := t.TempDir()
	custom := "Subject: {app_name} is back\n---\nCause: {recovery_cause}\nDuration: {recovery_duration}\nTime: {recovery_time}\nStatus: {status}\n"
	if err := os.WriteFile(filepath.Join(directory, "maintenance_recovered.tmpl"), []byte(custom), 0o600); err != nil {
		t.Fatal(err)
	}
	message, err := EmailMessageFromTemplate(directory, nil, "maintenance_recovered", "admin@example.test", "usenexus", "https://usenexus.example.test", "usenexus.example.test", map[string]string{
		"recovery_cause":    "operator_restart",
		"recovery_duration": "5m0s",
		"recovery_time":     "2026-12-07T12:00:00Z",
		"status":            "healthy",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"usenexus is back", "operator_restart", "5m0s", "2026-12-07T12:00:00Z", "healthy"} {
		if !strings.Contains(message.Subject+"\n"+message.Text, want) {
			t.Errorf("custom maintenance template missing %q: %+v", want, message)
		}
	}
}

func TestEmailExpiryLabel(t *testing.T) {
	for _, test := range []struct {
		value string
		want  string
	}{{"1h", "1 hour"}, {"2h", "2 hours"}, {"30m", "30 minutes"}, {"invalid", "invalid"}} {
		if got := emailExpiryLabel(test.value); got != test.want {
			t.Errorf("emailExpiryLabel(%q) = %q, want %q", test.value, got, test.want)
		}
	}
}
