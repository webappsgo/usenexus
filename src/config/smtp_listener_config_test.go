package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultSMTPListenerProfilesUseStandardPorts(t *testing.T) {
	cfg := Default()
	if !cfg.SMTPIn.Enabled || cfg.SMTPIn.Port != 25 {
		t.Fatalf("SMTP MX listener defaults = enabled:%t port:%d, want enabled on 25", cfg.SMTPIn.Enabled, cfg.SMTPIn.Port)
	}
	if !cfg.SMTPSubmission.Enabled || cfg.SMTPSubmission.Port != 587 {
		t.Fatalf("SMTP submission defaults = %+v, want enabled on 587", cfg.SMTPSubmission)
	}
	if !cfg.SMTPS.Enabled || cfg.SMTPS.Port != 465 {
		t.Fatalf("SMTPS defaults = %+v, want enabled on 465", cfg.SMTPS)
	}
}

func TestSMTPListenerPortEnvironmentOverrides(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SMTP_IN_PORT", "2526")
	t.Setenv("SMTP_MX_PORT", "2527")
	t.Setenv("SMTP_SUBMISSION_PORT", "5870")
	t.Setenv("SMTPS_PORT", "4650")
	t.Setenv("SMTP_SMTPS_PORT", "4651")
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SMTPIn.Port != 2527 || cfg.SMTPSubmission.Port != 5870 || cfg.SMTPS.Port != 4651 {
		t.Fatalf("SMTP port overrides = %d/%d/%d, want 2527/5870/4651", cfg.SMTPIn.Port, cfg.SMTPSubmission.Port, cfg.SMTPS.Port)
	}
}

func TestCanonicalSMTPProfilesOverrideLegacyConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	contents := "server: {}\nsmtp_in:\n  port: 2500\nsmtp:\n  mx:\n    port: 2525\n    mode: trusted_upstream_only\n    trusted_networks: [192.0.2.0/24]\n  submission:\n    port: 2587\n  smtps:\n    port: 2465\n"
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SMTPIn.Port != 2525 || cfg.SMTPIn.Mode != "trusted_upstream_only" || len(cfg.SMTPIn.TrustedNetworks) != 1 || cfg.SMTPIn.TrustedNetworks[0] != "192.0.2.0/24" {
		t.Fatalf("canonical SMTP MX profile = %+v", cfg.SMTPIn)
	}
	if cfg.SMTPSubmission.Port != 2587 || cfg.SMTPS.Port != 2465 {
		t.Fatalf("canonical submission profiles = %d/%d", cfg.SMTPSubmission.Port, cfg.SMTPS.Port)
	}
	for _, warning := range cfg.Warnings {
		if strings.Contains(warning, "unknown configuration key") && strings.Contains(warning, "smtp") {
			t.Fatalf("canonical SMTP configuration produced an unknown-key warning: %s", warning)
		}
	}
}

func TestZeroSubmissionPortEnvironmentOverrideDisablesProfile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SMTP_SUBMISSION_PORT", "0")
	t.Setenv("SMTPS_PORT", "0")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SMTPSubmission.Enabled || cfg.SMTPS.Enabled {
		t.Fatalf("zero-port overrides left profiles enabled: submission=%t smtps=%t", cfg.SMTPSubmission.Enabled, cfg.SMTPS.Enabled)
	}
}

func TestEnsureFileWritesAllSMTPListenerProfiles(t *testing.T) {
	configDir := t.TempDir()
	path, err := EnsureFile(configDir)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"smtp:\n  mx:\n    enabled: true", "    mode: public_mx", "    trusted_networks: []", "  submission:\n    enabled: true\n    address: 0.0.0.0\n    port: 587", "  smtps:\n    enabled: true\n    address: 0.0.0.0\n    port: 465"} {
		if !strings.Contains(string(data), expected) {
			t.Errorf("generated config omitted %q", expected)
		}
	}
}

func TestEnabledSubmissionProfileRequiresConfiguredPort(t *testing.T) {
	cfg := Default()
	cfg.SMTPS.Port = 0
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "smtps.port") {
		t.Fatalf("enabled SMTPS without a port validation error = %v", err)
	}
	cfg.SMTPS.Enabled = false
	if err := cfg.Validate(); err != nil {
		t.Fatalf("disabled SMTPS listener with port zero is invalid: %v", err)
	}
}

func TestSMTPIngressTrustConfigurationValidation(t *testing.T) {
	cfg := Default()
	cfg.SMTPIn.Mode = "trusted_upstream_only"
	cfg.SMTPIn.TrustedNetworks = []string{"192.0.2.8", "2001:db8::/32"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid trusted ingress settings rejected: %v", err)
	}
	cfg.SMTPIn.TrustedNetworks = []string{"not-an-address"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "smtp_in.trusted_networks") {
		t.Fatalf("invalid trusted network validation error = %v", err)
	}
	cfg.SMTPIn.Mode = "unknown"
	cfg.SMTPIn.TrustedNetworks = nil
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "smtp_in.mode") {
		t.Fatalf("invalid ingress mode validation error = %v", err)
	}
}

func TestSaveSMTPListenerSettingsPersistsCanonicalProfiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := Default()
	cfg.SMTPIn.Mode = "trusted_upstream_only"
	cfg.SMTPIn.TrustedNetworks = []string{"192.0.2.0/24", "2001:db8::1"}
	cfg.SMTPSubmission.Port = 1587
	cfg.SMTPS.Port = 1465
	if err := SaveSMTPListenerSettings(path, cfg.SMTPIn, cfg.SMTPSubmission, cfg.SMTPS); err != nil {
		t.Fatalf("save SMTP listeners: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.SMTPIn.Mode != cfg.SMTPIn.Mode || len(loaded.SMTPIn.TrustedNetworks) != 2 || loaded.SMTPSubmission.Port != 1587 || loaded.SMTPS.Port != 1465 {
		t.Fatalf("saved SMTP profiles did not round trip: mx=%+v submission=%+v smtps=%+v", loaded.SMTPIn, loaded.SMTPSubmission, loaded.SMTPS)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "smtp:\n") || strings.Contains(string(data), "smtp_in:") || strings.Contains(string(data), "smtp_submission:") {
		t.Fatalf("listener settings were not saved with canonical YAML keys:\n%s", data)
	}
}
