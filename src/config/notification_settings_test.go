package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveAndLoadNotificationSettingsPreservesPolicyAndDoesNotWriteSMTPPassword(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "server.yml")
	if err := os.WriteFile(configPath, []byte("server:\n  mode: production\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := DefaultNotificationsConfig()
	settings.BackupSuccess = true
	settings.SSLExpiringDays = 3
	settings.WebUI.Position = "bottom-left"
	settings.Email.Events["backup_complete"] = true
	settings.Email.SMTP.Password = "must-not-be-persisted-here"
	if err := SaveNotificationsSettings(configPath, settings); err != nil {
		t.Fatalf("save notification settings: %v", err)
	}
	saved, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(saved), settings.Email.SMTP.Password) {
		t.Fatal("notification settings file contains the SMTP password")
	}
	loaded, err := LoadNotificationsSettings(configPath)
	if err != nil {
		t.Fatalf("load notification settings: %v", err)
	}
	if !loaded.BackupSuccess || loaded.SSLExpiringDays != 3 || loaded.WebUI.Position != "bottom-left" || !loaded.Email.Events["backup_complete"] {
		t.Fatalf("loaded settings do not match saved settings: %+v; file: %s", loaded, saved)
	}
	if loaded.Email.SMTP.Password != "" {
		t.Fatal("SMTP password was loaded from the notification policy file")
	}
}

func TestLoadCanonicalNotifyKeysAndSecretPath(t *testing.T) {
	for _, key := range []string{"SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_TLS", "SMTP_FROM_NAME", "SMTP_FROM_EMAIL"} {
		t.Setenv(key, "")
	}
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	contents := "server: {}\nnotify:\n  retention_days: 45\n  email:\n    smtp_host: relay.example.test\n    smtp_port: 2525\n    smtp_username: relay-user\n    smtp_tls: starttls\n    from_name: Nexus\n    from_email: mail@example.test\n    ssl_expiring_days: 3\n    events_backup_failed: false\n"
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	secret := "notify:\n  email:\n    smtp_password: canonical-secret\n"
	if err := os.WriteFile(filepath.Join(directory, "secrets.yml"), []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	settings := loaded.Server.Notifications
	if settings.RetentionDays != 45 || settings.Email.SMTP.Host != "relay.example.test" || settings.Email.SMTP.Port != 2525 || settings.Email.SMTP.Username != "relay-user" || settings.Email.SMTP.Password != "canonical-secret" || settings.Email.SMTP.TLS != "starttls" || settings.Email.From.Name != "Nexus" || settings.Email.From.Email != "mail@example.test" || settings.SSLExpiringDays != 3 || settings.Email.Events["backup_failed"] {
		t.Fatalf("canonical notify settings were not loaded: retention=%d smtp=%+v from=%+v ssl_expiring_days=%d", settings.RetentionDays, settings.Email.SMTP, settings.Email.From, settings.SSLExpiringDays)
	}
}

func TestLoadMigratesLegacyNotificationKeysToCanonicalNotify(t *testing.T) {
	for _, key := range []string{"SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "SMTP_TLS", "SMTP_FROM_NAME", "SMTP_FROM_EMAIL"} {
		t.Setenv(key, "")
	}
	tests := []struct {
		name, legacy string
	}{
		{
			name:   "nested notifications section",
			legacy: "server:\n  mode: production\n  notifications:\n    retention_days: 45\n    email:\n      smtp:\n        host: relay.example.test\n        port: 2525\n        username: relay-user\n        password: legacy-secret\n        tls: starttls\n      from:\n        name: Nexus\n        email: mail@example.test\n",
		},
		{
			name:   "legacy email section",
			legacy: "server:\n  mode: production\n  notifications:\n    retention_days: 45\n  email:\n    smtp:\n      host: relay.example.test\n      port: 2525\n      username: relay-user\n      password: legacy-secret\n      tls: starttls\n    from_name: Nexus\n    from_email: mail@example.test\n",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			configPath := filepath.Join(directory, "server.yml")
			if err := os.WriteFile(configPath, []byte(test.legacy), 0600); err != nil {
				t.Fatal(err)
			}
			loaded, err := Load(configPath)
			if err != nil {
				t.Fatal(err)
			}
			settings := loaded.Server.Notifications.Email
			current, err := os.ReadFile(configPath)
			if err != nil {
				t.Fatal(err)
			}
			if settings.SMTP.Host != "relay.example.test" || settings.SMTP.Port != 2525 || settings.SMTP.Username != "relay-user" || settings.SMTP.Password != "legacy-secret" || settings.SMTP.TLS != "starttls" || settings.From.Name != "Nexus" || settings.From.Email != "mail@example.test" || loaded.Server.Notifications.RetentionDays != 45 {
				merged, _ := mergedConfigurationDocument(configPath)
				t.Fatalf("legacy notification values did not load: settings=%+v notifications=%+v file=%s merged=%s", settings, loaded.Server.Notifications, current, yamlPathValue(merged, "server", "notifications", "email", "smtp", "host"))
			}
			if strings.Contains(string(current), "server:\n  notifications:") || strings.Contains(string(current), "server:\n  email:") || strings.Contains(string(current), "legacy-secret") || !strings.Contains(string(current), "smtp_host: relay.example.test") {
				t.Fatalf("legacy settings were not rewritten to canonical notify keys: %s", current)
			}
			if _, err := os.Stat(configPath + ".bak"); err != nil {
				t.Fatalf("legacy source backup is missing: %v", err)
			}
			secretData, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
			if err != nil || !strings.Contains(string(secretData), "smtp_password: legacy-secret") || strings.Contains(string(secretData), "server:\n  notifications:\n    email:\n      smtp:\n        password:") {
				t.Fatalf("legacy SMTP password was not moved to canonical secrets: %s (%v)", secretData, err)
			}
		})
	}
}

func TestValidateNotificationsSettingsRejectsInvalidPolicyValues(t *testing.T) {
	tests := []struct {
		name string
		edit func(*NotificationsConfig)
	}{
		{name: "toast position", edit: func(settings *NotificationsConfig) { settings.WebUI.Position = "center" }},
		{name: "database failures", edit: func(settings *NotificationsConfig) { settings.DatabaseError.Failures = 0 }},
		{name: "database repeat", edit: func(settings *NotificationsConfig) { settings.DatabaseError.Repeat = "0s" }},
		{name: "disk threshold", edit: func(settings *NotificationsConfig) { settings.DiskLow.ThresholdPercent = 101 }},
		{name: "SSL rung", edit: func(settings *NotificationsConfig) { settings.SSLExpiringDays = 14 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			settings := DefaultNotificationsConfig()
			test.edit(&settings)
			if err := ValidateNotificationsSettings(settings); err == nil {
				t.Fatal("invalid notification settings were accepted")
			}
		})
	}
}
