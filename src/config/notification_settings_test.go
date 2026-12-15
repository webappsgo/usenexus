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
		t.Fatalf("loaded settings do not match saved settings: %+v", loaded)
	}
	if loaded.Email.SMTP.Password != "" {
		t.Fatal("SMTP password was loaded from the notification policy file")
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
