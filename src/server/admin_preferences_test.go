package server

import (
	"bytes"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/server/store"
)

func TestMergeAdminPreferencesPatchPreservesUnchangedValues(t *testing.T) {
	preferences := store.DefaultAdminPreferences()
	preferences.Theme = "light"
	preferences.Notifications.WebUI["backup_failed"] = false
	fontSize := "large"
	mergeAdminPreferencesPatch(&preferences, adminPreferencesPatch{
		FontSize: &fontSize,
		Notifications: &adminNotificationPatch{
			WebUI: map[string]bool{"update_available": false},
			Email: map[string]bool{"ssl_renewed": true},
		},
	})
	if preferences.FontSize != "large" || preferences.Theme != "light" {
		t.Fatalf("appearance preferences after patch = %+v", preferences)
	}
	if preferences.Notifications.WebUI["backup_failed"] || preferences.Notifications.WebUI["update_available"] || !preferences.Notifications.Email["ssl_renewed"] {
		t.Fatalf("notification preferences after patch = %+v", preferences.Notifications)
	}
}

func TestAdminNotificationPreferencesFormUsesEventChannelRows(t *testing.T) {
	var body bytes.Buffer
	if err := adminNotificationFormTemplate.Execute(&body, adminNotificationFormData{
		Action: "/server/administration/primary/notifications/preferences", EmailAvailable: true,
		Preferences: store.DefaultAdminPreferences(), Events: adminNotificationEvents,
	}); err != nil {
		t.Fatal(err)
	}
	content := body.String()
	for _, expected := range []string{"webui_ssl_expiring", "email_ssl_expiring", "webui_backup_complete", "email_backup_failed", "On (required)"} {
		if !strings.Contains(content, expected) {
			t.Fatalf("notification form lacks %q", expected)
		}
	}
	for _, unexpected := range []string{"name=\"delivery\"", "name=\"webui_login_alert\"", "name=\"email_login_alert\""} {
		if strings.Contains(content, unexpected) {
			t.Fatalf("notification form contains %q", unexpected)
		}
	}
}

func TestAdminNotificationPreferencesFormHidesEmailWithoutSMTP(t *testing.T) {
	var body bytes.Buffer
	if err := adminNotificationFormTemplate.Execute(&body, adminNotificationFormData{
		Action: "/server/administration/primary/notifications/preferences", EmailAvailable: false,
		Preferences: store.DefaultAdminPreferences(), Events: adminNotificationEvents,
	}); err != nil {
		t.Fatal(err)
	}
	content := body.String()
	if strings.Contains(content, "scope=\"col\">Email") || strings.Contains(content, "name=\"email_ssl_expiring\"") {
		t.Fatal("email preference controls were shown without configured SMTP")
	}
}

func TestMergeAdminPreferencesPatchRetainsExplicitLockedAlertChangeForValidation(t *testing.T) {
	preferences := store.DefaultAdminPreferences()
	mergeAdminPreferencesPatch(&preferences, adminPreferencesPatch{
		Notifications: &adminNotificationPatch{Email: map[string]bool{"login_alert": false}},
	})
	if preferences.Notifications.Email["login_alert"] {
		t.Fatal("PATCH did not preserve an explicit attempt to disable locked security alerts")
	}
}
