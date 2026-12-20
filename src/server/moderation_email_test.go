package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInvalidModerationLinkUsesPrivateNotFoundResponse(t *testing.T) {
	app := &App{}
	request := httptest.NewRequest(http.MethodGet, "/groups/comp.example/moderation/queue-1/approved?token=invalid", nil)
	response := httptest.NewRecorder()
	app.groupEmailModeration(response, request)
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "404 page not found") {
		t.Fatalf("invalid moderation link response = %d %q", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("invalid moderation link headers = %v", response.Header())
	}
	if logged := safeAccessQuery(request.URL.RawQuery); strings.Contains(logged, "invalid") || !strings.Contains(logged, "redacted") {
		t.Fatalf("moderation link query was not redacted: %q", logged)
	}
}

func TestModerationEmailTemplatesRequireActionContext(t *testing.T) {
	for _, name := range []string{"moderation_hold", "moderation_rejection"} {
		content, _, err := (emailTemplates{}).content(name)
		if err != nil {
			t.Fatalf("load %s template: %v", name, err)
		}
		if err := validateEmailTemplateForName(name, content); err != nil {
			t.Errorf("validate %s template: %v", name, err)
		}
	}
	invalid := []byte("Subject: Rejected\n---\nYour post was rejected.\n")
	if err := validateEmailTemplateForName("moderation_rejection", invalid); err == nil {
		t.Fatal("moderation rejection template without the configured reason was accepted")
	}
}
