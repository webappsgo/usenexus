package server

import (
	"strings"
	"testing"
	"time"
)

func TestModerationLinkSignatureExpiryAndTampering(t *testing.T) {
	app := &App{installationKey: []byte(strings.Repeat("k", 32))}
	claims := moderationLinkClaims{QueueID: "queue-1", GroupID: "group-1", UserID: "user-1", Decision: "approved", Expires: time.Now().Add(time.Hour).Unix()}
	token, err := app.signModerationLink(claims)
	if err != nil {
		t.Fatal(err)
	}
	got, err := app.verifyModerationLink(token, time.Now())
	if err != nil || got != claims {
		t.Fatalf("verified claims = %+v, %v; want %+v", got, err, claims)
	}
	if _, err := app.verifyModerationLink(token+"x", time.Now()); err == nil {
		t.Fatal("tampered moderation link was accepted")
	}
	if _, err := app.verifyModerationLink(token, time.Now().Add(2*time.Hour)); err == nil {
		t.Fatal("expired moderation link was accepted")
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
