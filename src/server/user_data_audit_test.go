package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/server/store"
)

func TestUserDataAuditEntryUsesOpaqueSubjectAndRequestMetadata(t *testing.T) {
	request := store.UserDataRequest{ID: "request-1", UserID: "user-42", Kind: "export"}
	key := []byte("test-installation-key")
	first := userDataAuditSubjectID(key, request.ID, request.UserID)
	if first == request.UserID || !strings.HasPrefix(first, "sub_") {
		t.Fatalf("subject ID = %q; want opaque sub_ ID", first)
	}
	if second := userDataAuditSubjectID(key, "request-2", request.UserID); first == second {
		t.Fatal("separate requests for one user must not share an audit subject ID")
	}

	app := &App{installationKey: key}
	entry := app.userDataAuditEntry("compliance.data_export_completed", request, "ready", "success", 128)
	encoded, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, forbidden := range []string{request.UserID, "privacy-page@example.test", "password_hash", "export content"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("audit entry contains sensitive value %q: %s", forbidden, text)
		}
	}
	for _, expected := range []string{"compliance.data_export_completed", "request-1", first, `"state":"ready"`, `"result":"success"`, `"export_size_bytes":128`} {
		if !strings.Contains(text, expected) {
			t.Errorf("audit entry missing %q: %s", expected, text)
		}
	}
}
