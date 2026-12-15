package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminBearerTokenManagesGroups(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.operatorToken = "adm_test_operator_token"
	request := func(method, path, body string, token bool) *httptest.ResponseRecorder {
		r := negotiatedTestRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if token {
			r.Header.Set("Authorization", "Bearer "+app.operatorToken)
		}
		w := httptest.NewRecorder()
		app.Handler().ServeHTTP(w, r)
		return w
	}
	if response := request(http.MethodPost, "/api/v1/groups", `{"name":"comp.admin-api","description":"CLI group","visibility":"public","posting_policy":"open","default_delivery_mode":"digest","accept_senders":["trusted@example.test"],"moderated":true,"reply_to":"list","retention_days":30,"max_message_bytes":1048576,"allowed_mime_types":["text/plain"],"welcome_template":"Welcome","goodbye_template":"Goodbye","autoresponse_template":"Received","announcement_only":true,"header_prefix":"[List] ","footer_text":"Footer"}`, true); response.Code != http.StatusCreated || !strings.Contains(response.Body.String(), `"accept_senders":["trusted@example.test"]`) || !strings.Contains(response.Body.String(), `"non_member_policy":"hold"`) || !strings.Contains(response.Body.String(), `"moderated":true`) || !strings.Contains(response.Body.String(), `"reply_to":"list"`) || !strings.Contains(response.Body.String(), `"retention_days":30`) || !strings.Contains(response.Body.String(), `"allowed_mime_types":["text/plain"]`) || !strings.Contains(response.Body.String(), `"announcement_only":true`) || !strings.Contains(response.Body.String(), `"footer_text":"Footer"`) {
		t.Fatalf("create group with operator token returned %d: %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodGet, "/api/v1/groups", "", false); response.Code != http.StatusOK || strings.Contains(response.Body.String(), "trusted@example.test") || strings.Contains(response.Body.String(), "accept_senders") {
		t.Fatalf("public group listing exposed sender policy: %d %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPatch, "/api/v1/groups/comp.admin-api", `{"visibility":"private","default_delivery_mode":"announcement","non_member_policy":"reject","emergency_moderation":true,"hold_senders":["review@example.test"],"announcement_only":false,"reply_to":"original"}`, true); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"default_delivery_mode":"announcement"`) || !strings.Contains(response.Body.String(), `"non_member_policy":"reject"`) || !strings.Contains(response.Body.String(), `"emergency_moderation":true`) || !strings.Contains(response.Body.String(), `"hold_senders":["review@example.test"]`) || !strings.Contains(response.Body.String(), `"announcement_only":false`) || !strings.Contains(response.Body.String(), `"reply_to":"original"`) {
		t.Fatalf("update group with operator token returned %d: %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodGet, "/api/v1/groups/comp.admin-api", "", true); response.Code != http.StatusOK {
		t.Fatalf("read private group with operator token returned %d: %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodDelete, "/api/v1/groups/comp.admin-api", "", true); response.Code != http.StatusOK {
		t.Fatalf("delete group with operator token returned %d: %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPost, "/api/v1/groups", `{"name":"comp.unauthorized","visibility":"public","posting_policy":"open"}`, false); response.Code != http.StatusUnauthorized {
		t.Fatalf("create group without admin credential returned %d: %s", response.Code, response.Body.String())
	}
}
