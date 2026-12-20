package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestUserNotificationWebSocketStreamsAndScopesChanges(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateUser(ctx, store.User{Username: "socket-user", Email: "socket@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "socket-user")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "socket-other", Email: "socket-other@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	other, err := database.UserByUsername(ctx, "socket-other")
	if err != nil {
		t.Fatal(err)
	}
	apiToken := "usr_notification-websocket-test"
	if err := database.CreateUserAPIToken(ctx, store.UserAPIToken{UserID: user.ID, Name: "socket test", TokenHash: service.HashToken(apiToken), TokenPrefix: apiToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUserNotification(ctx, user.ID, store.NotificationInput{Type: "info", Title: "Existing notice", Message: "Initial unread item."}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	server := httptest.NewServer(app.Handler())
	defer server.Close()
	endpoint := "ws" + strings.TrimPrefix(server.URL, "http") + "/api/v1/users/notifications/ws"
	header := http.Header{"Authorization": []string{"Bearer " + apiToken}}
	conn, response, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{HTTPHeader: header})
	if err != nil {
		if response != nil {
			t.Fatalf("open notification stream: %v (HTTP %d)", err, response.StatusCode)
		}
		t.Fatalf("open notification stream: %v", err)
	}
	t.Cleanup(func() {
		if err := conn.Close(websocket.StatusNormalClosure, "test complete"); err != nil {
			t.Errorf("close notification test stream: %v", err)
		}
	})
	readMessage := func() notificationSocketMessage {
		t.Helper()
		readCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		_, payload, err := conn.Read(readCtx)
		if err != nil {
			t.Fatalf("read notification frame: %v", err)
		}
		var message notificationSocketMessage
		if err := json.Unmarshal(payload, &message); err != nil {
			t.Fatalf("decode notification frame: %v", err)
		}
		return message
	}
	if message := readMessage(); message.Type != "unread_count" || message.Count != 1 {
		t.Fatalf("initial notification frame = %+v", message)
	}
	created, err := database.CreateUserNotification(ctx, user.ID, store.NotificationInput{Type: "warning", Title: "New notice", Message: "Streamed item."})
	if err != nil {
		t.Fatal(err)
	}
	message := readMessage()
	if message.Type != "notification" || message.ID != created.ID || message.Title != created.Title || message.Body != created.Message {
		t.Fatalf("new notification frame = %+v", message)
	}
	if message := readMessage(); message.Type != "unread_count" || message.Count != 2 {
		t.Fatalf("updated unread frame = %+v", message)
	}
	if err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"read_all"}`)); err != nil {
		t.Fatal(err)
	}
	if message := readMessage(); message.Type != "unread_count" || message.Count != 0 {
		t.Fatalf("read-all unread frame = %+v", message)
	}

	foreign, err := database.CreateUserNotification(ctx, other.ID, store.NotificationInput{Type: "info", Title: "Foreign notice", Message: "Not this account."})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"read","id":"`+url.PathEscape(foreign.ID)+`"}`)); err != nil {
		t.Fatal(err)
	}
	closeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if _, _, err := conn.Read(closeCtx); websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("foreign notification read close status = %v", err)
	}
}

func TestSameOriginWebSocketRejectsHostEchoAndAcceptsConfiguredOrigin(t *testing.T) {
	t.Setenv("DOMAIN", "")
	app := newPreferenceTestApp(t)
	request := httptest.NewRequest(http.MethodGet, "http://attacker.example/socket", nil)
	request.Host = "attacker.example"
	request.Header.Set("Origin", "http://attacker.example")
	if app.sameOriginWebSocketRequest(request) {
		t.Fatal("DNS-rebinding Host/Origin pair was accepted")
	}
	app.Config.Server.PublicOrigin = "https://lists.example.com"
	request.Host = "lists.example.com"
	request.Header.Set("Origin", "https://lists.example.com")
	if !app.sameOriginWebSocketRequest(request) {
		t.Fatal("configured public origin was rejected")
	}
	request.Header.Set("Origin", "https://lists.example.test:444")
	if app.sameOriginWebSocketRequest(request) {
		t.Fatal("origin on an unconfigured listener port was accepted")
	}
}

func TestParseNotificationSocketMessageRejectsInvalidFrames(t *testing.T) {
	for _, payload := range []string{
		`{`,
		`{"type":"subscribe","id":"other"}`,
		`{"type":"pong","extra":true}`,
		`{"type":"read"}`,
		`{"type":"read","id":"notice"} {}`,
	} {
		if _, ok := parseNotificationSocketMessage([]byte(payload)); ok {
			t.Errorf("accepted invalid WebSocket message %q", payload)
		}
	}
	for _, payload := range []string{`{"type":"pong"}`, `{"type":"read_all"}`, `{"type":"read","id":"notice"}`} {
		if _, ok := parseNotificationSocketMessage([]byte(payload)); !ok {
			t.Errorf("rejected valid WebSocket message %q", payload)
		}
	}
}
