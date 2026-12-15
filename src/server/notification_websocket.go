package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

const (
	notificationSocketLimit       = 5
	notificationSocketReadLimit   = 64 << 10
	notificationSocketPoll        = time.Second
	notificationSocketPing        = 25 * time.Second
	notificationSocketPongTimeout = 60 * time.Second
)

type notificationSocketOwner struct {
	kind      string
	id        string
	userID    any
	canMutate bool
}

func (owner notificationSocketOwner) key() string {
	return owner.kind + ":" + owner.id
}

func (a *App) adminNotificationWebSocket(w http.ResponseWriter, r *http.Request) {
	_, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Error(w, "Administrator authentication is required.", http.StatusUnauthorized)
		return
	}
	if !strings.EqualFold(chi.URLParam(r, "admin_username"), admin.Username) {
		http.Error(w, "This notification stream is not available to this administrator.", http.StatusForbidden)
		return
	}
	if !a.sameOriginWebSocketRequest(r) {
		http.Error(w, "A same-origin WebSocket request is required.", http.StatusForbidden)
		return
	}
	a.serveNotificationWebSocket(w, r, notificationSocketOwner{kind: "admin", id: admin.ID, canMutate: true}, true)
}

func (a *App) adminNotificationWebSocketAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	if admin.ID == "operator" || !strings.EqualFold(chi.URLParam(r, "admin_username"), admin.Username) {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This notification stream is not available to this administrator.")
		return
	}
	a.serveNotificationWebSocket(w, r, notificationSocketOwner{kind: "admin", id: admin.ID, canMutate: token.Scope != "read"}, false)
}

func (a *App) userNotificationWebSocket(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
	if !ok || session.TokenHash == "" || user.Suspended || !user.Verified {
		http.Error(w, "User authentication is required.", http.StatusUnauthorized)
		return
	}
	if !a.sameOriginWebSocketRequest(r) {
		http.Error(w, "A same-origin WebSocket request is required.", http.StatusForbidden)
		return
	}
	a.serveNotificationWebSocket(w, r, notificationSocketOwner{kind: "user", id: user.ID, userID: user.ID, canMutate: true}, true)
}

func (a *App) userNotificationWebSocketAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok || user.Suspended || !user.Verified {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	canMutate := false
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) == 2 && strings.EqualFold(fields[0], "Bearer") && strings.HasPrefix(fields[1], userTokenPrefix) && len(fields[1]) <= 128 {
		if token, err := a.Store.UserAPITokenByHash(r.Context(), service.HashToken(fields[1]), time.Now()); err == nil {
			canMutate = token.Scope != "read"
		}
	}
	a.serveNotificationWebSocket(w, r, notificationSocketOwner{kind: "user", id: user.ID, userID: user.ID, canMutate: canMutate}, false)
}

func (a *App) sameOriginWebSocketRequest(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return false
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return false
	}
	base, err := url.Parse(a.BuildURL(r, "/"))
	if err != nil || base.Host == "" {
		return false
	}
	return strings.EqualFold(parsed.Scheme, base.Scheme) && strings.EqualFold(parsed.Host, base.Host)
}

type notificationSocketClient struct {
	owner     string
	conn      *websocket.Conn
	connected time.Time
	closed    chan struct{}
	once      sync.Once
}

func (client *notificationSocketClient) close(code websocket.StatusCode, reason string) {
	client.once.Do(func() {
		close(client.closed)
		_ = client.conn.Close(code, reason)
	})
}

type notificationSocketRegistry struct {
	mu          sync.Mutex
	connections map[string][]*notificationSocketClient
}

func newNotificationSocketRegistry() *notificationSocketRegistry {
	return &notificationSocketRegistry{connections: make(map[string][]*notificationSocketClient)}
}

func (registry *notificationSocketRegistry) add(client *notificationSocketClient) *notificationSocketClient {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	connections := append(registry.connections[client.owner], client)
	if len(connections) <= notificationSocketLimit {
		registry.connections[client.owner] = connections
		return nil
	}
	oldest := connections[0]
	registry.connections[client.owner] = connections[1:]
	return oldest
}

func (registry *notificationSocketRegistry) remove(client *notificationSocketClient) {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	connections := registry.connections[client.owner]
	for index, current := range connections {
		if current == client {
			connections = append(connections[:index], connections[index+1:]...)
			break
		}
	}
	if len(connections) == 0 {
		delete(registry.connections, client.owner)
		return
	}
	registry.connections[client.owner] = connections
}

type notificationSocketMessage struct {
	Type      string    `json:"type"`
	ID        string    `json:"id,omitempty"`
	Level     string    `json:"level,omitempty"`
	Title     string    `json:"title,omitempty"`
	Body      string    `json:"body,omitempty"`
	CreatedAt time.Time `json:"created_at,omitempty"`
	Count     int       `json:"count,omitempty"`
}

type notificationSocketClientMessage struct {
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
}

type notificationSocketInbound struct {
	typ     websocket.MessageType
	payload []byte
	err     error
}

func (a *App) serveNotificationWebSocket(w http.ResponseWriter, r *http.Request, owner notificationSocketOwner, requireOrigin bool) {
	options := &websocket.AcceptOptions{}
	if !requireOrigin {
		options.InsecureSkipVerify = true
	} else if origin, err := url.Parse(r.Header.Get("Origin")); err == nil {
		options.OriginPatterns = []string{origin.Host}
	}
	conn, err := websocket.Accept(w, r, options)
	if err != nil {
		return
	}
	client := &notificationSocketClient{owner: owner.key(), conn: conn, connected: time.Now(), closed: make(chan struct{})}
	if oldest := a.notificationSockets.add(client); oldest != nil {
		oldest.close(websocket.StatusTryAgainLater, "connection limit exceeded")
	}
	defer a.notificationSockets.remove(client)
	defer client.close(websocket.StatusNormalClosure, "")
	conn.SetReadLimit(notificationSocketReadLimit)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	all, err := a.listNotificationOwner(ctx, owner, false)
	if err != nil {
		client.close(websocket.StatusInternalError, "notification history is unavailable")
		return
	}
	known := make(map[string]bool, len(all))
	var unreadCount int
	for _, notification := range all {
		known[notification.ID] = notification.Read
		if !notification.Read {
			unreadCount++
		}
	}
	if !writeNotificationSocketMessage(ctx, conn, notificationSocketMessage{Type: "unread_count", Count: unreadCount}) {
		return
	}
	inbound := make(chan notificationSocketInbound, 8)
	go readNotificationSocket(ctx, conn, inbound)
	pollTicker := time.NewTicker(notificationSocketPoll)
	defer pollTicker.Stop()
	pingTicker := time.NewTicker(notificationSocketPing)
	defer pingTicker.Stop()
	lastPong := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-client.closed:
			return
		case message := <-inbound:
			if message.err != nil {
				if websocket.CloseStatus(message.err) == websocket.StatusMessageTooBig {
					client.close(websocket.StatusMessageTooBig, "message exceeds 64 KiB")
				}
				return
			}
			if message.typ != websocket.MessageText {
				client.close(websocket.StatusPolicyViolation, "text messages are required")
				return
			}
			parsed, ok := parseNotificationSocketMessage(message.payload)
			if !ok {
				client.close(websocket.StatusPolicyViolation, "invalid notification message")
				return
			}
			switch parsed.Type {
			case "pong":
				lastPong = time.Now()
			case "read":
				if !owner.canMutate {
					client.close(websocket.StatusPolicyViolation, "this token cannot change notifications")
					return
				}
				updated, err := a.markNotificationOwnerRead(ctx, owner, parsed.ID)
				if err != nil {
					client.close(websocket.StatusInternalError, "notification could not be updated")
					return
				}
				if !updated {
					client.close(websocket.StatusPolicyViolation, "notification does not belong to this account")
					return
				}
				unreadCount, err = a.notificationOwnerUnreadCount(ctx, owner)
				if err != nil || !writeNotificationSocketMessage(ctx, conn, notificationSocketMessage{Type: "unread_count", Count: unreadCount}) {
					client.close(websocket.StatusInternalError, "notification count is unavailable")
					return
				}
			case "read_all":
				if !owner.canMutate {
					client.close(websocket.StatusPolicyViolation, "this token cannot change notifications")
					return
				}
				if err := a.markAllNotificationOwnerRead(ctx, owner); err != nil {
					client.close(websocket.StatusInternalError, "notifications could not be updated")
					return
				}
				unreadCount = 0
				if !writeNotificationSocketMessage(ctx, conn, notificationSocketMessage{Type: "unread_count", Count: unreadCount}) {
					return
				}
			}
		case now := <-pollTicker.C:
			if now.Sub(lastPong) >= notificationSocketPongTimeout {
				client.close(websocket.StatusGoingAway, "pong timeout")
				return
			}
			notifications, err := a.listNotificationOwner(ctx, owner, false)
			if err != nil {
				client.close(websocket.StatusInternalError, "notification history is unavailable")
				return
			}
			current := make(map[string]bool, len(notifications))
			changed := false
			for index := len(notifications) - 1; index >= 0; index-- {
				notification := notifications[index]
				previousRead, exists := known[notification.ID]
				current[notification.ID] = notification.Read
				if !exists {
					changed = true
					message := notificationSocketMessage{Type: "notification", ID: notification.ID, Level: notification.Type, Title: notification.Title, Body: notification.Message, CreatedAt: notification.CreatedAt}
					if !writeNotificationSocketMessage(ctx, conn, message) {
						return
					}
				} else if previousRead != notification.Read {
					changed = true
				}
			}
			known = current
			currentUnread := 0
			for _, notification := range notifications {
				if !notification.Read {
					currentUnread++
				}
			}
			if changed || currentUnread != unreadCount {
				unreadCount = currentUnread
				if !writeNotificationSocketMessage(ctx, conn, notificationSocketMessage{Type: "unread_count", Count: unreadCount}) {
					return
				}
			}
		case <-pingTicker.C:
			if time.Since(lastPong) >= notificationSocketPongTimeout {
				client.close(websocket.StatusGoingAway, "pong timeout")
				return
			}
			if !writeNotificationSocketMessage(ctx, conn, notificationSocketMessage{Type: "ping"}) {
				return
			}
		}
	}
}

func readNotificationSocket(ctx context.Context, conn *websocket.Conn, inbound chan<- notificationSocketInbound) {
	for {
		typ, payload, err := conn.Read(ctx)
		message := notificationSocketInbound{typ: typ, payload: payload, err: err}
		select {
		case inbound <- message:
		case <-ctx.Done():
			return
		}
		if err != nil {
			return
		}
	}
}

func parseNotificationSocketMessage(payload []byte) (notificationSocketClientMessage, bool) {
	var message notificationSocketClientMessage
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&message) != nil {
		return notificationSocketClientMessage{}, false
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return notificationSocketClientMessage{}, false
	}
	switch message.Type {
	case "pong":
		return message, message.ID == ""
	case "read_all":
		return message, message.ID == ""
	case "read":
		return message, strings.TrimSpace(message.ID) != "" && len(message.ID) <= 128
	default:
		return notificationSocketClientMessage{}, false
	}
}

func writeNotificationSocketMessage(ctx context.Context, conn *websocket.Conn, message notificationSocketMessage) bool {
	data, err := json.Marshal(message)
	if err != nil {
		return false
	}
	writeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return conn.Write(writeCtx, websocket.MessageText, data) == nil
}

func (a *App) listNotificationOwner(ctx context.Context, owner notificationSocketOwner, unreadOnly bool) ([]store.Notification, error) {
	if owner.kind == "admin" {
		return a.Store.ListAdminNotifications(ctx, owner.id, unreadOnly)
	}
	return a.Store.ListUserNotifications(ctx, owner.userID, unreadOnly)
}

func (a *App) notificationOwnerUnreadCount(ctx context.Context, owner notificationSocketOwner) (int, error) {
	notifications, err := a.listNotificationOwner(ctx, owner, true)
	return len(notifications), err
}

func (a *App) markNotificationOwnerRead(ctx context.Context, owner notificationSocketOwner, notificationID string) (bool, error) {
	if owner.kind == "admin" {
		return a.Store.MarkAdminNotificationRead(ctx, owner.id, notificationID)
	}
	return a.Store.MarkUserNotificationRead(ctx, owner.userID, notificationID)
}

func (a *App) markAllNotificationOwnerRead(ctx context.Context, owner notificationSocketOwner) error {
	if owner.kind == "admin" {
		return a.Store.MarkAllAdminNotificationsRead(ctx, owner.id)
	}
	return a.Store.MarkAllUserNotificationsRead(ctx, owner.userID)
}
