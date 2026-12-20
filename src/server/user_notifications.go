package server

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/common/i18n"
)

func (a *App) userNotificationCenterPage(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
	if !ok || session.TokenHash == "" {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	notifications, err := a.Store.ListUserNotifications(r.Context(), user.ID, r.URL.Query().Get("unread") == "true")
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	csrf := userCSRF(r)
	var body strings.Builder
	language := requestLanguage(r)
	unreadCount := countUnreadNotifications(notifications)
	unreadText := i18n.TranslatePlural(language, "plurals.unread_notifications", unreadCount)
	fmt.Fprintf(&body, `<section aria-labelledby="notifications-heading" data-notification-stream data-websocket-url="/users/notifications/ws" data-history-url="/users/notifications" data-connected-text="%s" data-disconnected-text="%s" data-mark-read-text="%s" data-unread-template="%s"><h2 id="notifications-heading">Notifications</h2><p data-notification-status role="status" aria-live="polite"></p><p data-notification-unread aria-live="polite">%s</p><p><a href="?unread=true">Unread</a> · <a href="?">All</a></p>`, template.HTMLEscapeString(i18n.Translate(language, "server_pages.notification_stream_connected")), template.HTMLEscapeString(i18n.Translate(language, "server_pages.notification_stream_disconnected")), template.HTMLEscapeString(i18n.Translate(language, "server_pages.mark_notification_as_read")), template.HTMLEscapeString(unreadText), template.HTMLEscapeString(unreadText))
	body.WriteString(`<ol class="notification-list">`)
	for _, notification := range notifications {
		fmt.Fprintf(&body, `<li class="notification-item" data-notification-id="%s">`, template.HTMLEscapeString(notification.ID))
		fmt.Fprintf(&body, `<h3>%s</h3><p>%s</p><p><span>%s</span> · <time datetime="%s">%s</time></p>`, template.HTMLEscapeString(notification.Title), template.HTMLEscapeString(notification.Message), template.HTMLEscapeString(notification.Type), notification.CreatedAt.UTC().Format(time.RFC3339), notification.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"))
		if link := safeNotificationLink(notification.Link); link != "" {
			fmt.Fprintf(&body, `<p><a href="%s">View details</a></p>`, template.HTMLEscapeString(link))
		}
		if !notification.Read {
			fmt.Fprintf(&body, `<form method="post" action="/users/notifications/%s/read"><input type="hidden" name="csrf_token" value="%s"><button type="submit">Mark as read</button></form>`, url.PathEscape(notification.ID), csrf)
		}
		body.WriteString(`</li>`)
	}
	body.WriteString(`</ol>`)
	body.WriteString(`</section>`)
	fmt.Fprintf(&body, `<form method="post" action="/users/notifications/read-all"><input type="hidden" name="csrf_token" value="%s"><button type="submit">Mark all read</button></form>`, csrf)
	if r.URL.Query().Get("confirm_clear") == "true" {
		fmt.Fprintf(&body, `<dialog open aria-labelledby="clear-notifications-heading"><h2 id="clear-notifications-heading">Clear notifications?</h2><p>This removes notification history for this account. Security events remain in the audit log.</p><form method="post" action="/users/notifications/clear"><input type="hidden" name="csrf_token" value="%s"><button type="submit">Clear all notifications</button></form><a href="/users/notifications">Cancel</a></dialog>`, csrf)
	} else {
		body.WriteString(`<p><a href="?confirm_clear=true">Clear all notifications</a></p>`)
	}
	a.userForm(w, r, userPageData{Title: "Notifications", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) userNotificationActionPage(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
	if !ok || session.TokenHash == "" {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if err := parseLimitedForm(w, r, 4096); err != nil || !a.validUserSessionCSRF(r, session) {
		http.Error(w, "The notification form expired. Reload and try again.", http.StatusForbidden)
		return
	}
	var err error
	switch {
	case strings.HasSuffix(r.URL.Path, "/notifications/read-all"):
		err = a.Store.MarkAllUserNotificationsRead(r.Context(), user.ID)
	case strings.HasSuffix(r.URL.Path, "/notifications/clear"):
		err = a.Store.ClearUserNotifications(r.Context(), user.ID)
	default:
		var updated bool
		updated, err = a.Store.MarkUserNotificationRead(r.Context(), user.ID, chi.URLParam(r, "notification_id"))
		if err == nil && !updated {
			http.NotFound(w, r)
			return
		}
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	http.Redirect(w, r, "/users/notifications", http.StatusSeeOther)
}

func (a *App) userNotificationCenterAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		notifications, err := a.Store.ListUserNotifications(r.Context(), user.ID, r.URL.Query().Get("unread") == "true")
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"notifications": notifications, "count": len(notifications)}})
	case http.MethodDelete:
		if err := a.Store.ClearUserNotifications(r.Context(), user.ID); err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"cleared": true}})
	default:
		w.Header().Set("Allow", "GET, DELETE")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or DELETE for user notifications.")
	}
}

func (a *App) userNotificationReadAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	if strings.HasSuffix(r.URL.Path, "/notifications/read-all") {
		if err := a.Store.MarkAllUserNotificationsRead(r.Context(), user.ID); err != nil {
			a.internalError(w, r, err)
			return
		}
	} else {
		updated, err := a.Store.MarkUserNotificationRead(r.Context(), user.ID, chi.URLParam(r, "notification_id"))
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if !updated {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Notification not found.")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"updated": true}})
}

func (a *App) userNotificationPreferencesAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return
	}
	if r.Method == http.MethodGet {
		preferences, err := a.Store.UserNotificationPreferences(r.Context(), user.ID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"notifications": preferences}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or PATCH for notification preferences.")
		return
	}
	var input struct {
		Notifications map[string]map[string]json.RawMessage `json:"notifications"`
	}
	if err := decodeConsentJSON(w, r, &input); err != nil || len(input.Notifications) == 0 {
		writeAPIError(w, http.StatusBadRequest, "INVALID_NOTIFICATION_PREFERENCES", "A valid notifications object is required.")
		return
	}
	preferences, err := a.Store.UserNotificationPreferences(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	provided := 0
	for channel, events := range input.Notifications {
		if channel != "webui" && channel != "email" {
			writeAPIError(w, http.StatusBadRequest, "INVALID_NOTIFICATION_PREFERENCES", "Only WebUI and Email preferences are available.")
			return
		}
		if len(events) == 0 {
			writeAPIError(w, http.StatusBadRequest, "INVALID_NOTIFICATION_PREFERENCES", "Each notification channel needs at least one event.")
			return
		}
		for event, raw := range events {
			var enabled bool
			if err := json.Unmarshal(raw, &enabled); err != nil {
				writeAPIError(w, http.StatusBadRequest, "INVALID_NOTIFICATION_PREFERENCES", "Notification values must be JSON booleans.")
				return
			}
			if channel == "webui" {
				if preferences.WebUI == nil {
					preferences.WebUI = make(map[string]bool)
				}
				preferences.WebUI[event] = enabled
			} else {
				if preferences.Email == nil {
					preferences.Email = make(map[string]bool)
				}
				preferences.Email[event] = enabled
			}
			provided++
		}
	}
	if provided == 0 {
		writeAPIError(w, http.StatusBadRequest, "INVALID_NOTIFICATION_PREFERENCES", "At least one event preference is required.")
		return
	}
	if err := a.Store.SaveUserNotificationPreferences(r.Context(), user.ID, preferences); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Notification preferences include an unsupported or required event.")
		return
	}
	updated, err := a.Store.UserNotificationPreferences(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"notifications": updated}})
}
