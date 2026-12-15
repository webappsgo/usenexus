package server

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func countUnreadNotifications(notifications []store.Notification) int {
	count := 0
	for _, notification := range notifications {
		if !notification.Read {
			count++
		}
	}
	return count
}

func (a *App) adminNotificationCenterPage(w http.ResponseWriter, r *http.Request) {
	_, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if !strings.EqualFold(chi.URLParam(r, "admin_username"), admin.Username) {
		http.NotFound(w, r)
		return
	}
	notifications, err := a.Store.ListAdminNotifications(r.Context(), admin.ID, r.URL.Query().Get("unread") == "true")
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	var body strings.Builder
	fmt.Fprintf(&body, `<nav aria-label="Notification settings"><a href="/server/%s/%s/notifications/preferences">Notification preferences</a></nav>`, template.HTMLEscapeString(a.configSnapshot().Server.AdminPath), url.PathEscape(admin.Username))
	adminNotificationsBase := "/server/" + url.PathEscape(a.configSnapshot().Server.AdminPath) + "/" + url.PathEscape(admin.Username) + "/notifications"
	language := requestLanguage(r)
	unreadCount := countUnreadNotifications(notifications)
	fmt.Fprintf(&body, `<section aria-labelledby="notifications-heading" data-notification-stream data-websocket-url="%s/ws" data-history-url="%s" data-connected-text="%s" data-disconnected-text="%s" data-mark-read-text="%s" data-unread-template="%s"><h2 id="notifications-heading">Notifications</h2><p data-notification-status role="status" aria-live="polite"></p><p data-notification-unread aria-live="polite">%s</p><p><a href="?unread=true">Unread</a> · <a href="?">All</a></p>`, template.HTMLEscapeString(adminNotificationsBase), template.HTMLEscapeString(adminNotificationsBase), template.HTMLEscapeString(i18n.Translate(language, "server_pages.notification_stream_connected")), template.HTMLEscapeString(i18n.Translate(language, "server_pages.notification_stream_disconnected")), template.HTMLEscapeString(i18n.Translate(language, "server_pages.mark_notification_as_read")), template.HTMLEscapeString(i18n.TranslatePlural(language, "plurals.unread_notifications", unreadCount)), template.HTMLEscapeString(i18n.TranslatePlural(language, "plurals.unread_notifications", unreadCount)))
	body.WriteString(`<ol class="notification-list">`)
	for _, notification := range notifications {
		fmt.Fprintf(&body, `<li class="notification-item" data-notification-id="%s">`, template.HTMLEscapeString(notification.ID))
		fmt.Fprintf(&body, `<h3>%s</h3><p>%s</p>`, template.HTMLEscapeString(notification.Title), template.HTMLEscapeString(notification.Message))
		fmt.Fprintf(&body, `<p><span>%s</span> · <time datetime="%s">%s</time></p>`, template.HTMLEscapeString(notification.Type), notification.CreatedAt.UTC().Format(time.RFC3339), notification.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"))
		if link := safeNotificationLink(notification.Link); link != "" {
			fmt.Fprintf(&body, `<p><a href="%s">View details</a></p>`, template.HTMLEscapeString(link))
		}
		if !notification.Read {
			fmt.Fprintf(&body, `<form method="post" action="/server/%s/%s/notifications/%s/read"><input type="hidden" name="csrf_token" value="%s"><button type="submit">Mark as read</button></form>`, template.HTMLEscapeString(a.configSnapshot().Server.AdminPath), url.PathEscape(admin.Username), url.PathEscape(notification.ID), template.HTMLEscapeString(a.adminCSRFToken(r)))
		}
		body.WriteString(`</li>`)
	}
	body.WriteString(`</ol>`)
	body.WriteString(`</section>`)
	csrf := template.HTMLEscapeString(a.adminCSRFToken(r))
	fmt.Fprintf(&body, `<form method="post" action="/server/%s/%s/notifications/read-all"><input type="hidden" name="csrf_token" value="%s"><button type="submit">Mark all read</button></form>`, template.HTMLEscapeString(a.configSnapshot().Server.AdminPath), url.PathEscape(admin.Username), csrf)
	if r.URL.Query().Get("confirm_clear") == "true" {
		fmt.Fprintf(&body, `<dialog open aria-labelledby="clear-notifications-heading"><h2 id="clear-notifications-heading">Clear notifications?</h2><p>This removes notification history for this administrator. Security events remain in the audit log.</p><form method="post" action="/server/%s/%s/notifications/clear"><input type="hidden" name="csrf_token" value="%s"><button type="submit">Clear all notifications</button></form><a href="/server/%s/%s/notifications">Cancel</a></dialog>`, template.HTMLEscapeString(a.configSnapshot().Server.AdminPath), url.PathEscape(admin.Username), csrf, template.HTMLEscapeString(a.configSnapshot().Server.AdminPath), url.PathEscape(admin.Username))
	} else {
		body.WriteString(`<p><a href="?confirm_clear=true">Clear all notifications</a></p>`)
	}
	a.writeAdminUserForm(w, r, userPageData{Title: "Notifications", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) adminNotificationActionPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	if !strings.EqualFold(chi.URLParam(r, "admin_username"), admin.Username) {
		http.NotFound(w, r)
		return
	}
	if err := parseLimitedForm(w, r, 8192); err != nil || !a.validSessionCSRF(r, session) {
		http.Error(w, "The notification form expired. Reload and try again.", http.StatusForbidden)
		return
	}
	var err error
	if strings.HasSuffix(r.URL.Path, "/notifications/read-all") {
		err = a.Store.MarkAllAdminNotificationsRead(r.Context(), admin.ID)
	} else if strings.HasSuffix(r.URL.Path, "/notifications/clear") {
		err = a.Store.ClearAdminNotifications(r.Context(), admin.ID)
	} else {
		var updated bool
		updated, err = a.Store.MarkAdminNotificationRead(r.Context(), admin.ID, chi.URLParam(r, "notification_id"))
		if err == nil && !updated {
			http.NotFound(w, r)
			return
		}
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/"+url.PathEscape(admin.Username)+"/notifications", http.StatusSeeOther)
}

func (a *App) adminNotificationCenterAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	if admin.ID == "operator" || !strings.EqualFold(chi.URLParam(r, "admin_username"), admin.Username) {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		notifications, err := a.Store.ListAdminNotifications(r.Context(), admin.ID, r.URL.Query().Get("unread") == "true")
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"notifications": notifications, "count": len(notifications)}})
	case http.MethodDelete:
		if token.Scope == "read" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
			return
		}
		if err := a.Store.ClearAdminNotifications(r.Context(), admin.ID); err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"cleared": true}})
	default:
		w.Header().Set("Allow", "GET, DELETE")
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or DELETE for administrator notifications.")
	}
}

func (a *App) adminNotificationReadAPI(w http.ResponseWriter, r *http.Request) {
	admin, token, ok := a.adminAPIIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator bearer authentication is required.")
		return
	}
	if admin.ID == "operator" || !strings.EqualFold(chi.URLParam(r, "admin_username"), admin.Username) {
		http.NotFound(w, r)
		return
	}
	if token.Scope == "read" {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
		return
	}
	if strings.HasSuffix(r.URL.Path, "/notifications/read-all") {
		if err := a.Store.MarkAllAdminNotificationsRead(r.Context(), admin.ID); err != nil {
			a.internalError(w, r, err)
			return
		}
	} else {
		updated, err := a.Store.MarkAdminNotificationRead(r.Context(), admin.ID, chi.URLParam(r, "notification_id"))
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

func (a *App) adminCSRFToken(r *http.Request) string {
	session, _, ok := a.currentAdmin(r)
	if !ok {
		return ""
	}
	cookie, err := r.Cookie("usenexus_csrf")
	if err != nil || !service.CSRFMatches(cookie.Value, session.CSRFHash) {
		return ""
	}
	return cookie.Value
}

func safeNotificationLink(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, "\\\r\n") {
		return ""
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" {
		return ""
	}
	return value
}
