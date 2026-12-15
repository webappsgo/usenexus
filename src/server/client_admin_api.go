package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/config"
	nameutil "github.com/webappsgo/usenexus/src/name"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type clientAdminIdentity struct {
	admin *store.Admin
	user  *store.User
}

func (a *App) clientAdminAuth(w http.ResponseWriter, r *http.Request, mutating bool) (clientAdminIdentity, bool) {
	if session, admin, ok := a.currentAdmin(r); ok {
		if mutating && !a.validSessionCSRF(r, session) {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Request verification failed.")
			return clientAdminIdentity{}, false
		}
		return clientAdminIdentity{admin: &admin}, true
	}
	admin, token, ok := a.adminAPIIdentity(r)
	if ok {
		if mutating && token.Scope == "read" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
			return clientAdminIdentity{}, false
		}
		return clientAdminIdentity{admin: &admin}, true
	}
	if session, user, ok := a.currentUser(r); ok {
		if mutating {
			authorization := strings.Fields(r.Header.Get("Authorization"))
			if len(authorization) == 2 && strings.EqualFold(authorization[0], "Bearer") && strings.HasPrefix(authorization[1], userTokenPrefix) {
				token, err := a.Store.UserAPITokenByHash(r.Context(), hashUserToken(authorization[1]), time.Now())
				if err != nil || token.Scope == "read" {
					writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
					return clientAdminIdentity{}, false
				}
			} else if r.Header.Get("Authorization") == "" {
				cookie, cookieErr := r.Cookie(userCSRFCookie)
				header := r.Header.Get("X-CSRF-Token")
				if cookieErr != nil || !service.CSRFMatches(cookie.Value, session.CSRFHash) || header == "" || !service.CSRFMatches(header, session.CSRFHash) {
					writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Request verification failed.")
					return clientAdminIdentity{}, false
				}
			}
		}
		return clientAdminIdentity{user: &user}, true
	}
	writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
	return clientAdminIdentity{}, false
}

func hashUserToken(token string) string {
	return service.HashToken(token)
}

func (a *App) mayManageGroup(group store.Group, identity clientAdminIdentity, w http.ResponseWriter, r *http.Request) bool {
	if identity.admin != nil {
		return true
	}
	if identity.user == nil {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return false
	}
	allowed, err := a.Store.IsGroupModerator(r.Context(), identity.user.ID, group.ID)
	if err != nil {
		a.internalError(w, r, err)
		return false
	}
	if !allowed {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Group moderator permission is required.")
		return false
	}
	return true
}

func (a *App) groupModerationAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.clientAdminAuth(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	group, err := a.Store.GroupByName(r.Context(), chi.URLParam(r, "group"))
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Group not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !a.mayManageGroup(group, identity, w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		limit, parseErr := optionalAPIInt(r.URL.Query().Get("limit"), 1, 100, 50)
		if parseErr != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "limit must be between 1 and 100.")
			return
		}
		items, listErr := a.Store.ListPendingModeration(r.Context(), group.Name, limit)
		if listErr != nil {
			a.internalError(w, r, listErr)
			return
		}
		data := make([]map[string]any, 0, len(items))
		for _, item := range items {
			data = append(data, map[string]any{
				"id": item.ID, "group_id": item.GroupID, "group_name": item.GroupName,
				"message_id": item.MessageID, "subject": item.Subject, "sender": item.Sender,
				"reason": item.Reason, "created_at": item.CreatedAt,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data, "count": len(data), "limit": limit})
	case http.MethodPost:
		messageID := chi.URLParam(r, "message_id")
		if messageID == "" {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A message ID is required.")
			return
		}
		var request struct {
			Decision string `json:"decision"`
			Reason   string `json:"reason"`
		}
		if err := decodeClientAdminJSON(w, r, &request, 8192); err != nil || (request.Decision != "approved" && request.Decision != "rejected") || len(request.Reason) > 500 {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Decision must be approved or rejected, with a reason of at most 500 characters.")
			return
		}
		itemID, findErr := a.moderationItemID(r, group.ID, messageID)
		if errors.Is(findErr, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Held article not found.")
			return
		}
		if findErr != nil {
			a.internalError(w, r, findErr)
			return
		}
		item, reviewErr := a.Store.ReviewModeration(r.Context(), itemID, group.ID, request.Decision, strings.TrimSpace(request.Reason))
		if errors.Is(reviewErr, store.ErrModerationItemNotFound) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Held article not found.")
			return
		}
		if reviewErr != nil {
			a.internalError(w, r, reviewErr)
			return
		}
		a.queueWebhookSummary(r.Context(), "article."+request.Decision, fmt.Sprintf("Article %s %s", item.MessageID, request.Decision), fmt.Sprintf("Article %s was %s in %s.", item.MessageID, request.Decision, group.Name), "info")
		if request.Decision == "approved" {
			if _, fanoutErr := a.Store.ProcessArticleFanout(r.Context(), 100); fanoutErr != nil {
				a.Logger.Error("process approved moderation article fanout", "message_id", item.MessageID, "error", fanoutErr)
			}
		}
		actor := audit.Actor{Type: "admin", ID: "operator"}
		if identity.admin != nil {
			actor.ID = identity.admin.Username
		} else if identity.user != nil {
			actor = audit.Actor{Type: "user", ID: identity.user.ID}
		}
		a.recordAudit(r, audit.Entry{Event: "moderation.article.reviewed", Category: "moderation", Severity: "info", Actor: actor, Target: map[string]any{"type": "moderation_item", "id": item.ID, "group": group.Name, "message_id": item.MessageID}, Details: map[string]any{"decision": request.Decision, "reason": strings.TrimSpace(request.Reason)}, Result: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"message_id": item.MessageID, "group": group.Name, "decision": request.Decision, "state": request.Decision}})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func (a *App) moderationItemID(r *http.Request, groupID, messageID string) (string, error) {
	var id string
	err := a.Store.Read(r.Context(), store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		return db.QueryRowContext(ctx, a.Store.Bind(`SELECT id FROM moderation_queue WHERE group_id = ? AND message_id = ? AND status = 'pending'`), groupID, messageID).Scan(&id)
	})
	return id, err
}

func (a *App) groupSubscribersAdminAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.clientAdminAuth(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	group, err := a.Store.GroupByName(r.Context(), chi.URLParam(r, "group"))
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Group not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !a.mayManageGroup(group, identity, w, r) {
		return
	}
	switch r.Method {
	case http.MethodGet:
		limit, parseErr := optionalAPIInt(r.URL.Query().Get("limit"), 1, 100, 50)
		offset, offsetErr := optionalAPIInt(r.URL.Query().Get("offset"), 0, 1000000, 0)
		if parseErr != nil || offsetErr != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Pagination values are invalid.")
			return
		}
		subscribers, listErr := a.Store.ListGroupSubscriptions(r.Context(), group.ID, limit, offset)
		if listErr != nil {
			a.internalError(w, r, listErr)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": subscribers, "count": len(subscribers), "limit": limit, "offset": offset})
	case http.MethodPost:
		var request struct {
			UserID       string `json:"user_id"`
			Email        string `json:"email"`
			DeliveryMode string `json:"delivery_mode"`
		}
		if err := decodeClientAdminJSON(w, r, &request, 8192); err != nil || (strings.TrimSpace(request.UserID) == "") == (strings.TrimSpace(request.Email) == "") {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Exactly one of user_id or email is required.")
			return
		}
		if request.DeliveryMode == "" {
			request.DeliveryMode = group.DefaultDeliveryMode
			if request.DeliveryMode == "" {
				request.DeliveryMode = "realtime"
			}
		}
		if !validSubscriptionDeliveryMode(request.DeliveryMode) {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Delivery mode is invalid.")
			return
		}
		if email := strings.ToLower(strings.TrimSpace(request.Email)); email != "" {
			if !validUserEmail(email) {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Enter a valid subscriber email address.")
				return
			}
			user, userErr := a.Store.UserByEmail(r.Context(), email)
			if errors.Is(userErr, sql.ErrNoRows) || userErr == nil && (!user.Verified || user.Suspended) {
				writeAPIError(w, http.StatusUnprocessableEntity, "USER_UNAVAILABLE", "Subscriber must be an active, verified account.")
				return
			}
			if userErr != nil {
				a.internalError(w, r, userErr)
				return
			}
			subscription, expiresAt, inviteErr := a.sendSubscriptionConfirmation(r, user, group, subscriptionRequest{DeliveryMode: request.DeliveryMode})
			if inviteErr != nil {
				switch {
				case errors.Is(inviteErr, errSubscriptionEmailUnavailable):
					writeAPIError(w, http.StatusServiceUnavailable, "EMAIL_UNAVAILABLE", "Email confirmation is unavailable.")
				case errors.Is(inviteErr, errSubscriptionPublicURL):
					writeAPIError(w, http.StatusServiceUnavailable, "PUBLIC_URL_UNAVAILABLE", "A public server address is required for email confirmation.")
				case errors.Is(inviteErr, errSubscriptionEmailDelivery):
					writeAPIError(w, http.StatusServiceUnavailable, "EMAIL_DELIVERY_FAILED", "The confirmation message could not be sent.")
				default:
					a.internalError(w, r, inviteErr)
				}
				return
			}
			a.recordAudit(r, subscriberAuditEntry(identity, group, user.ID, "subscriber.invited", map[string]any{"delivery_mode": request.DeliveryMode}))
			writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"id": subscription.ID, "group": group.Name, "delivery_mode": subscription.DeliveryMode, "confirmed": false, "confirmation_expires_at": expiresAt}})
			return
		}
		user, userErr := a.Store.UserByID(r.Context(), strings.TrimSpace(request.UserID))
		if errors.Is(userErr, sql.ErrNoRows) || userErr == nil && (!user.Verified || user.Suspended) {
			writeAPIError(w, http.StatusUnprocessableEntity, "USER_UNAVAILABLE", "Subscriber must be an active, verified account.")
			return
		}
		if userErr != nil {
			a.internalError(w, r, userErr)
			return
		}
		subscriptionID, idErr := clientAdminID()
		if idErr != nil {
			a.internalError(w, r, idErr)
			return
		}
		writeErr := a.Store.Write(r.Context(), store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
			_, err := tx.ExecContext(ctx, a.Store.Bind(`INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, tag_preferences, confirmed) VALUES (?, ?, ?, ?, '[]', 1) ON CONFLICT (user_id, group_id) DO UPDATE SET delivery_mode = excluded.delivery_mode, confirmed = 1`), subscriptionID, user.ID, group.ID, request.DeliveryMode)
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, a.Store.Bind(`DELETE FROM subscription_confirmations WHERE subscription_id = (SELECT id FROM subscriptions WHERE user_id = ? AND group_id = ?)`), user.ID, group.ID)
			return err
		})
		if writeErr != nil {
			a.internalError(w, r, writeErr)
			return
		}
		subscription, getErr := a.Store.SubscriptionByUserGroup(r.Context(), user.ID, group.ID)
		if getErr != nil {
			a.internalError(w, r, getErr)
			return
		}
		a.recordAudit(r, subscriberAuditEntry(identity, group, user.ID, "subscriber.added", map[string]any{"delivery_mode": request.DeliveryMode}))
		a.queueWebhookSummary(r.Context(), "subscriber.joined", "Subscriber joined "+group.Name, "A subscriber joined group "+group.Name+".", "info")
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": subscription})
	case http.MethodPatch, http.MethodDelete:
		var request struct {
			UserID       string `json:"user_id"`
			DeliveryMode string `json:"delivery_mode"`
		}
		if err := decodeClientAdminJSON(w, r, &request, 8192); err != nil || strings.TrimSpace(request.UserID) == "" {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "user_id is required.")
			return
		}
		if r.Method == http.MethodPatch {
			if !validSubscriptionDeliveryMode(request.DeliveryMode) {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Delivery mode is invalid.")
				return
			}
			subscription, updateErr := a.Store.UpdateSubscription(r.Context(), request.UserID, group.ID, request.DeliveryMode, "[]")
			if errors.Is(updateErr, sql.ErrNoRows) {
				writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Subscriber not found.")
				return
			}
			if updateErr != nil {
				a.internalError(w, r, updateErr)
				return
			}
			a.recordAudit(r, subscriberAuditEntry(identity, group, request.UserID, "subscriber.delivery_mode.changed", map[string]any{"delivery_mode": request.DeliveryMode}))
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": subscription})
			return
		}
		if removeErr := a.Store.DeleteSubscription(r.Context(), request.UserID, group.ID); errors.Is(removeErr, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Subscriber not found.")
			return
		} else if removeErr != nil {
			a.internalError(w, r, removeErr)
			return
		}
		a.recordAudit(r, subscriberAuditEntry(identity, group, request.UserID, "subscriber.removed", nil))
		a.queueWebhookSummary(r.Context(), "subscriber.left", "Subscriber left "+group.Name, "A subscriber left group "+group.Name+".", "info")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"removed": true}})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func (a *App) groupSubscribersCSVImportAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.clientAdminAuth(w, r, true)
	if !ok {
		return
	}
	group, err := a.Store.GroupByName(r.Context(), chi.URLParam(r, "group"))
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Group not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !a.mayManageGroup(group, identity, w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
		return
	}
	dryRun, err := config.ParseBool(r.URL.Query().Get("dry_run"), false)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "dry_run must be a valid boolean value.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	reader := csv.NewReader(r.Body)
	reader.FieldsPerRecord = 2
	header, err := reader.Read()
	if err != nil || len(header) != 2 || header[0] != "user_id" || header[1] != "delivery_mode" {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "CSV header must be user_id,delivery_mode.")
		return
	}
	users := make([]store.User, 0, 100)
	modes := make([]string, 0, 100)
	seen := make(map[string]struct{})
	defaultMode := group.DefaultDeliveryMode
	if defaultMode == "" {
		defaultMode = "realtime"
	}
	for rowNumber := 2; ; rowNumber++ {
		row, readErr := reader.Read()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "CSV row "+strconv.Itoa(rowNumber)+" is invalid or the upload exceeds 1 MiB.")
			return
		}
		if len(users) >= 1000 {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "CSV imports are limited to 1000 subscribers.")
			return
		}
		userID := strings.TrimSpace(row[0])
		mode := strings.TrimSpace(row[1])
		if userID == "" {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "CSV row "+strconv.Itoa(rowNumber)+" requires a user_id.")
			return
		}
		if _, duplicate := seen[userID]; duplicate {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "CSV contains duplicate user IDs.")
			return
		}
		seen[userID] = struct{}{}
		if mode == "" {
			mode = defaultMode
		}
		if !validSubscriptionDeliveryMode(mode) {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "CSV row "+strconv.Itoa(rowNumber)+" has an invalid delivery_mode.")
			return
		}
		user, userErr := a.Store.UserByID(r.Context(), userID)
		if errors.Is(userErr, sql.ErrNoRows) || userErr == nil && (!user.Verified || user.Suspended) {
			writeAPIError(w, http.StatusUnprocessableEntity, "USER_UNAVAILABLE", "CSV includes an account that is not active and verified.")
			return
		}
		if userErr != nil {
			a.internalError(w, r, userErr)
			return
		}
		users = append(users, user)
		modes = append(modes, mode)
	}
	if len(users) == 0 {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "CSV must include at least one subscriber row.")
		return
	}
	if !dryRun {
		ids := make([]string, len(users))
		for index := range ids {
			ids[index], err = clientAdminID()
			if err != nil {
				a.internalError(w, r, err)
				return
			}
		}
		if err := a.Store.Write(r.Context(), store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
			for index, user := range users {
				if _, execErr := tx.ExecContext(ctx, a.Store.Bind(`INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, tag_preferences, confirmed) VALUES (?, ?, ?, ?, '[]', 1) ON CONFLICT (user_id, group_id) DO UPDATE SET delivery_mode = excluded.delivery_mode, confirmed = 1`), ids[index], user.ID, group.ID, modes[index]); execErr != nil {
					return execErr
				}
				if _, execErr := tx.ExecContext(ctx, a.Store.Bind(`DELETE FROM subscription_confirmations WHERE subscription_id = (SELECT id FROM subscriptions WHERE user_id = ? AND group_id = ?)`), user.ID, group.ID); execErr != nil {
					return execErr
				}
			}
			return nil
		}); err != nil {
			a.internalError(w, r, err)
			return
		}
		for index, user := range users {
			a.recordAudit(r, subscriberAuditEntry(identity, group, user.ID, "subscriber.added", map[string]any{"delivery_mode": modes[index], "source": "csv_import"}))
		}
		a.queueWebhookSummary(r.Context(), "subscriber.joined", "Subscribers joined "+group.Name, fmt.Sprintf("%d subscribers joined group %s.", len(users), group.Name), "info")
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"group": group.Name, "validated": len(users), "imported": len(users), "dry_run": dryRun}})
}

func subscriberAuditEntry(identity clientAdminIdentity, group store.Group, userID, event string, details map[string]any) audit.Entry {
	actor := audit.Actor{Type: "admin", ID: "operator"}
	if identity.admin != nil {
		actor.ID = identity.admin.Username
	} else if identity.user != nil {
		actor = audit.Actor{Type: "user", ID: identity.user.ID}
	}
	return audit.Entry{Event: event, Category: "users", Severity: "info", Actor: actor, Target: map[string]any{"type": "subscription", "user_id": userID, "group": group.Name}, Details: details, Result: "success"}
}

func decodeClientAdminJSON(w http.ResponseWriter, r *http.Request, target any, maxBytes int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}

func optionalAPIInt(raw string, min, max, fallback int) (int, error) {
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < min || value > max {
		return 0, fmt.Errorf("value is outside allowed range")
	}
	return value, nil
}

func validSubscriptionDeliveryMode(mode string) bool {
	return mode == "realtime" || mode == "digest" || mode == "nomail" || mode == "announcement"
}

func clientAdminID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	encoded := hex.EncodeToString(raw[:])
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}

func (a *App) clientUsersAdminAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.clientAdminAuth(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	if identity.admin == nil {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Server administrator access is required.")
		return
	}
	switch r.Method {
	case http.MethodGet:
		limit, err := optionalAPIInt(r.URL.Query().Get("limit"), 1, 100, 100)
		offset, offsetErr := optionalAPIInt(r.URL.Query().Get("offset"), 0, 1000000, 0)
		if err != nil || offsetErr != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Pagination values are invalid.")
			return
		}
		users, err := a.Store.ListUsers(r.Context(), limit, offset)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": users, "count": len(users), "limit": limit, "offset": offset})
	case http.MethodPatch:
		var request struct {
			Suspended *bool `json:"suspended"`
		}
		if err := decodeClientAdminJSON(w, r, &request, 2048); err != nil || request.Suspended == nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "suspended must be true or false.")
			return
		}
		userID := chi.URLParam(r, "user_id")
		if err := a.Store.SetUserSuspended(r.Context(), userID, *request.Suspended); errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "User not found.")
			return
		} else if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"user_id": userID, "suspended": *request.Suspended}})
	case http.MethodPost:
		var request struct {
			Username string `json:"username"`
			Email    string `json:"email"`
		}
		if err := decodeClientAdminJSON(w, r, &request, 4096); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid invite request.")
			return
		}
		username := nameutil.Normalize(request.Username)
		email := strings.ToLower(strings.TrimSpace(request.Email))
		if !validRegularUsername(username) || !validUserEmail(email) || !a.allowedUserEmailDomain(email) {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Enter a permitted username and email address.")
			return
		}
		if _, err := a.Store.UserByUsername(r.Context(), username); err == nil {
			writeAPIError(w, http.StatusConflict, "CONFLICT", "Unable to create invite.")
			return
		} else if !errors.Is(err, sql.ErrNoRows) {
			a.internalError(w, r, err)
			return
		}
		if _, err := a.Store.UserByEmail(r.Context(), email); err == nil {
			writeAPIError(w, http.StatusConflict, "CONFLICT", "Unable to create invite.")
			return
		} else if !errors.Is(err, sql.ErrNoRows) {
			a.internalError(w, r, err)
			return
		}
		raw, err := service.NewSecret(32)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		days := a.configSnapshot().Users.Registration.InviteExpirationDays
		if days < 1 {
			days = 7
		}
		if err := a.Store.CreateUserInvite(r.Context(), store.UserInvite{TokenHash: service.HashToken(raw), Username: username, Email: email, CreatedBy: identity.admin.ID, MaxUses: 1, ExpiresAt: time.Now().Add(time.Duration(days) * 24 * time.Hour)}); err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]string{"username": username, "invite_path": "/server/auth/invite/user/" + raw}})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func (a *App) clientArticleAdminAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.clientAdminAuth(w, r, true)
	if !ok {
		return
	}
	if identity.admin == nil {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Server administrator access is required.")
		return
	}
	if r.Method != http.MethodPost || chi.URLParam(r, "action") != "cancel" && !strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/cancel") {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Only article cancellation is supported.")
		return
	}
	messageID := chi.URLParam(r, "message_id")
	var changed int64
	err := a.Store.Write(r.Context(), store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
		result, err := tx.ExecContext(ctx, a.Store.Bind(`UPDATE articles SET state = 'cancelled' WHERE message_id = ? AND state = 'active'`), messageID)
		if err != nil {
			return err
		}
		changed, err = result.RowsAffected()
		return err
	})
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if changed == 0 {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Active article not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"message_id": messageID, "state": "cancelled"}})
}

func (a *App) clientArticleSearchAPI(w http.ResponseWriter, r *http.Request) {
	limit, err := optionalAPIInt(r.URL.Query().Get("limit"), 1, 100, 50)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "limit must be between 1 and 100.")
		return
	}
	query := `SELECT DISTINCT a.message_id, a.subject, a.sender, a.created_at, a.origin, a.state FROM articles a JOIN group_articles ga ON ga.message_id = a.message_id JOIN groups g ON g.id = ga.group_id WHERE a.state = 'active' AND g.visibility = 'public'`
	args := make([]any, 0, 7)
	for _, filter := range []struct{ key, column string }{{"group", "g.name"}, {"sender", "a.sender"}, {"subject", "a.subject"}} {
		if value := strings.TrimSpace(r.URL.Query().Get(filter.key)); value != "" {
			query += " AND " + filter.column + " LIKE ?"
			args = append(args, "%"+value+"%")
		}
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("from")); raw != "" {
		if _, err := time.Parse(time.RFC3339, raw); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "from must be an RFC3339 timestamp.")
			return
		}
		query += " AND a.created_at >= ?"
		args = append(args, raw)
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("to")); raw != "" {
		if _, err := time.Parse(time.RFC3339, raw); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "to must be an RFC3339 timestamp.")
			return
		}
		query += " AND a.created_at <= ?"
		args = append(args, raw)
	}
	query += " ORDER BY a.created_at DESC LIMIT ?"
	args = append(args, limit)
	items := make([]map[string]any, 0)
	err = a.Store.Read(r.Context(), store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		rows, err := db.QueryContext(ctx, a.Store.Bind(query), args...)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id, subject, sender, origin, state string
			var created time.Time
			if err := rows.Scan(&id, &subject, &sender, &created, &origin, &state); err != nil {
				return err
			}
			items = append(items, map[string]any{"message_id": id, "subject": subject, "sender": sender, "created_at": created, "origin": origin, "state": state})
		}
		return rows.Err()
	})
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": items, "count": len(items), "limit": limit})
}

func (a *App) groupSenderHoldAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.clientAdminAuth(w, r, true)
	if !ok {
		return
	}
	group, err := a.Store.GroupByName(r.Context(), chi.URLParam(r, "group"))
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Group not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !a.mayManageGroup(group, identity, w, r) {
		return
	}
	var request struct {
		SenderPattern string `json:"sender_pattern"`
	}
	if err := decodeClientAdminJSON(w, r, &request, 2048); err != nil || strings.TrimSpace(request.SenderPattern) == "" {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "sender_pattern is required.")
		return
	}
	pattern := strings.ToLower(strings.TrimSpace(request.SenderPattern))
	action := chi.URLParam(r, "action")
	switch action {
	case "hold":
		group.HoldSenders = append(group.HoldSenders, pattern)
	case "unhold":
		kept := group.HoldSenders[:0]
		for _, current := range group.HoldSenders {
			if current != pattern {
				kept = append(kept, current)
			}
		}
		group.HoldSenders = kept
	default:
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Sender action not found.")
		return
	}
	if err := a.Store.SaveGroupSenderRules(r.Context(), group.ID, group); err != nil {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Sender pattern is invalid or the group has too many sender rules.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"group": group.Name, "sender_pattern": pattern, "action": action}})
}

func (a *App) clientAuditAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.clientAdminAuth(w, r, false)
	if !ok {
		return
	}
	if identity.admin == nil {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Server administrator access is required.")
		return
	}
	records, err := a.auditRecords(r)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	matching := filterAuditRecords(records, readAuditFilters(r.URL.Query()), time.Now().UTC())
	if resourceType := strings.TrimSpace(r.URL.Query().Get("resource_type")); resourceType != "" {
		filtered := matching[:0]
		for _, record := range matching {
			if strings.EqualFold(record.ResourceType, resourceType) {
				filtered = append(filtered, record)
			}
		}
		matching = filtered
	}
	if strings.HasSuffix(r.URL.Path, "/export") {
		format := r.URL.Query().Get("format")
		if format == "" {
			format = "json"
		}
		if format != "csv" && format != "json" {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "format must be json or csv.")
			return
		}
		if !writeAuditExportWithOptions(w, matching, format, a.configSnapshot().Server.Logs.Audit.MaskUsernames, a.configSnapshot().Server.Logs.Audit.IncludeUserAgent) {
			a.internalError(w, r, fmt.Errorf("write audit export"))
		}
		return
	}
	entries := make([]audit.Entry, 0, len(matching))
	for _, record := range matching {
		entries = append(entries, audit.SanitizeEntryWithOptions(record.Entry, a.configSnapshot().Server.Logs.Audit.MaskUsernames, a.configSnapshot().Server.Logs.Audit.IncludeUserAgent))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": entries, "count": len(entries)})
}

func (a *App) clientServerStatusAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.clientAdminAuth(w, r, false)
	if !ok {
		return
	}
	if identity.admin == nil {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Server administrator access is required.")
		return
	}
	a.healthJSON(w, r)
}

func (a *App) adminServerStatsAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.clientAdminAuth(w, r, false)
	if !ok {
		return
	}
	if identity.admin == nil {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Server administrator access is required.")
		return
	}
	health := a.buildHealthResponse()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"status":             health.Status,
		"uptime":             health.Uptime,
		"requests":           health.Stats,
		"server_database":    a.Store.Stats(store.ServerOwner),
		"users_database":     a.Store.Stats(store.UsersOwner),
		"active_connections": health.Stats.ActiveConns,
	}})
}

type clientWebhookRecord struct {
	ID        string    `json:"id"`
	Endpoint  string    `json:"endpoint_url"`
	Events    []string  `json:"events"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
}

func (a *App) clientWebhooksAdminAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := a.clientAdminAuth(w, r, r.Method != http.MethodGet)
	if !ok {
		return
	}
	if identity.admin == nil {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Server administrator access is required.")
		return
	}
	webhookID := chi.URLParam(r, "webhook")
	switch r.Method {
	case http.MethodGet:
		if webhookID != "" {
			webhook, err := a.clientWebhookByID(r.Context(), webhookID)
			if errors.Is(err, sql.ErrNoRows) {
				writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Webhook not found.")
				return
			}
			if err != nil {
				a.internalError(w, r, err)
				return
			}
			limit, limitErr := optionalAPIInt(r.URL.Query().Get("limit"), 1, 100, 20)
			if limitErr != nil {
				writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "limit must be between 1 and 100.")
				return
			}
			deliveries, historyErr := a.Store.WebhookDeliveryHistory(r.Context(), webhookID, limit)
			if historyErr != nil {
				a.internalError(w, r, historyErr)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": webhook, "recent_deliveries": deliveries, "delivery_log_available": true})
			return
		}
		limit, limitErr := optionalAPIInt(r.URL.Query().Get("limit"), 1, 100, 50)
		offset, offsetErr := optionalAPIInt(r.URL.Query().Get("offset"), 0, 1000000, 0)
		if limitErr != nil || offsetErr != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Pagination values are invalid.")
			return
		}
		items := make([]clientWebhookRecord, 0)
		err := a.Store.Read(r.Context(), store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
			rows, err := db.QueryContext(ctx, a.Store.Bind(`SELECT id, endpoint_url, events, enabled, created_at FROM webhooks ORDER BY created_at DESC, id LIMIT ? OFFSET ?`), limit, offset)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				item, scanErr := scanClientWebhook(rows)
				if scanErr != nil {
					return scanErr
				}
				items = append(items, item)
			}
			return rows.Err()
		})
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": items, "count": len(items), "limit": limit, "offset": offset})
	case http.MethodPost:
		if webhookID != "" {
			writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
			return
		}
		var request struct {
			Endpoint string   `json:"endpoint_url"`
			Events   []string `json:"events"`
			Secret   string   `json:"secret"`
			Enabled  *bool    `json:"enabled"`
		}
		if err := decodeClientAdminJSON(w, r, &request, 16384); err != nil || strings.TrimSpace(request.Endpoint) == "" || len(request.Events) == 0 || len(request.Secret) < 32 {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "endpoint_url, at least one event, and a signing secret of 32 or more characters are required.")
			return
		}
		endpoint, eventJSON, secretCiphertext, enabled, valid := a.prepareClientWebhook(r, request.Endpoint, request.Events, request.Secret, request.Enabled)
		if !valid {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Webhook URL or event list is invalid.")
			return
		}
		id, err := clientAdminID()
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if err := a.Store.Write(r.Context(), store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
			_, err := tx.ExecContext(ctx, a.Store.Bind(`INSERT INTO webhooks (id, endpoint_url, secret_ciphertext, events, enabled) VALUES (?, ?, ?, ?, ?)`), id, endpoint, secretCiphertext, eventJSON, enabled)
			return err
		}); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordClientWebhookAudit(r, identity, "webhook.created", id)
		item, err := a.clientWebhookByID(r.Context(), id)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": item})
	case http.MethodPatch:
		if webhookID == "" {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A webhook ID is required.")
			return
		}
		var request struct {
			Endpoint *string   `json:"endpoint_url"`
			Events   *[]string `json:"events"`
			Secret   *string   `json:"secret"`
			Enabled  *bool     `json:"enabled"`
		}
		if err := decodeClientAdminJSON(w, r, &request, 16384); err != nil || request.Endpoint == nil && request.Events == nil && request.Secret == nil && request.Enabled == nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Provide at least one supported webhook setting.")
			return
		}
		var endpoint string
		var secretCiphertext []byte
		var eventsRaw string
		var enabled int
		err := a.Store.Read(r.Context(), store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
			return db.QueryRowContext(ctx, a.Store.Bind(`SELECT endpoint_url, secret_ciphertext, events, enabled FROM webhooks WHERE id = ?`), webhookID).Scan(&endpoint, &secretCiphertext, &eventsRaw, &enabled)
		})
		if errors.Is(err, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Webhook not found.")
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		var events []string
		if err := json.Unmarshal([]byte(eventsRaw), &events); err != nil {
			a.internalError(w, r, err)
			return
		}
		if request.Endpoint != nil {
			endpoint = *request.Endpoint
		}
		if request.Events != nil {
			events = *request.Events
		}
		if strings.TrimSpace(endpoint) == "" || !validClientWebhookEvents(events) {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Webhook URL or event list is invalid.")
			return
		}
		if err := validateClientWebhookURL(r.Context(), endpoint, a.configSnapshot().Server.Webhooks.AllowPrivateTargets); err != nil {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Webhook URL must use HTTPS and resolve to an allowed address.")
			return
		}
		if request.Secret != nil {
			if len(*request.Secret) < 32 {
				writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Webhook signing secrets must be at least 32 characters.")
				return
			}
			secretCiphertext, err = service.EncryptSecret(a.installationKey, []byte(*request.Secret))
			if err != nil {
				a.internalError(w, r, err)
				return
			}
		}
		if request.Enabled != nil {
			enabled = 0
			if *request.Enabled {
				enabled = 1
			}
		}
		eventJSON, err := json.Marshal(events)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if err := a.Store.Write(r.Context(), store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
			_, err := tx.ExecContext(ctx, a.Store.Bind(`UPDATE webhooks SET endpoint_url = ?, secret_ciphertext = ?, events = ?, enabled = ? WHERE id = ?`), strings.TrimSpace(endpoint), secretCiphertext, string(eventJSON), enabled, webhookID)
			return err
		}); err != nil {
			a.internalError(w, r, err)
			return
		}
		a.recordClientWebhookAudit(r, identity, "webhook.updated", webhookID)
		item, err := a.clientWebhookByID(r.Context(), webhookID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": item})
	case http.MethodDelete:
		if webhookID == "" {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "A webhook ID is required.")
			return
		}
		var changed int64
		err := a.Store.Write(r.Context(), store.ServerOwner, func(ctx context.Context, tx store.WriteTx) error {
			if _, execErr := tx.ExecContext(ctx, a.Store.Bind(`DELETE FROM webhook_deliveries WHERE webhook_id = ?`), webhookID); execErr != nil {
				return execErr
			}
			result, execErr := tx.ExecContext(ctx, a.Store.Bind(`DELETE FROM webhooks WHERE id = ?`), webhookID)
			if execErr != nil {
				return execErr
			}
			changed, execErr = result.RowsAffected()
			return execErr
		})
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if changed == 0 {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Webhook not found.")
			return
		}
		a.recordClientWebhookAudit(r, identity, "webhook.deleted", webhookID)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]bool{"deleted": true}})
	default:
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.")
	}
}

func (a *App) clientWebhookByID(ctx context.Context, id string) (clientWebhookRecord, error) {
	var item clientWebhookRecord
	err := a.Store.Read(ctx, store.ServerOwner, func(ctx context.Context, db store.ReadOnlyDatabase) error {
		row := db.QueryRowContext(ctx, a.Store.Bind(`SELECT id, endpoint_url, events, enabled, created_at FROM webhooks WHERE id = ?`), id)
		var eventsRaw string
		var enabled int
		if err := row.Scan(&item.ID, &item.Endpoint, &eventsRaw, &enabled, &item.CreatedAt); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(eventsRaw), &item.Events); err != nil {
			return err
		}
		item.Enabled = enabled != 0
		return nil
	})
	return item, err
}

func scanClientWebhook(row *sql.Rows) (clientWebhookRecord, error) {
	var item clientWebhookRecord
	var eventsRaw string
	var enabled int
	if err := row.Scan(&item.ID, &item.Endpoint, &eventsRaw, &enabled, &item.CreatedAt); err != nil {
		return clientWebhookRecord{}, err
	}
	if err := json.Unmarshal([]byte(eventsRaw), &item.Events); err != nil {
		return clientWebhookRecord{}, err
	}
	item.Enabled = enabled != 0
	return item, nil
}

func (a *App) prepareClientWebhook(r *http.Request, endpoint string, events []string, secret string, requestedEnabled *bool) (string, string, []byte, int, bool) {
	endpoint = strings.TrimSpace(endpoint)
	if err := validateClientWebhookURL(r.Context(), endpoint, a.configSnapshot().Server.Webhooks.AllowPrivateTargets); err != nil || !validClientWebhookEvents(events) {
		return "", "", nil, 0, false
	}
	encodedEvents, err := json.Marshal(events)
	if err != nil {
		return "", "", nil, 0, false
	}
	ciphertext, err := service.EncryptSecret(a.installationKey, []byte(secret))
	if err != nil {
		return "", "", nil, 0, false
	}
	enabled := 1
	if requestedEnabled != nil && !*requestedEnabled {
		enabled = 0
	}
	return endpoint, string(encodedEvents), ciphertext, enabled, true
}

func validClientWebhookEvents(events []string) bool {
	allowed := map[string]bool{"article.posted": true, "article.held": true, "article.approved": true, "article.rejected": true, "subscriber.joined": true, "subscriber.left": true, "peer.state_changed": true, "tls.renewed": true, "tls.expiring": true}
	if len(events) == 0 || len(events) > len(allowed) {
		return false
	}
	seen := make(map[string]struct{}, len(events))
	for _, event := range events {
		if !allowed[event] {
			return false
		}
		if _, ok := seen[event]; ok {
			return false
		}
		seen[event] = struct{}{}
	}
	return true
}

func validateClientWebhookURL(ctx context.Context, raw string, allowPrivateTargets bool) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" || parsed.Scheme != "https" {
		return errors.New("invalid webhook URL")
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if !allowPrivateTargets && (host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local")) {
		return errors.New("local webhook destinations are not allowed")
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addresses) == 0 {
		return errors.New("webhook destination must resolve")
	}
	for _, address := range addresses {
		ip := address.IP
		if !validWebhookDestinationIP(ip, allowPrivateTargets) {
			return errors.New("webhook destination must resolve only to public addresses")
		}
	}
	return nil
}

func (a *App) recordClientWebhookAudit(r *http.Request, identity clientAdminIdentity, event, webhookID string) {
	a.recordAudit(r, audit.Entry{Event: event, Category: "admin", Severity: "info", Actor: audit.Actor{Type: "admin", ID: identity.admin.Username}, Target: map[string]any{"type": "webhook", "id": webhookID}, Result: "success"})
}
