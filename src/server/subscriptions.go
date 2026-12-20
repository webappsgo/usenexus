package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type subscriptionRequest struct {
	DeliveryMode   string   `json:"delivery_mode"`
	TagPreferences []string `json:"tag_preferences"`
	Comment        string   `json:"comment,omitempty"`
}

var (
	errSubscriptionEmailUnavailable = errors.New("subscription email confirmation is unavailable")
	errSubscriptionPublicURL        = errors.New("a public server address is required for email confirmation")
	errSubscriptionEmailDelivery    = errors.New("subscription confirmation email could not be sent")
)

func (a *App) groupSubscriptionsAPI(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", translateServerPageText(requestLanguage(r), "Authentication is required."))
		return
	}
	group, err := a.Store.GroupByName(r.Context(), chi.URLParam(r, "group"))
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", translateServerPageText(requestLanguage(r), "Group not found."))
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if group.Visibility != "public" {
		moderator, moderatorErr := a.Store.IsGroupModerator(r.Context(), user.ID, group.ID)
		if moderatorErr != nil {
			a.internalError(w, r, moderatorErr)
			return
		}
		_, membershipErr := a.Store.SubscriptionByUserGroup(r.Context(), user.ID, group.ID)
		if !moderator && errors.Is(membershipErr, sql.ErrNoRows) {
			writeAPIError(w, http.StatusNotFound, "NOT_FOUND", translateServerPageText(requestLanguage(r), "Group not found."))
			return
		}
		if membershipErr != nil && !errors.Is(membershipErr, sql.ErrNoRows) {
			a.internalError(w, r, membershipErr)
			return
		}
		if r.Method == http.MethodPost {
			writeAPIError(w, http.StatusConflict, "PRIVATE_GROUP", translateServerPageText(requestLanguage(r), "Private group membership is invitation-only."))
			return
		}
	}
	switch r.Method {
	case http.MethodGet:
		a.getGroupSubscriptionsAPI(w, r, user, group)
	case http.MethodPost:
		a.createGroupSubscriptionAPI(w, r, user, group)
	case http.MethodPatch:
		a.updateGroupSubscriptionAPI(w, r, user, group)
	case http.MethodDelete:
		a.deleteGroupSubscriptionAPI(w, r, user, group)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (a *App) getGroupSubscriptionsAPI(w http.ResponseWriter, r *http.Request, user store.User, group store.Group) {
	moderator, err := a.Store.IsGroupModerator(r.Context(), user.ID, group.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if moderator {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		subscriptions, err := a.Store.ListGroupSubscriptions(r.Context(), group.ID, limit, offset)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": subscriptions, "count": len(subscriptions), "limit": limit, "offset": offset})
		return
	}
	subscription, err := a.Store.SubscriptionByUserGroup(r.Context(), user.ID, group.ID)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"subscribed": false}})
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"subscribed": true, "subscription": subscription}})
}

func (a *App) groupSubscriptionRequestsAPI(w http.ResponseWriter, r *http.Request) {
	user, _, isAdmin, ok := a.subscriptionRequestActor(w, r, false)
	if !ok {
		return
	}
	group, err := a.Store.GroupByName(r.Context(), chi.URLParam(r, "group"))
	if errors.Is(err, sql.ErrNoRows) || err == nil && (group.Visibility != "public" || !group.MembershipModerated) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Membership requests not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !isAdmin {
		moderator, checkErr := a.Store.IsGroupModerator(r.Context(), user.ID, group.ID)
		if checkErr != nil {
			a.internalError(w, r, checkErr)
			return
		}
		if !moderator {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Group moderator permission is required.")
			return
		}
	}
	limit, err := parseRequestPageInt(r.URL.Query().Get("limit"), 50, 100)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Request limit is invalid.")
		return
	}
	offset, err := parseRequestPageInt(r.URL.Query().Get("offset"), 0, 1<<31-1)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Request offset is invalid.")
		return
	}
	requests, err := a.Store.ListPendingSubscriptionRequests(r.Context(), group.ID, limit, offset)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": requests, "count": len(requests), "limit": limit, "offset": offset})
}

func (a *App) groupSubscriptionRequestDecisionAPI(w http.ResponseWriter, r *http.Request) {
	user, admin, isAdmin, ok := a.subscriptionRequestActor(w, r, true)
	if !ok {
		return
	}
	group, err := a.Store.GroupByName(r.Context(), chi.URLParam(r, "group"))
	if errors.Is(err, sql.ErrNoRows) || err == nil && (group.Visibility != "public" || !group.MembershipModerated) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Membership request not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !isAdmin {
		moderator, checkErr := a.Store.IsGroupModerator(r.Context(), user.ID, group.ID)
		if checkErr != nil {
			a.internalError(w, r, checkErr)
			return
		}
		if !moderator {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Group moderator permission is required.")
			return
		}
	}
	decisionID := strings.TrimSpace(chi.URLParam(r, "subscription_id"))
	if decisionID == "" || len(decisionID) > 128 {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Membership request ID is invalid.")
		return
	}
	var input struct {
		Decision string `json:"decision"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := newRequestJSONDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid membership decision.")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) || input.Decision != "approve" && input.Decision != "reject" {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Decision must be approve or reject.")
		return
	}
	approved := input.Decision == "approve"
	pending, err := a.Store.SubscriptionByID(r.Context(), decisionID)
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Membership request not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	request, err := a.Store.DecideSubscriptionRequest(r.Context(), group.ID, decisionID, approved)
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Membership request not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	actor := audit.Actor{Type: "user", ID: user.ID}
	if isAdmin {
		actor = audit.Actor{Type: "admin", ID: admin.Username}
	}
	a.recordAudit(r, audit.Entry{Event: "subscription.request.reviewed", Category: "subscriptions", Severity: "info", Actor: actor, Target: map[string]any{"type": "subscription_request", "id": request.ID, "group": group.Name}, Details: map[string]any{"decision": input.Decision}, Result: "success"})
	if approved {
		a.notifySubscriptionJoined(r.Context(), r, group, pending.UserID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": request.ID, "decision": input.Decision, "status": request.Status}})
}

func (a *App) subscriptionRequestActor(w http.ResponseWriter, r *http.Request, mutating bool) (store.User, store.Admin, bool, bool) {
	if session, admin, ok := a.currentAdmin(r); ok {
		if mutating && !a.validSessionCSRF(r, session) {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Request verification failed.")
			return store.User{}, store.Admin{}, false, false
		}
		return store.User{}, admin, true, true
	}
	if admin, token, ok := a.adminAPIIdentity(r); ok {
		if mutating && token.Scope == "read" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
			return store.User{}, store.Admin{}, false, false
		}
		return store.User{}, admin, true, true
	}
	_, user, ok := a.currentUser(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
		return store.User{}, store.Admin{}, false, false
	}
	if !mutating {
		return user, store.Admin{}, false, true
	}
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(header, "Bearer ") {
		token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
		if !strings.HasPrefix(token, userTokenPrefix) {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "A user token cannot change membership requests.")
			return store.User{}, store.Admin{}, false, false
		}
		apiToken, err := a.Store.UserAPITokenByHash(r.Context(), service.HashToken(token), time.Now())
		if err != nil {
			writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication is required.")
			return store.User{}, store.Admin{}, false, false
		}
		if apiToken.Scope == "read" {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "This token does not allow changes.")
			return store.User{}, store.Admin{}, false, false
		}
		return user, store.Admin{}, false, true
	}
	if !a.validUserCSRF(r) {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Request verification failed.")
		return store.User{}, store.Admin{}, false, false
	}
	return user, store.Admin{}, false, true
}

func parseRequestPageInt(value string, fallback, max int) (int, error) {
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < 0 || parsed > max {
		return 0, errors.New("pagination value is outside the supported range")
	}
	return parsed, nil
}

func (a *App) createGroupSubscriptionAPI(w http.ResponseWriter, r *http.Request, user store.User, group store.Group) {
	request := subscriptionRequest{DeliveryMode: group.DefaultDeliveryMode}
	if request.DeliveryMode == "" {
		request.DeliveryMode = "realtime"
	}
	if err := decodeSubscriptionRequest(w, r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", translateServerPageText(requestLanguage(r), "Invalid subscription request."))
		return
	}
	if request.DeliveryMode == "" {
		request.DeliveryMode = "realtime"
	}
	if !validSubscriptionRequest(request) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", translateServerPageText(requestLanguage(r), "Subscription preferences are invalid."))
		return
	}
	current, err := a.Store.SubscriptionByUserGroup(r.Context(), user.ID, group.ID)
	if err == nil && current.Confirmed {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": current})
		return
	}
	if err == nil && current.MembershipStatus == "pending_review" {
		writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"id": current.ID, "group": group.Name, "confirmed": true, "status": current.MembershipStatus}})
		return
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		a.internalError(w, r, err)
		return
	}
	subscription, expiresAt, err := a.sendSubscriptionConfirmation(r, user, group, request)
	if err != nil {
		switch {
		case errors.Is(err, errSubscriptionEmailUnavailable):
			writeAPIError(w, http.StatusServiceUnavailable, "EMAIL_UNAVAILABLE", translateServerPageText(requestLanguage(r), "Email confirmation is unavailable."))
		case errors.Is(err, errSubscriptionPublicURL):
			writeAPIError(w, http.StatusServiceUnavailable, "PUBLIC_URL_UNAVAILABLE", translateServerPageText(requestLanguage(r), "A public server address is required for email confirmation."))
		case errors.Is(err, errSubscriptionEmailDelivery):
			writeAPIError(w, http.StatusServiceUnavailable, "EMAIL_DELIVERY_FAILED", translateServerPageText(requestLanguage(r), "The confirmation message could not be sent."))
		default:
			a.internalError(w, r, err)
		}
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]any{"id": subscription.ID, "group": group.Name, "delivery_mode": subscription.DeliveryMode, "confirmed": false, "confirmation_expires_at": expiresAt}})
}

func (a *App) sendSubscriptionConfirmation(r *http.Request, user store.User, group store.Group, request subscriptionRequest) (store.Subscription, time.Time, error) {
	if !a.emailConfigured() {
		return store.Subscription{}, time.Time{}, errSubscriptionEmailUnavailable
	}
	publicURL, absolute := a.BuildAbsoluteURL(r, "/server/auth/subscriptions/confirm/")
	if !absolute || a.requestFQDN(r) == "" {
		a.warnMissingPublicOrigin(r, "subscription confirmation email")
		return store.Subscription{}, time.Time{}, errSubscriptionPublicURL
	}
	token, err := service.NewSecret(32)
	if err != nil {
		return store.Subscription{}, time.Time{}, err
	}
	tagPreferences, err := json.Marshal(request.TagPreferences)
	if err != nil {
		return store.Subscription{}, time.Time{}, err
	}
	expiresAt := time.Now().Add(24 * time.Hour)
	subscription, err := a.Store.CreatePendingSubscriptionWithComment(r.Context(), user.ID, group.ID, request.DeliveryMode, string(tagPreferences), service.HashToken(token), expiresAt, strings.TrimSpace(request.Comment))
	if err != nil {
		return store.Subscription{}, time.Time{}, err
	}
	link := publicURL + token
	language := requestLanguage(r)
	message := service.EmailMessage{
		To:      user.Email,
		Subject: i18n.TranslateFormat(language, serverPageTranslationKey("Confirm your subscription to {group}"), map[string]string{"group": group.Name}),
		Text:    i18n.TranslateFormat(language, serverPageTranslationKey("Confirm your subscription to {group} by opening this link:\n\n{link}\n\nThis link expires in 24 hours. If you did not request this subscription, ignore this message.\n"), map[string]string{"group": group.Name, "link": link}),
	}
	if err := a.sendEmail(r.Context(), message); err != nil {
		if cleanupErr := a.Store.DeleteSubscription(r.Context(), user.ID, group.ID); cleanupErr != nil {
			a.Logger.Error("remove subscription after email failure", "request_id", RequestIDFromContext(r.Context()), "error", cleanupErr)
		}
		a.Logger.Warn("subscription confirmation email failed", "request_id", RequestIDFromContext(r.Context()), "error", err)
		return store.Subscription{}, time.Time{}, errSubscriptionEmailDelivery
	}
	return subscription, expiresAt, nil
}

func (a *App) membershipRequestEmail(name, recipient, username, groupName, appURL string) (service.EmailMessage, error) {
	templates := emailTemplates{directory: a.EmailTemplateDir, logger: a.Logger}
	content, custom, err := templates.content(name)
	if err != nil {
		return service.EmailMessage{}, err
	}
	if custom {
		if err := validateEmailTemplateForName(name, content); err != nil {
			a.Logger.Warn("custom membership request email template is invalid; using embedded default", "template", name, "error", err)
			content, err = defaultEmailTemplates.ReadFile("template/email/" + name + ".tmpl")
			if err != nil {
				return service.EmailMessage{}, err
			}
		}
	}
	return renderEmailTemplateWithVariables(name, content, "", recipient, username, "usenexus", appURL, "", "", "", map[string]string{"group_name": groupName, "app_url": appURL})
}

func (a *App) updateGroupSubscriptionAPI(w http.ResponseWriter, r *http.Request, user store.User, group store.Group) {
	current, err := a.Store.SubscriptionByUserGroup(r.Context(), user.ID, group.ID)
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", translateServerPageText(requestLanguage(r), "Subscription not found."))
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !current.Confirmed {
		writeAPIError(w, http.StatusConflict, "SUBSCRIPTION_PENDING", translateServerPageText(requestLanguage(r), "Confirm the subscription before changing its preferences."))
		return
	}
	request := subscriptionRequest{DeliveryMode: current.DeliveryMode, TagPreferences: current.TagPreferences}
	if err := decodeSubscriptionRequest(w, r, &request); err != nil {
		writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", translateServerPageText(requestLanguage(r), "Invalid subscription request."))
		return
	}
	if !validSubscriptionRequest(request) {
		writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", translateServerPageText(requestLanguage(r), "Subscription preferences are invalid."))
		return
	}
	tags, err := json.Marshal(request.TagPreferences)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	updated, err := a.Store.UpdateSubscription(r.Context(), user.ID, group.ID, request.DeliveryMode, string(tags))
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": updated})
}

func (a *App) deleteGroupSubscriptionAPI(w http.ResponseWriter, r *http.Request, user store.User, group store.Group) {
	var request struct {
		UserID string `json:"user_id"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeSubscriptionRequest(w, r, &request); err != nil {
			writeAPIError(w, http.StatusBadRequest, "BAD_REQUEST", translateServerPageText(requestLanguage(r), "Invalid unsubscribe request."))
			return
		}
	}
	userID := user.ID
	if request.UserID != "" && request.UserID != user.ID {
		moderator, err := a.Store.IsGroupModerator(r.Context(), user.ID, group.ID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if !moderator {
			writeAPIError(w, http.StatusForbidden, "FORBIDDEN", translateServerPageText(requestLanguage(r), "Group moderator permission is required."))
			return
		}
		userID = request.UserID
	}
	if err := a.Store.DeleteSubscription(r.Context(), userID, group.ID); err != nil {
		a.internalError(w, r, err)
		return
	}
	a.notifySubscriptionLeft(r.Context(), r, group, userID)
	a.queueWebhookSummary(r.Context(), "subscriber.left", i18n.TranslateFormat(requestLanguage(r), serverPageTranslationKey("Subscriber left {group}"), map[string]string{"group": group.Name}), i18n.TranslateFormat(requestLanguage(r), serverPageTranslationKey("A subscriber left group {group}."), map[string]string{"group": group.Name}), "info")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"removed": true}})
}

func decodeSubscriptionRequest(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	decoder := newRequestJSONDecoder(r.Body)
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}

func validSubscriptionRequest(request subscriptionRequest) bool {
	if len([]rune(request.Comment)) > 500 {
		return false
	}
	if request.DeliveryMode != "realtime" && request.DeliveryMode != "digest" && request.DeliveryMode != "nomail" && request.DeliveryMode != "announcement" {
		return false
	}
	if len(request.TagPreferences) > 100 {
		return false
	}
	seen := make(map[string]struct{}, len(request.TagPreferences))
	for _, tag := range request.TagPreferences {
		tag = strings.TrimSpace(tag)
		if tag == "" || len(tag) > 64 {
			return false
		}
		if _, exists := seen[tag]; exists {
			return false
		}
		seen[tag] = struct{}{}
	}
	return true
}

func (a *App) subscribeGroupPage(w http.ResponseWriter, r *http.Request) {
	_, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if err := parseLimitedForm(w, r, 8192); err != nil || !a.userPostCSRF(r) {
		a.userForm(w, r, userPageData{Title: "Subscription request expired", Message: "Reload the group page and try again."}, http.StatusForbidden)
		return
	}
	group, err := a.Store.GroupByName(r.Context(), chi.URLParam(r, "group"))
	if errors.Is(err, sql.ErrNoRows) || err == nil && group.Visibility != "public" {
		http.Error(w, translateServerPageText(requestLanguage(r), "Not found."), http.StatusNotFound)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	request := subscriptionRequest{DeliveryMode: strings.TrimSpace(r.FormValue("delivery_mode")), Comment: strings.TrimSpace(r.FormValue("comment"))}
	if request.DeliveryMode == "" {
		request.DeliveryMode = "realtime"
	}
	if !validSubscriptionRequest(request) {
		a.userForm(w, r, userPageData{Title: group.Name, Message: "Choose a valid email delivery mode."}, http.StatusBadRequest)
		return
	}
	if current, currentErr := a.Store.SubscriptionByUserGroup(r.Context(), user.ID, group.ID); currentErr == nil && (current.Confirmed || current.MembershipStatus == "pending_review") {
		if current.MembershipStatus == "pending_review" {
			a.userForm(w, r, userPageData{Title: group.Name, Message: "Your email is confirmed. Your membership request is waiting for moderator review."}, http.StatusAccepted)
			return
		}
		http.Redirect(w, r, "/users/subscriptions", http.StatusSeeOther)
		return
	} else if currentErr != nil && !errors.Is(currentErr, sql.ErrNoRows) {
		a.internalError(w, r, currentErr)
		return
	}
	if _, _, err := a.sendSubscriptionConfirmation(r, user, group, request); err != nil {
		switch {
		case errors.Is(err, errSubscriptionEmailUnavailable):
			a.userForm(w, r, userPageData{Title: group.Name, Message: "Email confirmation is unavailable. Contact the administrator."}, http.StatusServiceUnavailable)
		case errors.Is(err, errSubscriptionPublicURL):
			a.userForm(w, r, userPageData{Title: group.Name, Message: "A public server address is required for email confirmation."}, http.StatusServiceUnavailable)
		case errors.Is(err, errSubscriptionEmailDelivery):
			a.userForm(w, r, userPageData{Title: group.Name, Message: "The confirmation message could not be sent. Try again later."}, http.StatusServiceUnavailable)
		default:
			a.internalError(w, r, err)
		}
		return
	}
	a.userForm(w, r, userPageData{Title: "Check your email", Message: "A confirmation link was sent to your account email."}, http.StatusAccepted)
}

func (a *App) userSubscriptionsPage(w http.ResponseWriter, r *http.Request) {
	session, user, ok := a.currentUser(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodPost {
		if err := parseLimitedForm(w, r, 8192); err != nil || !a.userPostCSRF(r) {
			a.userForm(w, r, userPageData{Title: "Your subscriptions", Message: "The form expired. Reload and try again."}, http.StatusForbidden)
			return
		}
		group, err := a.Store.GroupByName(r.Context(), r.FormValue("group"))
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		switch r.FormValue("operation") {
		case "update":
			tags := []string{}
			for _, tag := range strings.Split(r.FormValue("tag_preferences"), ",") {
				if strings.TrimSpace(tag) != "" {
					tags = append(tags, strings.TrimSpace(tag))
				}
			}
			request := subscriptionRequest{DeliveryMode: r.FormValue("delivery_mode"), TagPreferences: tags}
			if !validSubscriptionRequest(request) {
				a.userForm(w, r, userPageData{Title: "Your subscriptions", Message: "Choose valid delivery preferences."}, http.StatusBadRequest)
				return
			}
			encodedTags, err := json.Marshal(tags)
			if err == nil {
				_, err = a.Store.UpdateSubscription(r.Context(), user.ID, group.ID, request.DeliveryMode, string(encodedTags))
			}
			if err != nil {
				a.internalError(w, r, err)
				return
			}
		case "remove":
			if err := a.Store.DeleteSubscription(r.Context(), user.ID, group.ID); err != nil {
				a.internalError(w, r, err)
				return
			}
			a.notifySubscriptionLeft(r.Context(), r, group, user.ID)
			a.queueWebhookSummary(r.Context(), "subscriber.left", i18n.TranslateFormat(requestLanguage(r), serverPageTranslationKey("Subscriber left {group}"), map[string]string{"group": group.Name}), i18n.TranslateFormat(requestLanguage(r), serverPageTranslationKey("A subscriber left group {group}."), map[string]string{"group": group.Name}), "info")
		default:
			a.userForm(w, r, userPageData{Title: "Your subscriptions", Message: "Choose a valid subscription action."}, http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, "/users/subscriptions", http.StatusSeeOther)
		return
	}
	subscriptions, err := a.Store.ListUserSubscriptions(r.Context(), user.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	csrf := ""
	if cookie, cookieErr := r.Cookie(userCSRFCookie); cookieErr == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		csrf = template.HTMLEscapeString(cookie.Value)
	}
	var body strings.Builder
	if len(subscriptions) == 0 {
		body.WriteString(`<p>You are not subscribed to any groups. <a href="/groups">Browse groups</a>.</p>`)
	}
	for _, subscription := range subscriptions {
		fmt.Fprintf(&body, `<section><h2><a href="/groups/%s">%s</a></h2>`, template.HTMLEscapeString(url.PathEscape(subscription.GroupName)), template.HTMLEscapeString(subscription.GroupName))
		if !subscription.Confirmed {
			switch subscription.MembershipStatus {
			case "pending_review":
				fmt.Fprintf(&body, `<p>%s</p>`, template.HTMLEscapeString(translateServerPageText(requestLanguage(r), "Your email is confirmed. Your membership request is waiting for moderator review.")))
			case "rejected":
				fmt.Fprintf(&body, `<p>%s</p>`, template.HTMLEscapeString(translateServerPageText(requestLanguage(r), "Your membership request was not approved. You can submit a new request on the group page.")))
			default:
				fmt.Fprintf(&body, `<p>%s</p>`, template.HTMLEscapeString(translateServerPageText(requestLanguage(r), "Confirmation pending. Check your email.")))
			}
		} else if csrf != "" {
			fmt.Fprintf(&body, `<form method="post" action="/users/subscriptions"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="group" value="%s"><input type="hidden" name="operation" value="update"><label for="mode-%s">Email delivery</label><select id="mode-%s" name="delivery_mode">`, csrf, template.HTMLEscapeString(subscription.GroupName), template.HTMLEscapeString(subscription.ID), template.HTMLEscapeString(subscription.ID))
			for _, mode := range []string{"realtime", "digest", "nomail", "announcement"} {
				selected := ""
				if subscription.DeliveryMode == mode {
					selected = ` selected="selected"`
				}
				fmt.Fprintf(&body, `<option value="%s"%s>%s</option>`, mode, selected, template.HTMLEscapeString(translateServerPageText(requestLanguage(r), mode)))
			}
			fmt.Fprintf(&body, `</select><label for="tags-%s">Tags (comma separated)</label><input id="tags-%s" name="tag_preferences" value="%s"><button type="submit">Save preferences</button></form>`, template.HTMLEscapeString(subscription.ID), template.HTMLEscapeString(subscription.ID), template.HTMLEscapeString(strings.Join(subscription.TagPreferences, ", ")))
		}
		if csrf != "" {
			fmt.Fprintf(&body, `<form method="post" action="/users/subscriptions"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="group" value="%s"><input type="hidden" name="operation" value="remove"><button type="submit">Unsubscribe</button></form>`, csrf, template.HTMLEscapeString(subscription.GroupName))
		}
		body.WriteString(`</section>`)
	}
	a.userForm(w, r, userPageData{Title: "Your subscriptions", Body: template.HTML(body.String())}, http.StatusOK)
}

func (a *App) notifySubscriptionJoined(ctx context.Context, r *http.Request, group store.Group, userID string) {
	language := requestLanguage(r)
	a.queueWebhookSummary(ctx, "subscriber.joined", i18n.TranslateFormat(language, serverPageTranslationKey("Subscriber joined {group}"), map[string]string{"group": group.Name}), i18n.TranslateFormat(language, serverPageTranslationKey("A subscriber joined group {group}."), map[string]string{"group": group.Name}), "info")
	if !a.emailConfigured() {
		return
	}
	_, absolute := a.BuildAbsoluteURL(r, "/")
	if !absolute {
		a.warnMissingPublicOrigin(r, "subscription welcome email")
		return
	}
	user, err := a.Store.UserByID(ctx, userID)
	if err != nil {
		a.Logger.Warn("load subscriber for welcome email", "request_id", RequestIDFromContext(ctx), "error", err)
		return
	}
	preferencesURL, _ := a.BuildAbsoluteURL(r, "/users/subscriptions")
	text := i18n.TranslateFormat(language, serverPageTranslationKey("Your subscription to {group} is confirmed.\n\nTo change delivery preferences, sign in at {url}.\n"), map[string]string{"group": group.Name, "url": preferencesURL})
	if group.WelcomeTemplate != nil {
		text = a.renderGroupMailTemplate(r, *group.WelcomeTemplate, group, user, preferencesURL)
	}
	message := service.EmailMessage{
		To:      user.Email,
		Subject: i18n.TranslateFormat(language, serverPageTranslationKey("Welcome to {group}"), map[string]string{"group": group.Name}),
		Text:    text,
	}
	if err := a.sendEmail(ctx, message); err != nil {
		a.Logger.Warn("subscription welcome email failed", "request_id", RequestIDFromContext(ctx), "error", err)
	}
}

func (a *App) notifySubscriptionLeft(ctx context.Context, r *http.Request, group store.Group, userID string) {
	if !a.emailConfigured() || group.GoodbyeTemplate == nil {
		return
	}
	groupURL, absolute := a.BuildAbsoluteURL(r, "/groups/"+url.PathEscape(group.Name))
	if !absolute {
		a.warnMissingPublicOrigin(r, "subscription goodbye email")
		return
	}
	user, err := a.Store.UserByID(ctx, userID)
	if err != nil {
		a.Logger.Warn("load subscriber for goodbye email", "request_id", RequestIDFromContext(ctx), "error", err)
		return
	}
	message := service.EmailMessage{
		To: user.Email, Subject: "Goodbye from " + group.Name,
		Text: a.renderGroupMailTemplate(r, *group.GoodbyeTemplate, group, user, groupURL),
	}
	if err := a.sendEmail(ctx, message); err != nil {
		a.Logger.Warn("subscription goodbye email failed", "request_id", RequestIDFromContext(ctx), "error", err)
	}
}

func (a *App) renderGroupMailTemplate(r *http.Request, content string, group store.Group, user store.User, pageURL string) string {
	displayName := user.DisplayName
	if displayName == "" {
		displayName = user.Username
	}
	if displayName == "" {
		displayName = user.Email
	}
	listAddress := ""
	if fqdn := a.requestFQDN(r); fqdn != "" {
		listAddress = "list+" + group.Name + "@" + fqdn
	}
	unsubscribeURL := a.BuildURL(r, "/users/subscriptions?group="+url.QueryEscape(group.Name))
	replacer := strings.NewReplacer(
		"{group}", group.Name, "{group_name}", group.Name,
		"{display_name}", displayName, "{list_address}", listAddress,
		"{unsubscribe_url}", unsubscribeURL,
		"{recipient_email}", user.Email, "{recipient_username}", user.Username,
		"{app_name}", "usenexus", "{url}", pageURL,
	)
	return replacer.Replace(content)
}

func (a *App) SendGroupAutoresponses(ctx context.Context, sender, messageID string, groupNames []string) {
	if !a.emailConfigured() || a.Store == nil {
		return
	}
	appURL, absolute := a.BuildAbsoluteURL(nil, "/")
	if !absolute {
		a.reportMissingPublicOrigin(ctx, "group autoresponse email")
		return
	}
	preferencesURL, absolute := a.BuildAbsoluteURL(nil, "/users/subscriptions")
	if !absolute {
		a.reportMissingPublicOrigin(ctx, "group autoresponse email")
		return
	}
	address, err := mail.ParseAddress(strings.TrimSpace(sender))
	if err != nil {
		return
	}
	user, userErr := a.Store.UserByEmail(ctx, strings.ToLower(address.Address))
	if errors.Is(userErr, sql.ErrNoRows) {
		user = store.User{Email: address.Address}
	} else if userErr != nil {
		a.Logger.Warn("load sender for group autoresponse", "error", userErr)
		return
	}
	for _, name := range groupNames {
		group, err := a.Store.GroupByName(ctx, name)
		if err != nil || group.AutoresponseTemplate == nil {
			continue
		}
		if user.ID != "" {
			subscription, subscriptionErr := a.Store.SubscriptionByUserGroup(ctx, user.ID, group.ID)
			if subscriptionErr == nil && subscription.Confirmed {
				continue
			}
			if subscriptionErr != nil && !errors.Is(subscriptionErr, sql.ErrNoRows) {
				a.Logger.Warn("check group autoresponse subscription", "group", group.Name, "error", subscriptionErr)
				continue
			}
		}
		text := strings.NewReplacer("{message_id}", messageID, "{app_url}", appURL).Replace(a.renderGroupMailTemplate(nil, *group.AutoresponseTemplate, group, user, preferencesURL))
		prefix := strings.Map(func(character rune) rune {
			if character == '\r' || character == '\n' || character == 0 {
				return -1
			}
			return character
		}, group.HeaderPrefix)
		if err := a.sendEmail(ctx, service.EmailMessage{To: address.Address, Subject: prefix + "Automatic reply from " + group.Name, Text: text}); err != nil {
			a.Logger.Warn("group autoresponse email failed", "group", group.Name, "error", err)
		}
	}
}

func (a *App) confirmSubscriptionPage(w http.ResponseWriter, r *http.Request) {
	token := chi.URLParam(r, "token")
	if len(token) < 32 || len(token) > 128 {
		http.Error(w, translateServerPageText(requestLanguage(r), "Not found."), http.StatusNotFound)
		return
	}
	if r.Method == http.MethodGet {
		csrf, err := a.userFormCSRFToken(w, r)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		body := template.HTML(`<p>Confirm subscription or the requested email command. No subscription or delivery change is made until you submit this form.</p>`)
		a.userForm(w, r, userPageData{Title: "Confirm subscription or email command", Action: r.URL.Path, CSRF: csrf, Form: true, Submit: "Confirm", Body: body}, http.StatusOK)
		return
	}
	if err := parseLimitedForm(w, r, 2048); err != nil || !a.validUserCSRF(r) {
		a.userForm(w, r, userPageData{Title: "Confirmation expired", Message: "Reload the confirmation link and try again."}, http.StatusForbidden)
		return
	}
	if a.confirmEmailCommand(w, r) {
		return
	}
	subscription, err := a.Store.ConfirmSubscription(r.Context(), service.HashToken(token), time.Now())
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, translateServerPageText(requestLanguage(r), "Not found."), http.StatusNotFound)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	group, err := a.Store.GroupByID(r.Context(), subscription.GroupID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if subscription.MembershipStatus == "pending_review" {
		if a.emailConfigured() {
			appURL, absolute := a.BuildAbsoluteURL(r, "/")
			if !absolute {
				a.warnMissingPublicOrigin(r, "membership request email")
			} else {
				if user, userErr := a.Store.UserByID(r.Context(), subscription.UserID); userErr == nil {
					message, messageErr := a.membershipRequestEmail("subscription_request_confirm", user.Email, user.Username, group.Name, appURL)
					if messageErr != nil {
						a.Logger.Warn("render membership request confirmation email", "request_id", RequestIDFromContext(r.Context()), "error", messageErr)
					} else if sendErr := a.sendEmail(r.Context(), message); sendErr != nil {
						a.Logger.Warn("membership request confirmation email failed", "request_id", RequestIDFromContext(r.Context()), "error", sendErr)
					}
				} else {
					a.Logger.Warn("load membership requester for confirmation email", "request_id", RequestIDFromContext(r.Context()), "error", userErr)
				}
				moderators, moderatorErr := a.Store.ListGroupModerators(r.Context(), group.ID)
				if moderatorErr == nil {
					for _, moderator := range moderators {
						moderatorUser, userErr := a.Store.UserByID(r.Context(), moderator.UserID)
						if userErr != nil || moderatorUser.Email == "" {
							continue
						}
						message, messageErr := a.membershipRequestEmail("subscription_request", moderatorUser.Email, moderatorUser.Username, group.Name, appURL)
						if messageErr != nil {
							a.Logger.Warn("render membership request moderator email", "request_id", RequestIDFromContext(r.Context()), "error", messageErr)
						} else if sendErr := a.sendEmail(r.Context(), message); sendErr != nil {
							a.Logger.Warn("membership request moderator email failed", "request_id", RequestIDFromContext(r.Context()), "error", sendErr)
						}
					}
				} else {
					a.Logger.Warn("load moderators for membership request notification", "request_id", RequestIDFromContext(r.Context()), "error", moderatorErr)
				}
			}
		} else {
			a.Logger.Warn("membership request moderator notification unavailable", "group", group.Name)
		}
		a.userForm(w, r, userPageData{Title: "Membership request received", Message: "Your email is confirmed. Your request is waiting for moderator review."}, http.StatusAccepted)
		return
	}
	a.notifySubscriptionJoined(r.Context(), r, group, subscription.UserID)
	http.Redirect(w, r, "/groups/"+group.Name, http.StatusSeeOther)
}
