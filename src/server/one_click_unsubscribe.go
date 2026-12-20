package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"html/template"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/common/i18n"
)

const oneClickUnsubscribeMACContext = "usenexus:rfc8058:subscription:v1:"

func (a *App) OneClickUnsubscribeURL(ctx context.Context, userID, groupID string) (string, bool) {
	signer, ok := a.emailSenderSnapshot().(interface{ CanSignConfiguredFrom() bool })
	if !ok || !signer.CanSignConfiguredFrom() || a.Store == nil || len(a.installationSecret()) != 32 {
		return "", false
	}
	subscription, err := a.Store.SubscriptionByUserGroup(ctx, userID, groupID)
	if err != nil || !subscription.Confirmed || subscription.MembershipStatus != "active" {
		return "", false
	}
	token, err := a.makeOneClickUnsubscribeToken(subscription.ID)
	if err != nil {
		return "", false
	}
	link, ok := a.BuildStartupURL("/users/unsubscribe/" + url.PathEscape(token))
	if !ok {
		return "", false
	}
	parsed, err := url.Parse(link)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return "", false
	}
	return link, true
}

func (a *App) makeOneClickUnsubscribeToken(subscriptionID string) (string, error) {
	key := a.installationSecret()
	if subscriptionID == "" || len(key) != 32 {
		return "", errors.New("one-click unsubscribe signing is unavailable")
	}
	payload := oneClickUnsubscribeMACContext + subscriptionID
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString([]byte(subscriptionID)) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func (a *App) oneClickUnsubscribeSubscription(token string) (string, bool) {
	if len(token) < 44 || len(token) > 512 || strings.Count(token, ".") != 1 {
		return "", false
	}
	encodedID, encodedMAC, _ := strings.Cut(token, ".")
	subscriptionID, err := base64.RawURLEncoding.DecodeString(encodedID)
	if err != nil || len(subscriptionID) == 0 || len(subscriptionID) > 200 {
		return "", false
	}
	signature, err := base64.RawURLEncoding.DecodeString(encodedMAC)
	if err != nil || len(signature) != sha256.Size {
		return "", false
	}
	if !a.installationSecretMACMatches([]byte(oneClickUnsubscribeMACContext+string(subscriptionID)), signature) {
		return "", false
	}
	return string(subscriptionID), true
}

func (a *App) oneClickUnsubscribe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if a.Store == nil {
		http.NotFound(w, r)
		return
	}
	subscriptionID, ok := a.oneClickUnsubscribeSubscription(chi.URLParam(r, "token"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodGet {
		subscription, err := a.Store.SubscriptionByID(r.Context(), subscriptionID)
		if errors.Is(err, sql.ErrNoRows) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		if !subscription.Confirmed || subscription.MembershipStatus != "active" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		form := template.HTML(`<p>Confirm that you want to unsubscribe from this mailing list.</p><form method="post"><input type="hidden" name="List-Unsubscribe" value="One-Click"><button class="btn btn-primary" type="submit">Unsubscribe</button></form>`)
		a.userForm(w, r, userPageData{Title: "Unsubscribe from mailing list", Body: form}, http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	mediaType, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaErr != nil || mediaType != "application/x-www-form-urlencoded" {
		http.Error(w, "invalid unsubscribe request", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil || len(r.PostForm) != 1 || len(r.PostForm["List-Unsubscribe"]) != 1 || r.PostForm.Get("List-Unsubscribe") != "One-Click" {
		http.Error(w, "invalid unsubscribe request", http.StatusBadRequest)
		return
	}
	subscription, err := a.Store.SubscriptionByID(r.Context(), subscriptionID)
	if errors.Is(err, sql.ErrNoRows) {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if !subscription.Confirmed || subscription.MembershipStatus != "active" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	group, err := a.Store.GroupByID(r.Context(), subscription.GroupID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if err := a.Store.DeleteSubscriptionByID(r.Context(), subscriptionID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		a.internalError(w, r, err)
		return
	}
	a.notifySubscriptionLeft(r.Context(), r, group, subscription.UserID)
	a.queueWebhookSummary(r.Context(), "subscriber.left", i18n.TranslateFormat(requestLanguage(r), serverPageTranslationKey("Subscriber left {group}"), map[string]string{"group": group.Name}), i18n.TranslateFormat(requestLanguage(r), serverPageTranslationKey("A subscriber left group {group}."), map[string]string{"group": group.Name}), "info")
	w.WriteHeader(http.StatusNoContent)
}
