package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type subscriptionTestSender struct {
	messages   []service.EmailMessage
	configured bool
	sendErr    error
}

func TestGroupSubscriptionValidationAndUnavailableEmail(t *testing.T) {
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
	for _, group := range []store.Group{
		{Name: "comp.available", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"},
		{Name: "comp.private", Visibility: "private", Posting: "open", NonMemberPolicy: "accept"},
	} {
		if err := database.CreateGroup(context.Background(), group); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.CreateUser(context.Background(), store.User{Username: "sub-check", Email: "sub-check@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(context.Background(), "sub-check")
	if err != nil {
		t.Fatal(err)
	}
	token := "subscription-check-session"
	if err := database.CreateUserSession(context.Background(), store.UserSession{TokenHash: service.HashToken(token), UserID: user.ID, CSRFHash: service.HashToken("subscription-check-csrf"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	requestNumber := 0
	request := func(method, group, body string) *httptest.ResponseRecorder {
		requestNumber++
		r := negotiatedTestRequest(method, "/api/v1/groups/"+group+"/subscriptions", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		r.RemoteAddr = "192.0.2." + strconv.Itoa(120+requestNumber) + ":1234"
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, r)
		return response
	}
	if response := request(http.MethodGet, "comp.available", ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"subscribed":false`) {
		t.Fatalf("non-member status returned %d: %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPatch, "comp.available", `{"delivery_mode":"digest"}`); response.Code != http.StatusNotFound {
		t.Fatalf("missing membership update returned %d", response.Code)
	}
	if response := request(http.MethodPost, "comp.available", "{"); response.Code != http.StatusBadRequest {
		t.Fatalf("malformed subscription returned %d", response.Code)
	}
	if response := request(http.MethodPost, "comp.available", `{"delivery_mode":"invalid"}`); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid delivery mode returned %d", response.Code)
	}
	if response := request(http.MethodPost, "comp.private", `{"delivery_mode":"digest"}`); response.Code != http.StatusNotFound {
		t.Fatalf("private group join returned %d", response.Code)
	}
	privateGroup, err := database.GroupByName(context.Background(), "comp.private")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, confirmed) VALUES ('private-member', ?, ?, 'nomail', 1)`, user.ID, privateGroup.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if response := request(http.MethodGet, "comp.private", ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"subscribed":true`) {
		t.Fatalf("private group member could not read own membership: %d %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodDelete, "comp.private", ""); response.Code != http.StatusOK {
		t.Fatalf("private group member could not unsubscribe: %d %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodGet, "comp.private", ""); response.Code != http.StatusNotFound {
		t.Fatalf("private group became visible after unsubscribe: %d %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPost, "comp.available", `{"delivery_mode":"digest"}`); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("subscription without email sender returned %d", response.Code)
	}
	sender := &subscriptionTestSender{configured: true, sendErr: errors.New("mail delivery failed")}
	app.EmailSender = sender
	if response := request(http.MethodPost, "comp.available", `{"delivery_mode":"digest"}`); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("subscription email failure returned %d", response.Code)
	}
	group, err := database.GroupByName(context.Background(), "comp.available")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.SubscriptionByUserGroup(context.Background(), user.ID, group.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("failed email delivery left subscription state: %v", err)
	}
	removeOther := request(http.MethodDelete, "comp.available", `{"user_id":"someone-else"}`)
	if removeOther.Code != http.StatusForbidden {
		t.Fatalf("non-moderator removal returned %d", removeOther.Code)
	}
	invalidConfirmation := httptest.NewRecorder()
	app.Handler().ServeHTTP(invalidConfirmation, negotiatedTestRequest(http.MethodGet, "/server/auth/subscriptions/confirm/invalid", nil))
	if invalidConfirmation.Code != http.StatusNotFound {
		t.Fatalf("invalid confirmation token returned %d", invalidConfirmation.Code)
	}
	if !validSubscriptionRequest(subscriptionRequest{DeliveryMode: "announcement", TagPreferences: []string{"news", "help"}}) || validSubscriptionRequest(subscriptionRequest{DeliveryMode: "realtime", TagPreferences: []string{"same", "same"}}) {
		t.Fatal("subscription preference validation accepted invalid tags or rejected valid preferences")
	}
}

func TestUserSubscriptionServerRenderedManageForms(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateGroup(context.Background(), store.Group{Name: "comp.ssr", Description: "Server-rendered group", Visibility: "public", Posting: "open", NonMemberPolicy: "accept"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(context.Background(), store.User{Username: "ssr-reader", Email: "ssr-reader@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(context.Background(), "ssr-reader")
	if err != nil {
		t.Fatal(err)
	}
	sessionToken, csrfToken := "subscription-ssr-session", signedTestCSRF(t, database)
	if err := database.CreateUserSession(context.Background(), store.UserSession{TokenHash: service.HashToken(sessionToken), UserID: user.ID, CSRFHash: service.HashToken(csrfToken), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	sender := &subscriptionTestSender{configured: true}
	app.EmailSender = sender
	cookieRequest := func(method, target string, form url.Values) *httptest.ResponseRecorder {
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		request := negotiatedTestRequest(method, target, body)
		if form != nil {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		request.AddCookie(&http.Cookie{Name: userSessionCookie, Value: sessionToken})
		request.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrfToken})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	groupPage := cookieRequest(http.MethodGet, "/groups/comp.ssr", nil)
	if groupPage.Code != http.StatusOK || !strings.Contains(groupPage.Body.String(), `action="/groups/comp.ssr/subscribe"`) {
		t.Fatalf("group information page omitted the subscribe form: %d %s", groupPage.Code, groupPage.Body.String())
	}
	subscribe := url.Values{"csrf_token": {csrfToken}, "delivery_mode": {"digest"}}
	if response := cookieRequest(http.MethodPost, "/groups/comp.ssr/subscribe", subscribe); response.Code != http.StatusAccepted {
		t.Fatalf("server-rendered subscribe returned %d: %s", response.Code, response.Body.String())
	}
	confirmationLink := ""
	for _, field := range strings.Fields(sender.messages[0].Text) {
		if strings.HasPrefix(field, "http://") || strings.HasPrefix(field, "https://") {
			confirmationLink = field
			break
		}
	}
	confirmationURL, err := url.Parse(confirmationLink)
	if err != nil || confirmationURL.Path == "" {
		t.Fatalf("confirmation email link is invalid: %v", err)
	}
	confirmationPage := httptest.NewRecorder()
	confirmationPageRequest := negotiatedTestRequest(http.MethodGet, confirmationURL.Path, nil)
	confirmationPageRequest.AddCookie(&http.Cookie{Name: userSessionCookie, Value: sessionToken})
	confirmationPageRequest.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrfToken})
	app.Handler().ServeHTTP(confirmationPage, confirmationPageRequest)
	for _, cookie := range confirmationPage.Result().Cookies() {
		if cookie.Name == userCSRFCookie {
			t.Fatal("authenticated confirmation page replaced the session-bound CSRF cookie")
		}
	}
	csrfFields := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindAllStringSubmatch(confirmationPage.Body.String(), -1)
	if len(csrfFields) == 0 || csrfFields[len(csrfFields)-1][1] != csrfToken {
		t.Fatal("confirmation page omitted or changed the session-bound CSRF field")
	}
	confirmationForm := url.Values{"csrf_token": {csrfToken}}
	confirmationRequest := negotiatedTestRequest(http.MethodPost, confirmationURL.Path, strings.NewReader(confirmationForm.Encode()))
	confirmationRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	confirmationRequest.AddCookie(&http.Cookie{Name: userSessionCookie, Value: sessionToken})
	confirmationRequest.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrfToken})
	confirmationResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(confirmationResponse, confirmationRequest)
	if confirmationResponse.Code != http.StatusSeeOther {
		t.Fatalf("email confirmation returned %d: %s", confirmationResponse.Code, confirmationResponse.Body.String())
	}
	manage := cookieRequest(http.MethodGet, "/users/subscriptions", nil)
	if manage.Code != http.StatusOK || !strings.Contains(manage.Body.String(), "Save preferences") {
		t.Fatalf("subscription management page returned %d: %s", manage.Code, manage.Body.String())
	}
	update := url.Values{"csrf_token": {csrfToken}, "group": {"comp.ssr"}, "operation": {"update"}, "delivery_mode": {"nomail"}, "tag_preferences": {"help, news"}}
	if response := cookieRequest(http.MethodPost, "/users/subscriptions", update); response.Code != http.StatusSeeOther {
		t.Fatalf("server-rendered preference update returned %d: %s", response.Code, response.Body.String())
	}
	group, err := database.GroupByName(context.Background(), "comp.ssr")
	if err != nil {
		t.Fatal(err)
	}
	subscription, err := database.SubscriptionByUserGroup(context.Background(), user.ID, group.ID)
	if err != nil || subscription.DeliveryMode != "nomail" || len(subscription.TagPreferences) != 2 {
		t.Fatalf("updated subscription = %+v, %v", subscription, err)
	}
	remove := url.Values{"csrf_token": {csrfToken}, "group": {"comp.ssr"}, "operation": {"remove"}}
	if response := cookieRequest(http.MethodPost, "/users/subscriptions", remove); response.Code != http.StatusSeeOther {
		t.Fatalf("server-rendered unsubscribe returned %d: %s", response.Code, response.Body.String())
	}
	if _, err := database.SubscriptionByUserGroup(context.Background(), user.ID, group.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unsubscribe left a subscription: %v", err)
	}
}

func (s *subscriptionTestSender) Configured() bool           { return s.configured }
func (s *subscriptionTestSender) Test(context.Context) error { return nil }
func (s *subscriptionTestSender) Send(_ context.Context, message service.EmailMessage) error {
	if s.sendErr != nil {
		return s.sendErr
	}
	s.messages = append(s.messages, message)
	return nil
}

func TestGroupSubscriptionConfirmationPreferencesAndModeratorRemoval(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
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
	welcomeTemplate := "Welcome {display_name} to {group_name} at {list_address}; unsubscribe {unsubscribe_url}."
	goodbyeTemplate := "Goodbye {recipient_email} from {group}; manage {unsubscribe_url}."
	group := store.Group{Name: "comp.subscriptions", Description: "Subscription test group", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", WelcomeTemplate: &welcomeTemplate, GoodbyeTemplate: &goodbyeTemplate}
	if err := database.CreateGroup(context.Background(), group); err != nil {
		t.Fatal(err)
	}
	group, err = database.GroupByName(context.Background(), group.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(context.Background(), store.User{Username: "subscriber", Email: "subscriber@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(context.Background(), "subscriber")
	if err != nil {
		t.Fatal(err)
	}
	userToken, userCSRF := "subscription-user-session", signedTestCSRF(t, database)
	if err := database.CreateUserSession(context.Background(), store.UserSession{TokenHash: service.HashToken(userToken), UserID: user.ID, CSRFHash: service.HashToken(userCSRF), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(context.Background(), store.User{Username: "list-mod", Email: "list-mod@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	moderator, err := database.UserByUsername(context.Background(), "list-mod")
	if err != nil {
		t.Fatal(err)
	}
	moderatorToken := "subscription-moderator-session"
	moderatorCSRF := signedTestCSRF(t, database)
	if err := database.CreateUserSession(context.Background(), store.UserSession{TokenHash: service.HashToken(moderatorToken), UserID: moderator.ID, CSRFHash: service.HashToken(moderatorCSRF), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO moderators (user_id, group_id, granted_by) VALUES (?, ?, ?)`, moderator.ID, group.ID, moderator.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	sender := &subscriptionTestSender{configured: true}
	app.EmailSender = sender
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/groups/comp.subscriptions/subscriptions", strings.NewReader(`{"delivery_mode":"digest","tag_preferences":["announcements"]}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+userToken)
	request.RemoteAddr = "192.0.2.111:1234"
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusAccepted || len(sender.messages) != 1 || !strings.Contains(sender.messages[0].Text, "/server/auth/subscriptions/confirm/") {
		t.Fatalf("subscribe request returned %d with %d confirmation emails: %s", response.Code, len(sender.messages), response.Body.String())
	}
	confirmationLink := ""
	for _, field := range strings.Fields(sender.messages[0].Text) {
		if strings.HasPrefix(field, "http://") || strings.HasPrefix(field, "https://") {
			confirmationLink = field
			break
		}
	}
	confirmationURL, err := url.Parse(confirmationLink)
	if err != nil || confirmationURL.Path == "" {
		t.Fatalf("confirmation URL is invalid: %v", err)
	}
	pageRequest := negotiatedTestRequest(http.MethodGet, confirmationURL.Path, nil)
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "Confirm subscription") {
		t.Fatalf("confirmation page returned %d: %s", pageResponse.Code, pageResponse.Body.String())
	}
	csrfCookie := cookieNamed(t, pageResponse.Result().Cookies(), userCSRFCookie)
	csrfValues := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindAllStringSubmatch(pageResponse.Body.String(), -1)
	if len(csrfValues) == 0 {
		t.Fatal("confirmation page did not render its CSRF field")
	}
	confirmForm := url.Values{"csrf_token": {csrfValues[len(csrfValues)-1][1]}}
	confirmRequest := negotiatedTestRequest(http.MethodPost, path.Clean(confirmationURL.Path), strings.NewReader(confirmForm.Encode()))
	confirmRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	confirmRequest.AddCookie(csrfCookie)
	confirmResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(confirmResponse, confirmRequest)
	if confirmResponse.Code != http.StatusSeeOther || len(sender.messages) != 2 {
		t.Fatalf("subscription confirmation returned %d: %s", confirmResponse.Code, confirmResponse.Body.String())
	}
	if !strings.HasPrefix(sender.messages[1].Text, "Welcome subscriber to comp.subscriptions at list+comp.subscriptions@example.com; unsubscribe http://example.com") || !strings.Contains(sender.messages[1].Text, "/users/subscriptions?group=comp.subscriptions") {
		t.Fatalf("custom welcome message = %q", sender.messages[1].Text)
	}
	if strings.Contains(sender.messages[0].Text, user.Email) {
		t.Fatal("confirmation message unexpectedly included the subscriber email address")
	}
	getMembership := negotiatedTestRequest(http.MethodGet, "/api/v1/groups/comp.subscriptions/subscriptions", nil)
	getMembership.Header.Set("Authorization", "Bearer "+userToken)
	membershipResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(membershipResponse, getMembership)
	if membershipResponse.Code != http.StatusOK || !strings.Contains(membershipResponse.Body.String(), `"confirmed":true`) {
		t.Fatalf("confirmed membership lookup returned %d: %s", membershipResponse.Code, membershipResponse.Body.String())
	}
	update := negotiatedTestRequest(http.MethodPatch, "/api/v1/groups/comp.subscriptions/subscriptions", strings.NewReader(`{"delivery_mode":"nomail","tag_preferences":["announcements","help"]}`))
	update.Header.Set("Content-Type", "application/json")
	update.Header.Set("Authorization", "Bearer "+userToken)
	updated := httptest.NewRecorder()
	app.Handler().ServeHTTP(updated, update)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"delivery_mode":"nomail"`) {
		t.Fatalf("subscription preference update returned %d: %s", updated.Code, updated.Body.String())
	}
	moderatorList := negotiatedTestRequest(http.MethodGet, "/api/v1/groups/comp.subscriptions/subscriptions", nil)
	moderatorList.Header.Set("Authorization", "Bearer "+moderatorToken)
	moderatorResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(moderatorResponse, moderatorList)
	if moderatorResponse.Code != http.StatusOK || !strings.Contains(moderatorResponse.Body.String(), user.ID) || strings.Contains(moderatorResponse.Body.String(), user.Email) {
		t.Fatalf("moderator membership listing returned %d or exposed PII: %s", moderatorResponse.Code, moderatorResponse.Body.String())
	}
	removeMember := negotiatedTestRequest(http.MethodDelete, "/api/v1/groups/comp.subscriptions/subscriptions", strings.NewReader(`{"user_id":"`+user.ID+`"}`))
	removeMember.Header.Set("Content-Type", "application/json")
	removeMember.Header.Set("Authorization", "Bearer "+moderatorToken)
	removed := httptest.NewRecorder()
	app.Handler().ServeHTTP(removed, removeMember)
	if removed.Code != http.StatusOK || len(sender.messages) != 3 || !strings.HasPrefix(sender.messages[2].Text, "Goodbye subscriber@example.test from comp.subscriptions; manage http://example.com") || !strings.Contains(sender.messages[2].Text, "/users/subscriptions?group=comp.subscriptions") {
		t.Fatalf("moderator removal returned %d: %s", removed.Code, removed.Body.String())
	}
	if _, err := database.SubscriptionByUserGroup(context.Background(), user.ID, group.ID); err == nil {
		t.Fatal("moderator removal retained the member subscription")
	}
	groupPage := negotiatedTestRequest(http.MethodGet, "/groups/comp.subscriptions", nil)
	groupPage.AddCookie(&http.Cookie{Name: userSessionCookie, Value: userToken})
	groupPage.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: userCSRF})
	groupResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(groupResponse, groupPage)
	if groupResponse.Code != http.StatusOK || !strings.Contains(groupResponse.Body.String(), `action="/groups/comp.subscriptions/subscribe"`) {
		t.Fatalf("server-rendered group subscription form returned %d: %s", groupResponse.Code, groupResponse.Body.String())
	}
}

func TestModeratedSubscriptionRequestConfirmationAndReview(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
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
	group := store.Group{Name: "comp.moderated", Description: "Moderated group", Visibility: "public", MembershipModerated: true, Posting: "open", NonMemberPolicy: "accept", DefaultDeliveryMode: "digest"}
	if err := database.CreateGroup(ctx, group); err != nil {
		t.Fatal(err)
	}
	group, err = database.GroupByName(ctx, group.Name)
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range []store.User{
		{Username: "requester", Email: "requester@example.test", PasswordHash: "unused", Verified: true},
		{Username: "reviewer", Email: "reviewer@example.test", PasswordHash: "unused", Verified: true},
	} {
		if err := database.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
	}
	requester, err := database.UserByUsername(ctx, "requester")
	if err != nil {
		t.Fatal(err)
	}
	reviewer, err := database.UserByUsername(ctx, "reviewer")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SetGroupModerator(ctx, group.ID, reviewer.ID, reviewer.ID, true); err != nil {
		t.Fatal(err)
	}
	requesterToken, reviewerToken, reviewerCSRF := "moderated-requester-session", "moderated-reviewer-session", signedTestCSRF(t, database)
	for _, session := range []store.UserSession{
		{TokenHash: service.HashToken(requesterToken), UserID: requester.ID, CSRFHash: service.HashToken("requester-csrf"), ExpiresAt: time.Now().Add(time.Hour)},
		{TokenHash: service.HashToken(reviewerToken), UserID: reviewer.ID, CSRFHash: service.HashToken(reviewerCSRF), ExpiresAt: time.Now().Add(time.Hour)},
	} {
		if err := database.CreateUserSession(ctx, session); err != nil {
			t.Fatal(err)
		}
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	sender := &subscriptionTestSender{configured: true}
	app.EmailSender = sender
	groupPage := negotiatedTestRequest(http.MethodGet, "/groups/comp.moderated", nil)
	groupPage.AddCookie(&http.Cookie{Name: userSessionCookie, Value: requesterToken})
	groupPage.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: "requester-csrf"})
	groupPage.Header.Set("Authorization", "Bearer "+requesterToken)
	groupPageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(groupPageResponse, groupPage)
	if groupPageResponse.Code != http.StatusOK || !strings.Contains(groupPageResponse.Body.String(), "Reason for requesting membership (optional)") || !strings.Contains(groupPageResponse.Body.String(), `value="digest" selected="selected"`) {
		t.Fatalf("moderated group form returned %d or omitted its request reason/default delivery: %s", groupPageResponse.Code, groupPageResponse.Body.String())
	}
	request := negotiatedTestRequest(http.MethodPost, "/api/v1/groups/comp.moderated/subscriptions", strings.NewReader(`{"delivery_mode":"digest","comment":"I would like to join"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+requesterToken)
	created := httptest.NewRecorder()
	app.Handler().ServeHTTP(created, request)
	if created.Code != http.StatusAccepted || len(sender.messages) != 1 {
		t.Fatalf("moderated subscription returned %d with %d confirmation messages: %s", created.Code, len(sender.messages), created.Body.String())
	}
	confirmationLink := ""
	for _, field := range strings.Fields(sender.messages[0].Text) {
		if strings.HasPrefix(field, "http://") || strings.HasPrefix(field, "https://") {
			confirmationLink = field
			break
		}
	}
	confirmationURL, err := url.Parse(confirmationLink)
	if err != nil || confirmationURL.Path == "" {
		t.Fatalf("confirmation URL is invalid: %v", err)
	}
	confirmationPage := httptest.NewRecorder()
	app.Handler().ServeHTTP(confirmationPage, negotiatedTestRequest(http.MethodGet, confirmationURL.Path, nil))
	csrfCookie := cookieNamed(t, confirmationPage.Result().Cookies(), userCSRFCookie)
	csrfFields := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindAllStringSubmatch(confirmationPage.Body.String(), -1)
	if len(csrfFields) == 0 {
		t.Fatal("subscription confirmation form did not include CSRF token")
	}
	confirm := negotiatedTestRequest(http.MethodPost, confirmationURL.Path, strings.NewReader(url.Values{"csrf_token": {csrfFields[len(csrfFields)-1][1]}}.Encode()))
	confirm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	confirm.AddCookie(csrfCookie)
	confirmed := httptest.NewRecorder()
	app.Handler().ServeHTTP(confirmed, confirm)
	if confirmed.Code != http.StatusAccepted || !strings.Contains(confirmed.Body.String(), "waiting for moderator review") || len(sender.messages) != 3 {
		t.Fatalf("email confirmation returned %d with %d follow-up messages: %s", confirmed.Code, len(sender.messages), confirmed.Body.String())
	}
	if !strings.Contains(sender.messages[1].Text, "request to join comp.moderated") || !strings.Contains(sender.messages[2].Text, "/groups/comp.moderated/queue") || strings.Contains(sender.messages[2].Text, requester.Email) {
		t.Fatalf("membership request notifications were incomplete or exposed requester email: %+v", sender.messages[1:])
	}
	duplicate := negotiatedTestRequest(http.MethodPost, "/api/v1/groups/comp.moderated/subscriptions", strings.NewReader(`{"delivery_mode":"realtime","comment":"replacement"}`))
	duplicate.Header.Set("Content-Type", "application/json")
	duplicate.Header.Set("Authorization", "Bearer "+requesterToken)
	duplicateResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(duplicateResponse, duplicate)
	if duplicateResponse.Code != http.StatusAccepted || len(sender.messages) != 3 {
		t.Fatalf("pending request was resent: status %d, email count %d", duplicateResponse.Code, len(sender.messages))
	}
	subscription, err := database.SubscriptionByUserGroup(ctx, requester.ID, group.ID)
	if err != nil || subscription.MembershipStatus != "pending_review" || subscription.Confirmed || subscription.RequestComment != "I would like to join" {
		t.Fatalf("confirmed request state = %+v, %v", subscription, err)
	}
	requests, err := database.ListPendingSubscriptionRequests(ctx, group.ID, 50, 0)
	if err != nil || len(requests) != 1 || requests[0].Username != requester.Username || requests[0].Comment != "I would like to join" || requests[0].Status != "pending_review" {
		t.Fatalf("pending request summaries = %+v, %v", requests, err)
	}
	if strings.Contains(fmt.Sprintf("%+v", requests[0]), requester.Email) || strings.Contains(fmt.Sprintf("%+v", requests[0]), requester.ID) {
		t.Fatal("pending request summary exposes requester identity data")
	}
	reviewerAPIToken := "usr_moderated-reviewer-api"
	if err := database.CreateUserAPIToken(ctx, store.UserAPIToken{UserID: reviewer.ID, Name: "membership review", TokenHash: service.HashToken(reviewerAPIToken), TokenPrefix: reviewerAPIToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	requestList := negotiatedTestRequest(http.MethodGet, "/api/v1/groups/comp.moderated/subscriptions/requests?limit=50&offset=0", nil)
	requestList.Header.Set("Authorization", "Bearer "+reviewerAPIToken)
	requestListResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(requestListResponse, requestList)
	if requestListResponse.Code != http.StatusOK || !strings.Contains(requestListResponse.Body.String(), "I would like to join") || strings.Contains(requestListResponse.Body.String(), requester.Email) || strings.Contains(requestListResponse.Body.String(), requester.ID) {
		t.Fatalf("membership request API returned %d or exposed requester identity data: %s", requestListResponse.Code, requestListResponse.Body.String())
	}
	queue := negotiatedTestRequest(http.MethodGet, "/groups/comp.moderated/queue", nil)
	queue.AddCookie(&http.Cookie{Name: userSessionCookie, Value: reviewerToken})
	queuePage := httptest.NewRecorder()
	app.Handler().ServeHTTP(queuePage, queue)
	if queuePage.Code != http.StatusOK || !strings.Contains(queuePage.Body.String(), "I would like to join") || strings.Contains(queuePage.Body.String(), requester.Email) {
		t.Fatalf("moderator queue returned %d or exposed requester email: %s", queuePage.Code, queuePage.Body.String())
	}
	reviewForm := url.Values{"csrf_token": {reviewerCSRF}, "operation": {"subscription_request"}, "id": {subscription.ID}, "decision": {"approve"}}
	review := negotiatedTestRequest(http.MethodPost, "/groups/comp.moderated/queue", strings.NewReader(reviewForm.Encode()))
	review.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	review.AddCookie(&http.Cookie{Name: userSessionCookie, Value: reviewerToken})
	review.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: reviewerCSRF})
	reviewed := httptest.NewRecorder()
	app.Handler().ServeHTTP(reviewed, review)
	if reviewed.Code != http.StatusSeeOther {
		t.Fatalf("membership review returned %d: %s", reviewed.Code, reviewed.Body.String())
	}
	subscription, err = database.SubscriptionByUserGroup(ctx, requester.ID, group.ID)
	if err != nil || subscription.MembershipStatus != "active" || !subscription.Confirmed {
		t.Fatalf("approved subscription state = %+v, %v", subscription, err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "rejectee", Email: "rejectee@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	rejectee, err := database.UserByUsername(ctx, "rejectee")
	if err != nil {
		t.Fatal(err)
	}
	rejecteeToken, rejecteeCSRF := "moderated-rejectee-session", "moderated-rejectee-csrf"
	if err := database.CreateUserSession(ctx, store.UserSession{TokenHash: service.HashToken(rejecteeToken), UserID: rejectee.ID, CSRFHash: service.HashToken(rejecteeCSRF), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreatePendingSubscriptionWithComment(ctx, rejectee.ID, group.ID, "realtime", "[]", service.HashToken("rejectee-confirmation"), time.Now().Add(time.Hour), "A separate request"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ConfirmSubscription(ctx, service.HashToken("rejectee-confirmation"), time.Now()); err != nil {
		t.Fatal(err)
	}
	rejectedSubscription, err := database.SubscriptionByUserGroup(ctx, rejectee.ID, group.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.DecideSubscriptionRequest(ctx, group.ID, rejectedSubscription.ID, false); err != nil {
		t.Fatal(err)
	}
	rejectedPage := negotiatedTestRequest(http.MethodGet, "/groups/comp.moderated", nil)
	rejectedPage.AddCookie(&http.Cookie{Name: userSessionCookie, Value: rejecteeToken})
	rejectedPage.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: rejecteeCSRF})
	rejectedResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(rejectedResponse, rejectedPage)
	if rejectedResponse.Code != http.StatusOK || !strings.Contains(rejectedResponse.Body.String(), "was not approved") || !strings.Contains(rejectedResponse.Body.String(), `action="/groups/comp.moderated/subscribe"`) {
		t.Fatalf("rejected request page returned %d or did not allow another request: %s", rejectedResponse.Code, rejectedResponse.Body.String())
	}
}

func TestEmailCommandChangesSubscriptionOnlyAfterSubmittedConfirmation(t *testing.T) {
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
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.email-command", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", DefaultDeliveryMode: "digest"}); err != nil {
		t.Fatal(err)
	}
	group, err := database.GroupByName(ctx, "comp.email-command")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "email-command", Email: "commands@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "email-command")
	if err != nil {
		t.Fatal(err)
	}
	sender := &subscriptionTestSender{configured: true}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	app.EmailSender = sender
	app.Config.Server.FQDN = "example.test"
	app.Config.Server.Port = 80
	app.Config.Server.Notifications.Email.From.Email = "lists@example.test"
	t.Setenv("DOMAIN", "example.com")
	if err := app.HandleSMTPEmailCommand(ctx, "unknown@example.test", group.Name, "SUBSCRIBE"); err != nil {
		t.Fatal(err)
	}
	if len(sender.messages) != 0 {
		t.Fatalf("unknown sender received a response: %+v", sender.messages)
	}
	if err := app.HandleSMTPEmailCommand(ctx, user.Email, group.Name, "SUBSCRIBE"); err != nil {
		t.Fatal(err)
	}
	if len(sender.messages) != 1 || sender.messages[0].ReplyTo != "lists@example.test" {
		t.Fatalf("command confirmation message = %+v", sender.messages)
	}
	if _, err := database.SubscriptionByUserGroup(ctx, user.ID, group.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("subscription changed before the link was submitted: %v", err)
	}
	confirmationLink := regexp.MustCompile(`https?://[^\s]+`).FindString(sender.messages[0].Text)
	parsedLink, err := url.Parse(confirmationLink)
	if err != nil || parsedLink.Host != "example.com" {
		t.Fatalf("email confirmation link = %q, %v", confirmationLink, err)
	}
	get := httptest.NewRequest(http.MethodGet, parsedLink.RequestURI(), nil)
	get.Host = parsedLink.Host
	getResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK || !strings.Contains(getResponse.Body.String(), "requested email command") {
		t.Fatalf("confirmation page returned %d: %s", getResponse.Code, getResponse.Body.String())
	}
	csrfCookie := getResponse.Result().Cookies()
	var csrf string
	for _, cookie := range csrfCookie {
		if cookie.Name == userCSRFCookie {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("confirmation page did not set its CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrf}}
	post := httptest.NewRequest(http.MethodPost, parsedLink.RequestURI(), strings.NewReader(form.Encode()))
	post.Host = parsedLink.Host
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrf})
	postResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(postResponse, post)
	if postResponse.Code != http.StatusSeeOther || len(sender.messages) != 2 {
		t.Fatalf("confirmation submit returned %d: %s", postResponse.Code, postResponse.Body.String())
	}
	subscription, err := database.SubscriptionByUserGroup(ctx, user.ID, group.ID)
	if err != nil || !subscription.Confirmed || subscription.DeliveryMode != "digest" {
		t.Fatalf("confirmed email subscription = %+v, %v", subscription, err)
	}
	replay := httptest.NewRecorder()
	replayRequest := httptest.NewRequest(http.MethodPost, parsedLink.RequestURI(), strings.NewReader(form.Encode()))
	replayRequest.Host = parsedLink.Host
	replayRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayRequest.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrf})
	app.Handler().ServeHTTP(replay, replayRequest)
	if replay.Code != http.StatusNotFound {
		t.Fatalf("replayed confirmation returned %d, want 404", replay.Code)
	}
}

func TestGroupAutoresponsesReachOnlyNonSubscribers(t *testing.T) {
	t.Setenv("DOMAIN", "example.com")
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
	autoresponse := "Message {message_id} received by {group} for {recipient_email}; display {display_name}; list {list_address}; unsubscribe {unsubscribe_url}; visit {app_url}."
	group := store.Group{Name: "comp.autoreply", Visibility: "public", Posting: "open", NonMemberPolicy: "accept", AutoresponseTemplate: &autoresponse, HeaderPrefix: "[comp.autoreply] "}
	if err := database.CreateGroup(ctx, group); err != nil {
		t.Fatal(err)
	}
	group, err = database.GroupByName(ctx, group.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "group-member", Email: "member@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	member, err := database.UserByUsername(ctx, "group-member")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Write(ctx, store.UsersOwner, func(ctx context.Context, tx store.WriteTx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO subscriptions (id, user_id, group_id, delivery_mode, confirmed) VALUES ('confirmed-member', ?, ?, 'realtime', 1)`, member.ID, group.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	app := New(config.Default(), database, slog.New(slog.NewTextHandler(io.Discard, nil)), "", "", make([]byte, 32))
	sender := &subscriptionTestSender{configured: true}
	app.EmailSender = sender
	app.SendGroupAutoresponses(ctx, "Outside Sender <outsider@example.test>", "<outside@example.test>", []string{group.Name})
	if len(sender.messages) != 1 {
		t.Fatalf("non-subscriber received %d autoresponses", len(sender.messages))
	}
	message := sender.messages[0]
	if message.To != "outsider@example.test" || message.Subject != "[comp.autoreply] Automatic reply from comp.autoreply" || !strings.Contains(message.Text, "<outside@example.test> received by comp.autoreply for outsider@example.test") || !strings.Contains(message.Text, "display outsider@example.test") || !strings.Contains(message.Text, "list+comp.autoreply@example.com") || !strings.Contains(message.Text, "https://example.com/users/subscriptions?group=comp.autoreply") {
		t.Fatalf("non-subscriber autoresponse = %+v", message)
	}
	app.SendGroupAutoresponses(ctx, member.Email, "<member-post@example.test>", []string{group.Name})
	if len(sender.messages) != 1 {
		t.Fatalf("confirmed subscriber received an autoresponse: %+v", sender.messages[1:])
	}
}
