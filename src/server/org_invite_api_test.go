package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type organizationInviteEmailSender struct {
	message service.EmailMessage
	err     error
}

func (s *organizationInviteEmailSender) Configured() bool           { return true }
func (s *organizationInviteEmailSender) Test(context.Context) error { return nil }
func (s *organizationInviteEmailSender) Send(_ context.Context, message service.EmailMessage) error {
	s.message = message
	return s.err
}

func TestOrganizationInviteAPIDeliveryAcceptanceAndFailureCleanup(t *testing.T) {
	app := newPreferenceTestApp(t)
	ctx := context.Background()
	for _, user := range []store.User{
		{Username: "invite-api-owner", Email: "invite-owner@example.test", PasswordHash: "unused", Verified: true},
		{Username: "invite-api-target", Email: "invite-target@example.test", PasswordHash: "unused", Verified: true},
	} {
		if err := app.Store.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
	}
	owner, err := app.Store.UserByUsername(ctx, "invite-api-owner")
	if err != nil {
		t.Fatal(err)
	}
	target, err := app.Store.UserByUsername(ctx, "invite-api-target")
	if err != nil {
		t.Fatal(err)
	}
	org, err := app.Store.CreateOrganization(ctx, store.Organization{Slug: "invite-api-org", Name: "Invite API Org", DefaultMemberRole: "member"}, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	ownerToken := "usr_invite_api_owner_token"
	targetToken, targetCSRF := "invite-api-target-session", signedTestCSRF(t, app.Store)
	if err := app.Store.CreateUserAPIToken(ctx, store.UserAPIToken{UserID: owner.ID, Name: "invite API", TokenHash: service.HashToken(ownerToken), TokenPrefix: "usr_invite", Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	for _, session := range []store.UserSession{
		{TokenHash: service.HashToken(targetToken), CSRFHash: service.HashToken(targetCSRF), UserID: target.ID, ExpiresAt: time.Now().Add(time.Hour)},
	} {
		if err := app.Store.CreateUserSession(ctx, session); err != nil {
			t.Fatal(err)
		}
	}
	sender := &organizationInviteEmailSender{}
	app.setEmailSender(sender)
	create := func(slug string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/orgs/"+slug+"/invites", strings.NewReader(`{"email":"invite-target@example.test","role":"admin","expires_at":null}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+ownerToken)
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	response := create(org.Slug)
	if response.Code != http.StatusCreated {
		t.Fatalf("invite create returned %d: %s", response.Code, response.Body.String())
	}
	var result struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.Data["delivery"] != "sent" || result.Data["status"] != "pending" {
		t.Fatalf("invite response = %#v, %v", result.Data, err)
	}
	if sender.message.To != target.Email || !strings.Contains(sender.message.Text, "/orgs/invite/accept/") || strings.Contains(response.Body.String(), "/orgs/invite/accept/") {
		t.Fatal("invite token was not confined to its delivery email")
	}
	var createdURL *url.URL
	for _, line := range strings.Split(sender.message.Text, "\n") {
		if strings.Contains(line, "/orgs/invite/accept/") {
			_, inviteURL, ok := strings.Cut(line, ": ")
			if !ok {
				t.Fatalf("unexpected acceptance message line: %q", line)
			}
			createdURL, err = url.Parse(strings.TrimSpace(inviteURL))
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if createdURL == nil {
		t.Fatal("invite email omitted the acceptance URL")
	}
	acceptPath := createdURL.Path
	get := httptest.NewRequest(http.MethodGet, acceptPath, nil)
	get.AddCookie(&http.Cookie{Name: userSessionCookie, Value: targetToken})
	get.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: targetCSRF})
	getResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(getResponse, get)
	if getResponse.Code != http.StatusOK {
		t.Fatalf("invite review GET returned %d: %s", getResponse.Code, getResponse.Body.String())
	}
	post := httptest.NewRequest(http.MethodPost, acceptPath, strings.NewReader(url.Values{"csrf_token": {targetCSRF}}.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.AddCookie(&http.Cookie{Name: userSessionCookie, Value: targetToken})
	post.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: targetCSRF})
	postResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(postResponse, post)
	if postResponse.Code != http.StatusSeeOther {
		t.Fatalf("invite accept POST returned %d: %s", postResponse.Code, postResponse.Body.String())
	}
	if _, err := app.Store.OrganizationBySlug(ctx, org.Slug, target.ID, false); err != nil {
		t.Fatalf("accepted invite did not add membership: %v", err)
	}
	reuse := httptest.NewRecorder()
	app.Handler().ServeHTTP(reuse, httptest.NewRequest(http.MethodGet, acceptPath, nil))
	if reuse.Code != http.StatusNotFound {
		t.Fatalf("consumed invite returned %d instead of 404", reuse.Code)
	}

	secondOrg, err := app.Store.CreateOrganization(ctx, store.Organization{Slug: "invite-api-failure", Name: "Invite API Failure", DefaultMemberRole: "member"}, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	sender.err = errors.New("delivery unavailable")
	failed := create(secondOrg.Slug)
	if failed.Code != http.StatusServiceUnavailable {
		t.Fatalf("undelivered invite returned %d: %s", failed.Code, failed.Body.String())
	}
	invites, err := app.Store.OrganizationInvites(ctx, secondOrg.ID, time.Now())
	if err != nil || len(invites) != 0 {
		t.Fatalf("failed delivery left pending invitations: %+v, %v", invites, err)
	}
}
