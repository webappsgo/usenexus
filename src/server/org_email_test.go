package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestOrganizationEmailRequiresOneTimeVerification(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.Config.Server.Orgs.Enabled = true
	ctx := context.Background()
	if err := app.Store.CreateUser(ctx, store.User{Username: "org-email-owner", Email: "owner@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	owner, err := app.Store.UserByUsername(ctx, "org-email-owner")
	if err != nil {
		t.Fatal(err)
	}
	org, err := app.Store.CreateOrganization(ctx, store.Organization{Slug: "email-verification", Name: "Email Verification", DefaultMemberRole: "member"}, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	const apiToken = "usr_orgemailverification"
	if err := app.Store.CreateUserAPIToken(ctx, store.UserAPIToken{UserID: owner.ID, Name: "email test", TokenHash: service.HashToken(apiToken), TokenPrefix: apiToken[:12], Scope: "global"}); err != nil {
		t.Fatal(err)
	}
	sender := &organizationInviteEmailSender{}
	app.setEmailSender(sender)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/orgs/"+org.Slug+"/email", strings.NewReader(`{"email":"team@example.test"}`))
	request.Header.Set("Authorization", "Bearer "+apiToken)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	var result struct {
		Data map[string]string `json:"data"`
	}
	if response.Code != http.StatusAccepted || json.Unmarshal(response.Body.Bytes(), &result) != nil || result.Data["status"] != "pending_verification" {
		t.Fatalf("organization email PUT = %d %s", response.Code, response.Body.String())
	}
	if sender.message.To != "team@example.test" || !strings.Contains(sender.message.Text, "/orgs/"+org.Slug+"/email/verify/") {
		t.Fatalf("verification message = %+v", sender.message)
	}
	link := strings.Fields(sender.message.Text)
	verificationURL, err := url.Parse(link[len(link)-1])
	if err != nil {
		t.Fatal(err)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, verificationURL.RequestURI(), nil)
	pageResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "Confirm this email address") {
		t.Fatalf("verification GET = %d: %s", pageResponse.Code, pageResponse.Body.String())
	}
	var csrf string
	for _, cookie := range pageResponse.Result().Cookies() {
		if cookie.Name == userCSRFCookie {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("verification page did not issue a CSRF cookie")
	}
	form := url.Values{"csrf_token": {csrf}}
	confirmRequest := httptest.NewRequest(http.MethodPost, verificationURL.RequestURI(), strings.NewReader(form.Encode()))
	confirmRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	confirmRequest.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrf})
	confirmResponse := httptest.NewRecorder()
	app.Handler().ServeHTTP(confirmResponse, confirmRequest)
	if confirmResponse.Code != http.StatusSeeOther {
		t.Fatalf("verification POST = %d: %s", confirmResponse.Code, confirmResponse.Body.String())
	}
	stored, err := app.Store.OrganizationEmailByID(ctx, org.ID)
	if err != nil || stored.Email != "team@example.test" || !stored.Verified {
		t.Fatalf("verified organization email = %+v, %v", stored, err)
	}
	replayRequest := httptest.NewRequest(http.MethodPost, verificationURL.RequestURI(), strings.NewReader(form.Encode()))
	replayRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayRequest.AddCookie(&http.Cookie{Name: userCSRFCookie, Value: csrf})
	replay := httptest.NewRecorder()
	app.Handler().ServeHTTP(replay, replayRequest)
	if replay.Code != http.StatusNotFound {
		t.Fatalf("verification replay returned %d", replay.Code)
	}
}

func TestOrganizationEmailNotificationPreferencesAPI(t *testing.T) {
	app := newPreferenceTestApp(t)
	app.Config.Server.Orgs.Enabled = true
	ctx := context.Background()
	users := []store.User{
		{Username: "email-pref-owner", Email: "email-pref-owner@example.test", PasswordHash: "unused", Verified: true},
		{Username: "email-pref-admin", Email: "email-pref-admin@example.test", PasswordHash: "unused", Verified: true},
		{Username: "email-pref-member", Email: "email-pref-member@example.test", PasswordHash: "unused", Verified: true},
		{Username: "email-pref-outsider", Email: "email-pref-outsider@example.test", PasswordHash: "unused", Verified: true},
	}
	for _, user := range users {
		if err := app.Store.CreateUser(ctx, user); err != nil {
			t.Fatal(err)
		}
	}
	owner, err := app.Store.UserByUsername(ctx, users[0].Username)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := app.Store.UserByUsername(ctx, users[1].Username)
	if err != nil {
		t.Fatal(err)
	}
	member, err := app.Store.UserByUsername(ctx, users[2].Username)
	if err != nil {
		t.Fatal(err)
	}
	outsider, err := app.Store.UserByUsername(ctx, users[3].Username)
	if err != nil {
		t.Fatal(err)
	}
	org, err := app.Store.CreateOrganization(ctx, store.Organization{Slug: "email-pref-team", Name: "Email Preference Team", Visibility: "private", DefaultMemberRole: "member"}, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.Store.AddOrganizationMember(ctx, org.ID, admin.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := app.Store.AddOrganizationMember(ctx, org.ID, member.ID, "member"); err != nil {
		t.Fatal(err)
	}
	tokens := []string{"usr_emailpref_owner", "usr_emailpref_admin", "usr_emailpref_member", "usr_emailpref_outsider"}
	for index, user := range []store.User{owner, admin, member, outsider} {
		if err := app.Store.CreateUserAPIToken(ctx, store.UserAPIToken{UserID: user.ID, Name: "email preference test", TokenHash: service.HashToken(tokens[index]), TokenPrefix: tokens[index][:12], Scope: "global"}); err != nil {
			t.Fatal(err)
		}
	}
	endpoint := "/api/v1/orgs/" + org.Slug + "/email/preferences"
	call := func(method, token, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, endpoint, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Accept", "application/json")
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}
	get := call(http.MethodGet, tokens[0], "")
	var initial struct {
		Data map[string]bool `json:"data"`
	}
	if get.Code != http.StatusOK || json.Unmarshal(get.Body.Bytes(), &initial) != nil || !initial.Data["use_owner_email"] || !initial.Data["notify_new_member"] || initial.Data["notify_activity_summary"] {
		t.Fatalf("organization email preference GET = %d %s", get.Code, get.Body.String())
	}
	valid := `{"use_owner_email":false,"notify_new_member":false,"notify_member_leave":true,"notify_role_change":false,"notify_token_activity":true,"notify_activity_summary":true,"notify_billing":false}`
	put := call(http.MethodPut, tokens[0], valid)
	var saved struct {
		Data map[string]bool `json:"data"`
	}
	if put.Code != http.StatusOK || json.Unmarshal(put.Body.Bytes(), &saved) != nil || saved.Data["use_owner_email"] || saved.Data["notify_new_member"] || !saved.Data["notify_member_leave"] || !saved.Data["notify_token_activity"] || !saved.Data["notify_activity_summary"] {
		t.Fatalf("organization email preference PUT = %d %s", put.Code, put.Body.String())
	}
	for name, body := range map[string]string{
		"missing":     `{"use_owner_email":true,"notify_new_member":true,"notify_member_leave":true,"notify_role_change":true,"notify_token_activity":true,"notify_activity_summary":true}`,
		"unknown":     `{"use_owner_email":true,"notify_new_member":true,"notify_member_leave":true,"notify_role_change":true,"notify_token_activity":true,"notify_activity_summary":true,"notify_billing":true,"notify_security":true}`,
		"non_boolean": `{"use_owner_email":true,"notify_new_member":"true","notify_member_leave":true,"notify_role_change":true,"notify_token_activity":true,"notify_activity_summary":true,"notify_billing":true}`,
	} {
		if response := call(http.MethodPut, tokens[0], body); response.Code != http.StatusBadRequest {
			t.Errorf("%s preference PUT returned %d, want 400: %s", name, response.Code, response.Body.String())
		}
	}
	if response := call(http.MethodGet, tokens[1], ""); response.Code != http.StatusOK {
		t.Errorf("organization admin preference GET returned %d", response.Code)
	}
	if response := call(http.MethodGet, tokens[2], ""); response.Code != http.StatusForbidden {
		t.Errorf("organization member preference GET returned %d, want 403", response.Code)
	}
	if response := call(http.MethodGet, tokens[3], ""); response.Code != http.StatusNotFound {
		t.Errorf("nonmember preference GET returned %d, want 404", response.Code)
	}
}
