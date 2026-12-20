package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/webappsgo/usenexus/src/server/store"
)

func TestAdminGroupPageRendersNoJSAndManagesGroupLifecycle(t *testing.T) {
	app, database, _, session, csrf := newPeerAdminTestApp(t)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateGroup(context.Background(), store.Group{Name: "comp.digest-ui", Visibility: "public", Posting: "open"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(context.Background(), store.User{Username: "group-helper", Email: "helper@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	path := "/server/administration/groups"

	unauthenticated := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthenticated, negotiatedTestRequest(http.MethodGet, path, nil))
	if unauthenticated.Code != http.StatusSeeOther {
		t.Fatalf("unauthenticated group page returned %d", unauthenticated.Code)
	}

	get := negotiatedTestRequest(http.MethodGet, path, nil)
	get.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	get.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	page := httptest.NewRecorder()
	app.Handler().ServeHTTP(page, get)
	pageBody := page.Body.String()
	if page.Code != http.StatusOK || !strings.Contains(pageBody, "Group administration") || !strings.Contains(pageBody, "Digest delivery") || !strings.Contains(pageBody, "Message-size threshold") || !strings.Contains(pageBody, "Hold every post for moderation") || !strings.Contains(pageBody, "Non-member posting policy") || !strings.Contains(pageBody, "Hold senders (addresses or globs, one per line)") || !strings.Contains(pageBody, "Allowed MIME types") || !strings.Contains(pageBody, "Welcome email template") || !strings.Contains(pageBody, "Promote to moderator") || !strings.Contains(pageBody, `method="post"`) || !strings.Contains(pageBody, `<form class="stack"`) || !strings.Contains(pageBody, `<div class="form-group"><label for="new-name">`) || !strings.Contains(pageBody, `<label class="check"><input type="checkbox"`) || !strings.Contains(pageBody, `<input class="input"`) || !strings.Contains(pageBody, `<select class="input"`) || !strings.Contains(pageBody, `<textarea class="input"`) || !strings.Contains(pageBody, `<button class="btn btn-primary"`) || !strings.Contains(pageBody, `<button class="btn btn-danger" type="button" popovertarget="delete-group-`) || !strings.Contains(pageBody, `This permanently deletes the group, its articles, subscriptions, and moderation data.`) || !strings.Contains(pageBody, `popovertargetaction="hide"`) || strings.Contains(pageBody, "<script") {
		t.Fatalf("group page was not a no-JS admin form: %d %s", page.Code, page.Body.String())
	}

	postForm := func(values url.Values) *httptest.ResponseRecorder {
		request := negotiatedTestRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
		request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, request)
		return response
	}

	created := postForm(url.Values{
		"csrf_token": {csrf}, "action": {"create"}, "name": {"comp.admin"},
		"description": {"Created in the browser form"}, "visibility": {"public"},
		"posting_policy": {"open"}, "peering_enabled": {"on"},
		"non_member_policy": {"accept"},
		"accept_senders":    {"trusted@example.test\n*@trusted.example"},
		"moderated":         {"on"}, "reply_to": {"list@example.test"}, "retention_days": {"30"},
		"max_message_bytes": {"1MB"}, "allowed_mime_types": {"text/plain\ntext/html"},
		"welcome_template": {"Welcome"}, "goodbye_template": {"Goodbye"},
		"autoresponse_template": {"Received"}, "announcement_only": {"on"},
		"header_prefix": {"[Group] "}, "footer_text": {"Footer"},
	})
	if created.Code != http.StatusSeeOther {
		t.Fatalf("group creation form returned %d: %s", created.Code, created.Body.String())
	}
	group, err := database.GroupByName(context.Background(), "comp.admin")
	if err != nil || !group.Peering || group.Description != "Created in the browser form" || group.DefaultDeliveryMode != "realtime" || group.NonMemberPolicy != "accept" || len(group.AcceptSenders) != 2 || group.AcceptSenders[0] != "*@trusted.example" || group.AcceptSenders[1] != "trusted@example.test" || !group.Moderated || group.ReplyTo != "list@example.test" || group.RetentionDays != 30 || group.MaxMessageBytes != 1<<20 || len(group.AllowedMIMETypes) != 2 || !group.AnnouncementOnly || group.HeaderPrefix != "[Group]" || group.FooterText != "Footer" || group.WelcomeTemplate == nil || *group.WelcomeTemplate != "Welcome" || group.GoodbyeTemplate == nil || *group.GoodbyeTemplate != "Goodbye" || group.AutoresponseTemplate == nil || *group.AutoresponseTemplate != "Received" {
		t.Fatalf("created group = %+v, %v", group, err)
	}

	updated := postForm(url.Values{
		"csrf_token": {csrf}, "action": {"update"}, "previous_name": {"comp.admin"},
		"name": {"comp.renamed"}, "description": {"Renamed group"},
		"visibility": {"private"}, "posting_policy": {"moderated"}, "default_delivery_mode": {"digest"},
		"non_member_policy":    {"discard"},
		"emergency_moderation": {"on"}, "hold_senders": {"review@example.test"},
		"accept_senders": {"trusted@example.test"}, "reject_senders": {"blocked@example.test"},
		"discard_senders": {"silent@example.test"},
	})
	if updated.Code != http.StatusSeeOther {
		t.Fatalf("group update form returned %d: %s", updated.Code, updated.Body.String())
	}
	if _, err := database.GroupByName(context.Background(), "comp.admin"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("renamed group retained old name: %v", err)
	}
	group, err = database.GroupByName(context.Background(), "comp.renamed")
	if err != nil || group.Peering || group.Visibility != "private" || group.Posting != "moderated" || group.NonMemberPolicy != "discard" || group.DefaultDeliveryMode != "digest" || !group.EmergencyModeration || len(group.HoldSenders) != 1 || len(group.AcceptSenders) != 1 || len(group.RejectSenders) != 1 || len(group.DiscardSenders) != 1 {
		t.Fatalf("updated group = %+v, %v", group, err)
	}
	digestSettings := postForm(url.Values{
		"csrf_token": {csrf}, "action": {"digest_settings"}, "previous_name": {"comp.renamed"},
		"digest_window": {"threshold"}, "count_threshold": {"25"}, "size_threshold": {"1MB"},
	})
	if digestSettings.Code != http.StatusSeeOther {
		t.Fatalf("digest settings form returned %d: %s", digestSettings.Code, digestSettings.Body.String())
	}
	settings, err := database.GroupDigestSettings(context.Background(), group.ID)
	if err != nil || settings.Window != "threshold" || settings.CountThreshold != 25 || settings.SizeThreshold != 1<<20 {
		t.Fatalf("saved digest settings = %+v, %v", settings, err)
	}
	moderatorAction := postForm(url.Values{
		"csrf_token": {csrf}, "action": {"moderator"}, "previous_name": {"comp.renamed"},
		"username": {"group-helper"}, "moderator_action": {"grant"},
	})
	if moderatorAction.Code != http.StatusSeeOther {
		t.Fatalf("moderator promotion form returned %d: %s", moderatorAction.Code, moderatorAction.Body.String())
	}
	user, err := database.UserByUsername(context.Background(), "group-helper")
	if err != nil {
		t.Fatal(err)
	}
	moderators, err := database.ListGroupModerators(context.Background(), group.ID)
	if err != nil || len(moderators) != 1 || moderators[0].UserID != user.ID {
		t.Fatalf("promoted moderators = %+v, %v", moderators, err)
	}
	moderatorAction = postForm(url.Values{
		"csrf_token": {csrf}, "action": {"moderator"}, "previous_name": {"comp.renamed"},
		"username": {"group-helper"}, "moderator_action": {"revoke"},
	})
	if moderatorAction.Code != http.StatusSeeOther {
		t.Fatalf("moderator demotion form returned %d: %s", moderatorAction.Code, moderatorAction.Body.String())
	}
	moderators, err = database.ListGroupModerators(context.Background(), group.ID)
	if err != nil || len(moderators) != 0 {
		t.Fatalf("demoted moderators = %+v, %v", moderators, err)
	}

	deleted := postForm(url.Values{
		"csrf_token": {csrf}, "action": {"delete"}, "previous_name": {"comp.renamed"},
	})
	if deleted.Code != http.StatusSeeOther {
		t.Fatalf("group deletion form returned %d: %s", deleted.Code, deleted.Body.String())
	}
	if _, err := database.GroupByName(context.Background(), "comp.renamed"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deleted group lookup error = %v", err)
	}
}

func TestAdminGroupPageRejectsMissingCSRF(t *testing.T) {
	app, database, _, session, _ := newPeerAdminTestApp(t)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	request := negotiatedTestRequest(http.MethodPost, "/server/administration/groups", strings.NewReader("action=create&name=comp.csrf&visibility=public&posting_policy=open"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("group mutation without CSRF returned %d", response.Code)
	}
}

func TestAdminGroupModeratorsAPIListsAndChangesRoles(t *testing.T) {
	app, database, _, session, csrf := newPeerAdminTestApp(t)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	spec := httptest.NewRecorder()
	app.Handler().ServeHTTP(spec, negotiatedTestRequest(http.MethodGet, "/api/v1/server/swagger", nil))
	if spec.Code != http.StatusOK || !strings.Contains(spec.Body.String(), `"/server/administration/groups/{group}/moderators"`) {
		t.Fatalf("OpenAPI document omits group moderator management: %d %s", spec.Code, spec.Body.String())
	}
	ctx := context.Background()
	if err := database.CreateGroup(ctx, store.Group{Name: "comp.api-moderators", Visibility: "public", Posting: "open"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "api-helper", Email: "api-helper@example.test", PasswordHash: "unused", Verified: true}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateUser(ctx, store.User{Username: "unverified-helper", Email: "unverified-helper@example.test", PasswordHash: "unused"}); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/server/administration/groups/comp.api-moderators/moderators"
	unauthenticated := httptest.NewRecorder()
	app.Handler().ServeHTTP(unauthenticated, negotiatedTestRequest(http.MethodGet, path, nil))
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated moderator list returned %d", unauthenticated.Code)
	}
	request := negotiatedTestRequest(http.MethodGet, path, nil)
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	listed := httptest.NewRecorder()
	app.Handler().ServeHTTP(listed, request)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"data":[]`) {
		t.Fatalf("moderator list returned %d: %s", listed.Code, listed.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPost, path, strings.NewReader(`{"username":"api-helper","action":"delete"}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	request.Header.Set("X-CSRF-Token", csrf)
	invalid := httptest.NewRecorder()
	app.Handler().ServeHTTP(invalid, request)
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid moderator action returned %d: %s", invalid.Code, invalid.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPost, path, strings.NewReader(`{"username":"unverified-helper","action":"grant"}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	request.Header.Set("X-CSRF-Token", csrf)
	ineligible := httptest.NewRecorder()
	app.Handler().ServeHTTP(ineligible, request)
	if ineligible.Code != http.StatusUnprocessableEntity {
		t.Fatalf("ineligible moderator grant returned %d: %s", ineligible.Code, ineligible.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPost, path, strings.NewReader(`{"username":"api-helper","action":"grant"}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	request.Header.Set("X-CSRF-Token", csrf)
	granted := httptest.NewRecorder()
	app.Handler().ServeHTTP(granted, request)
	if granted.Code != http.StatusOK || !strings.Contains(granted.Body.String(), "api-helper") {
		t.Fatalf("moderator grant returned %d: %s", granted.Code, granted.Body.String())
	}
	request = negotiatedTestRequest(http.MethodPost, path, strings.NewReader(`{"username":"api-helper","action":"revoke"}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: session})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf})
	request.Header.Set("X-CSRF-Token", csrf)
	revoked := httptest.NewRecorder()
	app.Handler().ServeHTTP(revoked, request)
	if revoked.Code != http.StatusOK || !strings.Contains(revoked.Body.String(), `"data":[]`) {
		t.Fatalf("moderator revoke returned %d: %s", revoked.Code, revoked.Body.String())
	}
}

func TestPublicHelpAndLoginDoNotAdvertiseAdminPanel(t *testing.T) {
	app, database, _, _, _ := newPeerAdminTestApp(t)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	for _, path := range []string{"/server/help", "/server/auth/login"} {
		response := httptest.NewRecorder()
		app.Handler().ServeHTTP(response, negotiatedTestRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d", path, response.Code)
		}
		body := response.Body.String()
		if strings.Contains(body, "/server/auth/login?admin=1") || strings.Contains(body, "Server administrator sign in") || strings.Contains(body, "/server/administration") {
			t.Fatalf("public page %s advertises the admin panel", path)
		}
		if path == "/server/help" {
			features := strings.Index(body, `>Features</h2>`)
			install := strings.Index(body, `id="install"`)
			moreHelp := strings.Index(body, `More help`)
			if features < 0 || install <= features || moreHelp <= install || strings.Count(body, `data-install-action`) != 1 || !strings.Contains(body, `data-install-action hidden`) {
				t.Fatalf("Help PWA card order or install enhancement is invalid: %s", body)
			}
		}
	}
}

func TestValidateAdminGroupAndErrorMessages(t *testing.T) {
	valid := store.Group{Name: "comp.valid", Description: "A group", Visibility: "public", Posting: "open"}
	if err := validateAdminGroup(valid); err != nil {
		t.Fatalf("valid group rejected: %v", err)
	}
	for _, group := range []store.Group{
		{Name: "Invalid Name", Visibility: "public", Posting: "open"},
		{Name: "comp.invalid", Description: strings.Repeat("x", 501), Visibility: "public", Posting: "open"},
		{Name: "comp.invalid", Visibility: "unlisted", Posting: "open"},
		{Name: "comp.invalid", Visibility: "public", Posting: "custom"},
	} {
		if err := validateAdminGroup(group); err == nil {
			t.Errorf("invalid group accepted: %+v", group)
		}
	}
	if got := groupAdminError(nil); got != "Group operation failed." {
		t.Errorf("nil error message = %q", got)
	}
	if got := groupAdminError(errors.New("group settings are invalid")); !strings.Contains(got, "visibility") {
		t.Errorf("validation error message = %q", got)
	}
	if got := groupAdminError(errors.New("database is unavailable")); !strings.Contains(got, "try again") {
		t.Errorf("operation error message = %q", got)
	}
	if got := groupAdminError(store.ErrIneligibleGroupModerator); !strings.Contains(got, "active, verified users") {
		t.Errorf("moderator validation error message = %q", got)
	}
}

func TestFormatDigestSize(t *testing.T) {
	for _, test := range []struct {
		size int64
		want string
	}{
		{size: 0, want: ""},
		{size: -1, want: ""},
		{size: 1 << 40, want: "1TB"},
		{size: 2 << 30, want: "2GB"},
		{size: 3 << 20, want: "3MB"},
		{size: 4 << 10, want: "4KB"},
		{size: 1025, want: "1025"},
	} {
		if got := formatDigestSize(test.size); got != test.want {
			t.Errorf("formatDigestSize(%d) = %q; want %q", test.size, got, test.want)
		}
	}
}
