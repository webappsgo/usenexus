package graphql

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	graphlib "github.com/graphql-go/graphql"
	"github.com/webappsgo/usenexus/src/server/store"
)

func TestGraphQLRequestValidationAndReadOnlyExecution(t *testing.T) {
	database, err := store.Open(context.Background(), "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := database.CreateGroup(context.Background(), store.Group{Name: "comp.public", Visibility: "public", Posting: "open"}); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateGroup(context.Background(), store.Group{Name: "comp.private", Visibility: "private", Posting: "open"}); err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(database, false)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		method string
		url    string
		body   string
		status int
		want   string
		allow  string
	}{
		{name: "read only typename", method: http.MethodGet, url: "/?query=%7B__typename%7D", status: http.StatusOK, want: `"data":{"__typename":"Query"}`},
		{name: "public groups only", method: http.MethodPost, url: "/", body: `{"query":"{ groups { name } }"}`, status: http.StatusOK, want: `"name":"comp.public"`},
		{name: "operation ID field for group detail", method: http.MethodPost, url: "/", body: `{"query":"{ groupsByGroup(group: \"comp.public\") { name } }"}`, status: http.StatusOK, want: `"name":"comp.public"`},
		{name: "operation ID field for group articles", method: http.MethodPost, url: "/", body: `{"query":"{ groupsByGroupArticles(group: \"comp.public\") { messageId } }"}`, status: http.StatusOK, want: `"data":{"groupsByGroupArticles":[]}`},
		{name: "operation ID field for article detail", method: http.MethodPost, url: "/", body: `{"query":"{ articlesByMessageId(messageId: \"<missing@example.test>\") { messageId } }"}`, status: http.StatusOK, want: `"data":{"articlesByMessageId":null}`},
		{name: "legacy group alias is absent", method: http.MethodPost, url: "/", body: `{"query":"{ group(name: \"comp.public\") { name } }"}`, status: http.StatusOK, want: "Cannot query field"},
		{name: "legacy articles alias is absent", method: http.MethodPost, url: "/", body: `{"query":"{ articles(group: \"comp.public\") { messageId } }"}`, status: http.StatusOK, want: "Cannot query field"},
		{name: "legacy article alias is absent", method: http.MethodPost, url: "/", body: `{"query":"{ article(messageId: \"<missing@example.test>\") { messageId } }"}`, status: http.StatusOK, want: "Cannot query field"},
		{name: "missing query", method: http.MethodGet, url: "/", status: http.StatusBadRequest, want: "valid GraphQL query"},
		{name: "malformed variables", method: http.MethodGet, url: "/?query=%7B__typename%7D&variables=%5B1%5D", status: http.StatusBadRequest, want: "valid JSON object"},
		{name: "unknown method", method: http.MethodPut, url: "/", status: http.StatusMethodNotAllowed, allow: "GET, POST"},
		{name: "malformed request body", method: http.MethodPost, url: "/", body: "{", status: http.StatusBadRequest, want: "valid GraphQL request"},
		{name: "owner data is not in public schema", method: http.MethodPost, url: "/", body: `{"query":"{ subscriptions { id } }"}`, status: http.StatusOK, want: "Cannot query field"},
		{name: "moderation data is not in public schema", method: http.MethodPost, url: "/", body: `{"query":"{ moderationQueue { id } }"}`, status: http.StatusOK, want: "Cannot query field"},
		{name: "peer data is not in public schema", method: http.MethodPost, url: "/", body: `{"query":"{ peers { hostname } }"}`, status: http.StatusOK, want: "Cannot query field"},
		{name: "webhook data is not in public schema", method: http.MethodPost, url: "/", body: `{"query":"{ webhooks { id } }"}`, status: http.StatusOK, want: "Cannot query field"},
		{name: "webhook detail is not in public schema", method: http.MethodPost, url: "/", body: `{"query":"{ webhook { id } }"}`, status: http.StatusOK, want: "Cannot query field"},
		{name: "audit data is not in public schema", method: http.MethodPost, url: "/", body: `{"query":"{ auditLogs { id } }"}`, status: http.StatusOK, want: "Cannot query field"},
		{name: "server status is not in public schema", method: http.MethodPost, url: "/", body: `{"query":"{ serverStatus { status } }"}`, status: http.StatusOK, want: "Cannot query field"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(test.method, test.url, strings.NewReader(test.body))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.status || !strings.Contains(response.Body.String(), test.want) {
				t.Fatalf("response = %d %s, want %d containing %q", response.Code, response.Body.String(), test.status, test.want)
			}
			if test.allow != "" && response.Header().Get("Allow") != test.allow {
				t.Fatalf("Allow header = %q, want %q", response.Header().Get("Allow"), test.allow)
			}
			if test.status == http.StatusOK && response.Header().Get("Cache-Control") != "public, max-age=30" {
				t.Fatalf("GraphQL response Cache-Control = %q", response.Header().Get("Cache-Control"))
			}
		})
	}
	largeQuery := strings.Repeat("x", 8193)
	request := httptest.NewRequest(http.MethodGet, "/?query="+largeQuery, nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestURITooLong {
		t.Fatalf("oversized GET query returned %d", response.Code)
	}
	request = httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte(`{"query":"`+strings.Repeat("x", 16384)+`"}`)))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("oversized POST body returned %d", response.Code)
	}
	deepQuery := "{ " + strings.Repeat("groups { ", maxQueryDepth+1) + "name " + strings.Repeat("} ", maxQueryDepth+1) + "}"
	request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"query":`+`"`+deepQuery+`"}`))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "complexity limit") {
		t.Fatalf("overly deep GraphQL query returned %d: %s", response.Code, response.Body.String())
	}
}

func TestGraphQLUnavailableHandlerAndIdentityContext(t *testing.T) {
	handler := NewUnavailableHandler(context.Canceled)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/?query=%7B__typename%7D", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable handler returned %d", response.Code)
	}
	identity := Identity{AdminID: "admin-id", UserID: "user-id", Admin: true}
	ctx := WithIdentity(context.Background(), identity)
	if got := IdentityFromContext(ctx); got != identity {
		t.Fatalf("identity from context = %+v", got)
	}
	if got := IdentityFromContext(context.Background()); got != (Identity{}) {
		t.Fatalf("empty context identity = %+v", got)
	}
}

func TestGraphQLResolversEnforceScopesAndBoundPaging(t *testing.T) {
	ctx := context.Background()
	if _, err := resolveGroupSubscriptions(nil, ctx, "comp.test", nil, nil); err == nil {
		t.Fatal("anonymous subscription query was allowed")
	}
	if _, err := resolveGroupModeration(nil, ctx, "comp.test", nil); err == nil {
		t.Fatal("anonymous moderation query was allowed")
	}
	if _, err := resolvePeers(nil, ctx); err == nil {
		t.Fatal("anonymous peer query was allowed")
	}
	if _, err := resolveAdminWebhooks(AdminReaders{}, ctx, "", nil, nil); err == nil {
		t.Fatal("anonymous webhook query was allowed")
	}
	if _, err := resolveAdminAuditLogs(AdminReaders{}, ctx, map[string]interface{}{}); err == nil {
		t.Fatal("anonymous audit query was allowed")
	}
	if _, err := resolveAdminServerStatus(AdminReaders{}, ctx); err == nil {
		t.Fatal("anonymous status query was allowed")
	}
	adminContext := WithIdentity(ctx, Identity{Admin: true})
	if _, err := resolveAdminWebhooks(AdminReaders{}, adminContext, "", nil, nil); err == nil {
		t.Fatal("missing webhook reader was accepted")
	}
	if _, err := resolveAdminAuditLogs(AdminReaders{}, adminContext, map[string]interface{}{}); err == nil {
		t.Fatal("missing audit reader was accepted")
	}
	if _, err := resolveAdminServerStatus(AdminReaders{}, adminContext); err == nil {
		t.Fatal("missing status reader was accepted")
	}
	if graphQLPage(-10, 50, 1, 100) != 1 || graphQLPage(1000, 50, 1, 100) != 100 || graphQLPage("bad", 50, 1, 100) != 50 {
		t.Fatal("GraphQL page bounds or fallback were not applied")
	}
	if validGroupName(".bad") || validGroupName("bad.") || validGroupName("ab") || !validGroupName("comp.test") {
		t.Fatal("GraphQL group-name validation returned incorrect results")
	}
	article := store.Article{Date: time.Date(2025, time.January, 2, 3, 4, 5, 0, time.UTC)}
	date, err := resolveArticleDate(graphlib.ResolveParams{Source: article})
	if err != nil || date != "2025-01-02T03:04:05Z" {
		t.Fatalf("article date = %v, %v", date, err)
	}
	if _, err := resolveArticleDate(graphlib.ResolveParams{Source: "unexpected"}); err == nil {
		t.Fatal("article date accepted an invalid source")
	}
}

func TestGraphQLPublicResolversValidateInputsAndVisibility(t *testing.T) {
	ctx := context.Background()
	if group, err := resolvePublicGroup(nil, ctx, "ab"); err != nil || group != nil {
		t.Fatalf("invalid group result = %v, %v", group, err)
	}
	if _, err := resolvePublicArticles(nil, ctx, "ab"); err == nil {
		t.Fatal("invalid article group was accepted")
	}
	for _, messageID := range []string{"", strings.Repeat("x", 999)} {
		article, err := resolvePublicArticle(nil, ctx, messageID)
		if err != nil || article != nil {
			t.Fatalf("invalid message ID result = %v, %v", article, err)
		}
	}
	if _, err := resolvePublicUserSearch(nil, ctx, 42); err == nil {
		t.Fatal("non-string user search was accepted")
	}
	if profile, err := resolvePublicUserProfile(nil, ctx, 42); err == nil || profile != nil {
		t.Fatalf("non-string user profile lookup = %v, %v", profile, err)
	}
	if organization, err := resolvePublicOrganization(nil, ctx, ".invalid"); err != nil || organization != nil {
		t.Fatalf("invalid organization slug result = %v, %v", organization, err)
	}
	if visible, err := canReadGroup(nil, ctx, store.Group{Visibility: "public"}); !visible || err != nil {
		t.Fatalf("public group visibility = %v, %v", visible, err)
	}
	if visible, err := canReadGroup(nil, ctx, store.Group{Visibility: "private"}); visible || err != nil {
		t.Fatalf("anonymous private group visibility = %v, %v", visible, err)
	}
	if visible, err := canReadGroup(nil, WithIdentity(ctx, Identity{Admin: true}), store.Group{Visibility: "private"}); !visible || err != nil {
		t.Fatalf("administrator private group visibility = %v, %v", visible, err)
	}
	createdAt := time.Date(2025, time.March, 4, 5, 6, 7, 0, time.UTC)
	organizationDate, err := resolveOrganizationCreatedAt(graphlib.ResolveParams{Source: store.Organization{CreatedAt: createdAt}})
	if err != nil || organizationDate != "2025-03-04T05:06:07Z" {
		t.Fatalf("organization date = %v, %v", organizationDate, err)
	}
	if _, err := resolveOrganizationCreatedAt(graphlib.ResolveParams{Source: "bad"}); err == nil {
		t.Fatal("organization date accepted an invalid source")
	}
	userDate, err := resolveUserCreatedAt(graphlib.ResolveParams{Source: store.PublicUserProfile{CreatedAt: createdAt}})
	if err != nil || userDate != "2025-03-04T05:06:07Z" {
		t.Fatalf("user date = %v, %v", userDate, err)
	}
	if _, err := resolveUserCreatedAt(graphlib.ResolveParams{Source: "bad"}); err == nil {
		t.Fatal("user date accepted an invalid source")
	}
	profiles := subscriptionProfiles([]store.Subscription{{ID: "sub", CreatedAt: createdAt}})
	if len(profiles) != 1 || profiles[0]["createdAt"] != createdAt.Format(time.RFC3339) {
		t.Fatalf("subscription profiles = %#v", profiles)
	}
}

func TestGraphQLPublicAndModerationResolversReadVisibleRecords(t *testing.T) {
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
		{Name: "comp.public", Visibility: "public", Posting: "open"},
		{Name: "comp.private", Visibility: "private", Posting: "open"},
	} {
		if err := database.CreateGroup(ctx, group); err != nil {
			t.Fatal(err)
		}
	}
	groups, err := resolvePublicGroups(database, ctx)
	if err != nil || len(groups) != 1 || groups[0].Name != "comp.public" {
		t.Fatalf("public groups=%#v error=%v", groups, err)
	}
	group, err := resolvePublicGroup(database, ctx, "comp.public")
	if err != nil || group.(store.Group).Name != "comp.public" {
		t.Fatalf("public group=%#v error=%v", group, err)
	}
	articles, err := resolvePublicArticles(database, ctx, "comp.public")
	if err != nil || len(articles) != 0 {
		t.Fatalf("empty public article list=%#v error=%v", articles, err)
	}
	articles, err = resolvePublicArticles(database, ctx, "comp.private")
	if err != nil || len(articles) != 0 {
		t.Fatalf("anonymous private article list=%#v error=%v", articles, err)
	}
	if article, err := resolvePublicArticle(database, ctx, "<missing@example.test>"); err != nil || article != nil {
		t.Fatalf("anonymous missing article=%#v error=%v", article, err)
	}

	if err := database.CreateUser(ctx, store.User{Username: "graphql-reader", Email: "graphql-reader@example.test", PasswordHash: "hash", Verified: true}); err != nil {
		t.Fatal(err)
	}
	user, err := database.UserByUsername(ctx, "graphql-reader")
	if err != nil {
		t.Fatal(err)
	}
	profile, err := resolvePublicUserProfile(database, ctx, user.Username)
	if err != nil || profile.(store.PublicUserProfile).Username != user.Username {
		t.Fatalf("public profile=%#v error=%v", profile, err)
	}
	profiles, err := resolvePublicUserSearch(database, ctx, "graphql")
	if err != nil || len(profiles) != 1 || profiles[0].Username != user.Username {
		t.Fatalf("public user search=%#v error=%v", profiles, err)
	}

	publicOrg, err := database.CreateOrganization(ctx, store.Organization{Slug: "public-org", Name: "Public", Visibility: "public"}, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateOrganization(ctx, store.Organization{Slug: "private-org", Name: "Private", Visibility: "private"}, user.ID); err != nil {
		t.Fatal(err)
	}
	organizations, err := resolvePublicOrganizations(database, ctx)
	if err != nil || len(organizations) != 1 || organizations[0].ID != publicOrg.ID {
		t.Fatalf("public organizations=%#v error=%v", organizations, err)
	}
	organization, err := resolvePublicOrganization(database, ctx, "public-org")
	if err != nil || organization.(store.Organization).ID != publicOrg.ID {
		t.Fatalf("public organization=%#v error=%v", organization, err)
	}
	if organization, err := resolvePublicOrganization(database, ctx, "private-org"); err != nil || organization != nil {
		t.Fatalf("private organization=%#v error=%v", organization, err)
	}

	publicGroup, err := database.GroupByName(ctx, "comp.public")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SetGroupModerator(ctx, publicGroup.ID, user.ID, user.ID, true); err != nil {
		t.Fatal(err)
	}
	moderation, err := resolveGroupModeration(database, WithIdentity(ctx, Identity{User: true, UserID: user.ID}), "comp.public", 25)
	if err != nil || len(moderation) != 0 {
		t.Fatalf("empty moderation list=%#v error=%v", moderation, err)
	}
	subscription, err := database.CreatePendingSubscription(ctx, user.ID, publicGroup.ID, "realtime", "[]", "graphql-confirm", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ConfirmSubscription(ctx, "graphql-confirm", time.Now()); err != nil {
		t.Fatal(err)
	}
	userSubscriptions, err := resolveGroupSubscriptions(database, WithIdentity(ctx, Identity{User: true, UserID: user.ID}), "comp.public", 10, 0)
	if err != nil || len(userSubscriptions) != 1 || userSubscriptions[0]["id"] != subscription.ID {
		t.Fatalf("user subscriptions=%#v error=%v", userSubscriptions, err)
	}
	adminSubscriptions, err := resolveGroupSubscriptions(database, WithIdentity(ctx, Identity{Admin: true}), "comp.public", 10, 0)
	if err != nil || len(adminSubscriptions) != 1 {
		t.Fatalf("admin subscriptions=%#v error=%v", adminSubscriptions, err)
	}
	peers, err := resolvePeers(database, WithIdentity(ctx, Identity{Admin: true}))
	if err != nil || len(peers) != 0 {
		t.Fatalf("admin peers=%#v error=%v", peers, err)
	}
}

func TestGraphQLAdministrativeReadersReceiveSanitizedArguments(t *testing.T) {
	ctx := WithIdentity(context.Background(), Identity{Admin: true})
	readers := AdminReaders{
		Webhooks: func(_ context.Context, id string, limit, offset int) (map[string]interface{}, error) {
			return map[string]interface{}{"id": id, "items": []map[string]interface{}{{"id": "webhook"}}, "limit": limit, "offset": offset}, nil
		},
		AuditLogs: func(_ context.Context, args map[string]interface{}) ([]map[string]interface{}, error) {
			return []map[string]interface{}{{"limit": args["limit"], "offset": args["offset"]}}, nil
		},
		ServerState: func(context.Context) (map[string]interface{}, error) {
			return map[string]interface{}{"status": "healthy"}, nil
		},
	}
	webhooks, err := resolveAdminWebhooks(readers, ctx, "", 500, -1)
	if err != nil || webhooks.([]map[string]interface{})[0]["id"] != "webhook" {
		t.Fatalf("webhooks = %#v, %v", webhooks, err)
	}
	if _, err := resolveAdminWebhook(readers, ctx, "  ", 10); err == nil {
		t.Fatal("empty webhook ID was accepted")
	}
	if _, err := resolveAdminWebhook(readers, ctx, "webhook-id", 10); err != nil {
		t.Fatal(err)
	}
	args := map[string]interface{}{"limit": 500, "offset": -1}
	if _, err := resolveAdminAuditLogs(readers, ctx, args); err != nil || args["limit"] != 100 || args["offset"] != 0 {
		t.Fatalf("audit arguments = %#v, %v", args, err)
	}
	if _, err := resolveAdminServerStatus(readers, ctx); err != nil {
		t.Fatal(err)
	}
}

func TestGraphQLAdministrativeReaderErrorsAreReturned(t *testing.T) {
	ctx := WithIdentity(context.Background(), Identity{Admin: true})
	readerErr := errors.New("reader failed")
	webhookReaders := AdminReaders{Webhooks: func(context.Context, string, int, int) (map[string]interface{}, error) {
		return nil, readerErr
	}}
	if _, err := resolveAdminWebhooks(webhookReaders, ctx, "webhook", nil, nil); !errors.Is(err, readerErr) {
		t.Fatalf("webhook reader error = %v", err)
	}
	invalidList := AdminReaders{Webhooks: func(context.Context, string, int, int) (map[string]interface{}, error) {
		return map[string]interface{}{}, nil
	}}
	if _, err := resolveAdminWebhooks(invalidList, ctx, "", nil, nil); err == nil {
		t.Fatal("invalid webhook list result was accepted")
	}
	auditReaders := AdminReaders{AuditLogs: func(context.Context, map[string]interface{}) ([]map[string]interface{}, error) {
		return nil, readerErr
	}}
	if _, err := resolveAdminAuditLogs(auditReaders, ctx, map[string]interface{}{}); !errors.Is(err, readerErr) {
		t.Fatalf("audit reader error = %v", err)
	}
	statusReaders := AdminReaders{ServerState: func(context.Context) (map[string]interface{}, error) {
		return nil, readerErr
	}}
	if _, err := resolveAdminServerStatus(statusReaders, ctx); !errors.Is(err, readerErr) {
		t.Fatalf("status reader error = %v", err)
	}
}
