package graphql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	graphlib "github.com/graphql-go/graphql"
	"github.com/webappsgo/usenexus/src/server/store"
)

func resolvePublicGroups(database *store.Store, ctx context.Context) ([]store.Group, error) {
	groups, err := database.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	public := make([]store.Group, 0, len(groups))
	for _, group := range groups {
		visible, err := canReadGroup(database, ctx, group)
		if err != nil {
			return nil, err
		}
		if visible {
			public = append(public, group)
		}
	}
	return public, nil
}

func resolvePublicGroup(database *store.Store, ctx context.Context, value interface{}) (interface{}, error) {
	name, _ := value.(string)
	if !validGroupName(name) {
		return nil, nil
	}
	group, err := database.GroupByName(ctx, name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	visible, err := canReadGroup(database, ctx, group)
	if err != nil {
		return nil, err
	}
	if !visible {
		return nil, nil
	}
	return group, nil
}

func resolvePublicArticles(database *store.Store, ctx context.Context, value interface{}) ([]store.Article, error) {
	group, _ := value.(string)
	if !validGroupName(group) {
		return nil, fmt.Errorf("invalid group name")
	}
	groupRecord, err := database.GroupByName(ctx, group)
	if errors.Is(err, sql.ErrNoRows) {
		return []store.Article{}, nil
	}
	if err != nil {
		return nil, err
	}
	visible, err := canReadGroup(database, ctx, groupRecord)
	if err != nil {
		return nil, err
	}
	if !visible {
		return []store.Article{}, nil
	}
	if groupRecord.Visibility == "public" {
		return database.ListArticles(ctx, group, 50)
	}
	return database.ListVisibleGroupArticles(ctx, group, 50)
}

func resolvePublicArticle(database *store.Store, ctx context.Context, value interface{}) (interface{}, error) {
	messageID, _ := value.(string)
	if strings.TrimSpace(messageID) == "" || len(messageID) > 998 {
		return nil, nil
	}
	article, err := database.ArticleByMessageID(ctx, messageID)
	if errors.Is(err, sql.ErrNoRows) {
		identity := IdentityFromContext(ctx)
		if !identity.Admin && !identity.User {
			return nil, nil
		}
		visibleArticle, _, visibleErr := database.VisibleArticle(ctx, messageID)
		if errors.Is(visibleErr, sql.ErrNoRows) {
			return nil, nil
		}
		if visibleErr != nil {
			return nil, visibleErr
		}
		group, groupErr := database.GroupByName(ctx, visibleArticle.Group)
		if groupErr != nil {
			return nil, groupErr
		}
		allowed, accessErr := canReadGroup(database, ctx, group)
		if accessErr != nil || !allowed {
			return nil, accessErr
		}
		return visibleArticle, nil
	}
	if err != nil {
		return nil, err
	}
	return article, nil
}

func canReadGroup(database *store.Store, ctx context.Context, group store.Group) (bool, error) {
	if group.Visibility == "public" {
		return true, nil
	}
	identity := IdentityFromContext(ctx)
	if identity.Admin {
		return true, nil
	}
	if !identity.User {
		return false, nil
	}
	moderator, err := database.IsGroupModerator(ctx, identity.UserID, group.ID)
	if err != nil || moderator {
		return moderator, err
	}
	_, err = database.SubscriptionByUserGroup(ctx, identity.UserID, group.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func resolvePublicOrganizations(database *store.Store, ctx context.Context) ([]store.Organization, error) {
	organizations, err := database.ListOrganizations(ctx, "", false)
	if err != nil {
		return nil, err
	}
	public := make([]store.Organization, 0, len(organizations))
	for _, organization := range organizations {
		if organization.Visibility == "public" {
			public = append(public, organization)
		}
	}
	return public, nil
}

func resolvePublicOrganization(database *store.Store, ctx context.Context, value interface{}) (interface{}, error) {
	slug, _ := value.(string)
	if !validGroupName(slug) {
		return nil, nil
	}
	organization, err := database.OrganizationBySlug(ctx, slug, "", false)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if organization.Visibility != "public" {
		return nil, nil
	}
	return organization, nil
}

func resolvePublicUserSearch(database *store.Store, ctx context.Context, value interface{}) ([]store.PublicUserProfile, error) {
	query, ok := value.(string)
	if !ok {
		return nil, fmt.Errorf("user search query has unexpected type %T", value)
	}
	return database.SearchPublicUsers(ctx, query, 50)
}

func resolvePublicUserProfile(database *store.Store, ctx context.Context, value interface{}) (interface{}, error) {
	username, ok := value.(string)
	if !ok {
		return nil, fmt.Errorf("username has unexpected type %T", value)
	}
	profile, err := database.PublicUserProfileByUsername(ctx, username)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return profile, nil
}

func resolveGroupSubscriptions(database *store.Store, ctx context.Context, groupValue, limitValue, offsetValue interface{}) ([]map[string]interface{}, error) {
	groupName, ok := groupValue.(string)
	if !ok || !validGroupName(groupName) {
		return nil, fmt.Errorf("invalid group name")
	}
	identity := IdentityFromContext(ctx)
	if !identity.Admin && !identity.User {
		return nil, fmt.Errorf("authentication is required")
	}
	group, err := database.GroupByName(ctx, groupName)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	moderator := identity.Admin
	if identity.User && !moderator {
		moderator, err = database.IsGroupModerator(ctx, identity.UserID, group.ID)
		if err != nil {
			return nil, err
		}
	}
	if moderator {
		limit, offset := graphQLPage(limitValue, 50, 1, 100), graphQLPage(offsetValue, 0, 0, 1000000)
		subscriptions, err := database.ListGroupSubscriptions(ctx, group.ID, limit, offset)
		if err != nil {
			return nil, err
		}
		return subscriptionProfiles(subscriptions), nil
	}
	if group.Visibility != "public" {
		if !identity.User {
			return nil, nil
		}
		if _, err := database.SubscriptionByUserGroup(ctx, identity.UserID, group.ID); errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
	}
	subscription, err := database.SubscriptionByUserGroup(ctx, identity.UserID, group.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return []map[string]interface{}{}, nil
	}
	if err != nil {
		return nil, err
	}
	return subscriptionProfiles([]store.Subscription{subscription}), nil
}

func subscriptionProfiles(subscriptions []store.Subscription) []map[string]interface{} {
	profiles := make([]map[string]interface{}, 0, len(subscriptions))
	for _, subscription := range subscriptions {
		profiles = append(profiles, map[string]interface{}{"id": subscription.ID, "userId": subscription.UserID, "groupId": subscription.GroupID, "groupName": subscription.GroupName, "deliveryMode": subscription.DeliveryMode, "confirmed": subscription.Confirmed, "createdAt": subscription.CreatedAt.Format(time.RFC3339)})
	}
	return profiles
}

func resolveGroupModeration(database *store.Store, ctx context.Context, groupValue, limitValue interface{}) ([]map[string]interface{}, error) {
	groupName, ok := groupValue.(string)
	if !ok || !validGroupName(groupName) {
		return nil, fmt.Errorf("invalid group name")
	}
	identity := IdentityFromContext(ctx)
	if !identity.Admin && !identity.User {
		return nil, fmt.Errorf("authentication is required")
	}
	group, err := database.GroupByName(ctx, groupName)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !identity.Admin {
		allowed, err := database.IsGroupModerator(ctx, identity.UserID, group.ID)
		if err != nil {
			return nil, err
		}
		if !allowed {
			return nil, fmt.Errorf("group moderator permission is required")
		}
	}
	items, err := database.ListPendingModeration(ctx, group.Name, graphQLPage(limitValue, 50, 1, 100))
	if err != nil {
		return nil, err
	}
	profiles := make([]map[string]interface{}, 0, len(items))
	for _, item := range items {
		profiles = append(profiles, map[string]interface{}{"id": item.ID, "group": item.GroupName, "messageId": item.MessageID, "subject": item.Subject, "sender": item.Sender, "reason": item.Reason, "createdAt": item.CreatedAt.Format(time.RFC3339)})
	}
	return profiles, nil
}

func resolvePeers(database *store.Store, ctx context.Context) ([]map[string]interface{}, error) {
	if !IdentityFromContext(ctx).Admin {
		return nil, fmt.Errorf("server administrator access is required")
	}
	peers, err := database.ListPeers(ctx)
	if err != nil {
		return nil, err
	}
	profiles := make([]map[string]interface{}, 0, len(peers))
	for _, peer := range peers {
		profiles = append(profiles, map[string]interface{}{"id": peer.ID, "hostname": peer.Hostname, "port": peer.Port, "tls": peer.TLS, "direction": peer.Direction, "authUser": peer.AuthUser, "hasCredentials": peer.HasCredentials, "wildmat": peer.Wildmat, "enabled": peer.Enabled, "createdAt": peer.CreatedAt.Format(time.RFC3339)})
	}
	return profiles, nil
}

func resolveAdminWebhooks(readers AdminReaders, ctx context.Context, id string, limitValue, offsetValue interface{}) (interface{}, error) {
	if !IdentityFromContext(ctx).Admin {
		return nil, fmt.Errorf("server administrator access is required")
	}
	if readers.Webhooks == nil {
		return nil, fmt.Errorf("webhook reader is unavailable")
	}
	data, err := readers.Webhooks(ctx, id, graphQLPage(limitValue, 50, 1, 100), graphQLPage(offsetValue, 0, 0, 1000000))
	if err != nil {
		return nil, err
	}
	if id != "" {
		return data, nil
	}
	if items, ok := data["items"].([]map[string]interface{}); ok {
		return items, nil
	}
	return nil, fmt.Errorf("webhook reader returned an invalid list")
}

func resolveAdminWebhook(readers AdminReaders, ctx context.Context, value, limitValue interface{}) (interface{}, error) {
	id, ok := value.(string)
	if !ok || strings.TrimSpace(id) == "" {
		return nil, fmt.Errorf("webhook ID is required")
	}
	return resolveAdminWebhooks(readers, ctx, id, limitValue, nil)
}

func resolveAdminAuditLogs(readers AdminReaders, ctx context.Context, args map[string]interface{}) (interface{}, error) {
	if !IdentityFromContext(ctx).Admin {
		return nil, fmt.Errorf("server administrator access is required")
	}
	if readers.AuditLogs == nil {
		return nil, fmt.Errorf("audit log reader is unavailable")
	}
	args["limit"] = graphQLPage(args["limit"], 50, 1, 100)
	args["offset"] = graphQLPage(args["offset"], 0, 0, 1000000)
	return readers.AuditLogs(ctx, args)
}

func resolveAdminServerStatus(readers AdminReaders, ctx context.Context) (interface{}, error) {
	if !IdentityFromContext(ctx).Admin {
		return nil, fmt.Errorf("server administrator access is required")
	}
	if readers.ServerState == nil {
		return nil, fmt.Errorf("server status reader is unavailable")
	}
	return readers.ServerState(ctx)
}

func graphQLPage(value interface{}, fallback, minimum, maximum int) int {
	parsed, ok := value.(int)
	if !ok {
		return fallback
	}
	if parsed < minimum {
		return minimum
	}
	if parsed > maximum {
		return maximum
	}
	return parsed
}

func resolveOrganizationCreatedAt(p graphlib.ResolveParams) (interface{}, error) {
	organization, ok := p.Source.(store.Organization)
	if !ok {
		return nil, fmt.Errorf("organization source has unexpected type %T", p.Source)
	}
	return organization.CreatedAt.Format(time.RFC3339), nil
}

func resolveUserCreatedAt(p graphlib.ResolveParams) (interface{}, error) {
	profile, ok := p.Source.(store.PublicUserProfile)
	if !ok {
		return nil, fmt.Errorf("user profile source has unexpected type %T", p.Source)
	}
	return profile.CreatedAt.Format(time.RFC3339), nil
}

func resolveArticleDate(p graphlib.ResolveParams) (interface{}, error) {
	article, ok := p.Source.(store.Article)
	if !ok {
		return nil, fmt.Errorf("article source has unexpected type %T", p.Source)
	}
	return article.Date.Format(time.RFC3339), nil
}

func validGroupName(value string) bool {
	return len(value) >= 3 && len(value) <= 200 && !strings.HasPrefix(value, ".") && !strings.HasSuffix(value, ".")
}
