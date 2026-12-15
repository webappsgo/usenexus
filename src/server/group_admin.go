package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"mime"
	"net/http"
	"net/mail"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/usenexus/src/audit"
	"github.com/webappsgo/usenexus/src/common/i18n"
	"github.com/webappsgo/usenexus/src/config"
	"github.com/webappsgo/usenexus/src/server/service"
	"github.com/webappsgo/usenexus/src/server/store"
)

type groupAdminPageData struct {
	AdminPath   string
	Username    string
	CSRF        string
	GuestCSRF   string
	Theme       string
	Lang        string
	Dir         string
	NextTheme   string
	ThemeIcon   string
	Groups      []store.Group
	DigestSizes map[string]string
	Moderators  map[string][]store.GroupModerator
	Error       string
	Status      string
	Health      string
	HealthCSS   string
	Version     string
}

func (a *App) adminGroupsPage(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		http.Redirect(w, r, "/server/auth/login?admin=1", http.StatusSeeOther)
		return
	}
	data := groupAdminPageData{
		AdminPath: a.configSnapshot().Server.AdminPath,
		Username:  admin.Username,
		Theme:     a.adminPreferenceTheme(r),
		Lang:      requestLanguage(r),
		Dir:       i18n.Direction(requestLanguage(r)),
		NextTheme: nextPreferenceTheme(a.adminPreferenceTheme(r)),
		ThemeIcon: themeIcon(a.adminPreferenceTheme(r)),
		GuestCSRF: ensurePreferenceCSRF(w, r),
		Error:     r.URL.Query().Get("error"),
		Status:    r.URL.Query().Get("status"),
		Health:    a.buildHealthResponse().Status,
		Version:   nonempty(a.version, "devel"),
	}
	data.HealthCSS = map[string]string{"healthy": "ok", "degraded": "warning", "unhealthy": "error"}[data.Health]
	if cookie, err := r.Cookie("usenexus_csrf"); err == nil && service.CSRFMatches(cookie.Value, session.CSRFHash) {
		data.CSRF = cookie.Value
	}
	if r.Method == http.MethodPost {
		if parseLimitedForm(w, r, 65536) != nil || !a.validSessionCSRF(r, session) {
			http.Error(w, "The form expired or could not be read.", http.StatusForbidden)
			return
		}
		if err := a.applyGroupPageAction(r.Context(), r, admin); err != nil {
			http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/groups?error="+url.QueryEscape(groupAdminError(err)), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/server/"+a.configSnapshot().Server.AdminPath+"/groups?status=Group+settings+saved", http.StatusSeeOther)
		return
	}
	groups, err := a.Store.ListGroups(r.Context())
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	data.Groups = groups
	data.DigestSizes = make(map[string]string, len(groups))
	data.Moderators = make(map[string][]store.GroupModerator, len(groups))
	for _, group := range groups {
		data.DigestSizes[group.ID] = formatDigestSize(group.Digest.SizeThreshold)
		moderators, err := a.Store.ListGroupModerators(r.Context(), group.ID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		data.Moderators[group.ID] = moderators
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := groupAdminTemplate.Execute(w, data); err != nil {
		a.Logger.Error("render group administration page", "request_id", RequestIDFromContext(r.Context()), "error", err)
	}
}

func (a *App) applyGroupPageAction(ctx context.Context, r *http.Request, admin store.Admin) error {
	name := strings.ToLower(strings.TrimSpace(r.FormValue("name")))
	description := strings.TrimSpace(r.FormValue("description"))
	visibility := r.FormValue("visibility")
	posting := r.FormValue("posting_policy")
	membershipModerated := r.FormValue("membership_moderated") == "on"
	nonMemberPolicy := r.FormValue("non_member_policy")
	if nonMemberPolicy == "" {
		nonMemberPolicy = "hold"
	}
	defaultDeliveryMode := strings.TrimSpace(r.FormValue("default_delivery_mode"))
	peering := r.FormValue("peering_enabled") == "on"
	senderRules := store.Group{
		HoldSenders:    senderPatternValues(r.FormValue("hold_senders")),
		AcceptSenders:  senderPatternValues(r.FormValue("accept_senders")),
		RejectSenders:  senderPatternValues(r.FormValue("reject_senders")),
		DiscardSenders: senderPatternValues(r.FormValue("discard_senders")),
	}
	switch r.FormValue("action") {
	case "moderator":
		groupName := strings.ToLower(strings.TrimSpace(r.FormValue("previous_name")))
		group, err := a.Store.GroupByName(ctx, groupName)
		if err != nil {
			return err
		}
		userName := strings.TrimSpace(r.FormValue("username"))
		if userName == "" || (r.FormValue("moderator_action") != "grant" && r.FormValue("moderator_action") != "revoke") {
			return errors.New("moderator settings are invalid")
		}
		user, err := a.Store.UserByUsername(ctx, userName)
		if err != nil {
			return err
		}
		enabled := r.FormValue("moderator_action") == "grant"
		if err := a.Store.SetGroupModerator(ctx, group.ID, user.ID, admin.ID, enabled); err != nil {
			return err
		}
		event := "group.moderator.revoked"
		if enabled {
			event = "group.moderator.granted"
		}
		a.recordGroupModeratorAudit(r, admin, event, group.Name, user.ID)
	case "digest_settings":
		groupName := strings.ToLower(strings.TrimSpace(r.FormValue("previous_name")))
		group, err := a.Store.GroupByName(ctx, groupName)
		if err != nil {
			return err
		}
		count, err := strconv.Atoi(strings.TrimSpace(r.FormValue("count_threshold")))
		if err != nil || count < 0 || count > 10000 {
			return errors.New("digest article-count threshold is invalid")
		}
		sizeText := strings.TrimSpace(r.FormValue("size_threshold"))
		var size int64
		if sizeText != "" {
			size, err = config.ParseByteSize(sizeText)
			if err != nil {
				return errors.New("digest size threshold must be a positive byte size such as 1MB")
			}
		}
		settings := store.DigestSettings{Window: r.FormValue("digest_window"), CountThreshold: count, SizeThreshold: size}
		if err := a.Store.SaveGroupDigestSettings(ctx, group.ID, settings); err != nil {
			return err
		}
		a.recordGroupAdminAudit(r, admin, "group.digest_settings.updated", group.Name)
	case "create":
		if defaultDeliveryMode == "" {
			defaultDeliveryMode = "realtime"
		}
		group := store.Group{Name: name, Description: description, Visibility: visibility, Posting: posting, MembershipModerated: membershipModerated, NonMemberPolicy: nonMemberPolicy, DefaultDeliveryMode: defaultDeliveryMode, Peering: peering, EmergencyModeration: r.FormValue("emergency_moderation") == "on", NotifyRejections: r.FormValue("notify_rejections") == "on", NotifyRejectionsSet: true, HoldSenders: senderRules.HoldSenders, AcceptSenders: senderRules.AcceptSenders, RejectSenders: senderRules.RejectSenders, DiscardSenders: senderRules.DiscardSenders}
		if err := parseGroupMailingSettings(r, &group); err != nil {
			return err
		}
		if err := store.NormalizeGroupSenderRules(&group); err != nil {
			return err
		}
		if err := validateAdminGroup(group); err != nil {
			return err
		}
		if err := a.Store.CreateGroup(ctx, group); err != nil {
			return err
		}
		a.recordGroupAdminAudit(r, admin, "group.created", name)
	case "update":
		previousName := strings.ToLower(strings.TrimSpace(r.FormValue("previous_name")))
		group, err := a.Store.GroupByName(ctx, previousName)
		if err != nil {
			return err
		}
		group.Name, group.Description, group.Visibility, group.Posting, group.MembershipModerated, group.NonMemberPolicy, group.Peering = name, description, visibility, posting, membershipModerated, nonMemberPolicy, peering
		if err := parseGroupMailingSettings(r, &group); err != nil {
			return err
		}
		group.EmergencyModeration = r.FormValue("emergency_moderation") == "on"
		group.NotifyRejections = r.FormValue("notify_rejections") == "on"
		group.NotifyRejectionsSet = true
		group.HoldSenders, group.AcceptSenders = senderRules.HoldSenders, senderRules.AcceptSenders
		group.RejectSenders, group.DiscardSenders = senderRules.RejectSenders, senderRules.DiscardSenders
		if err := store.NormalizeGroupSenderRules(&group); err != nil {
			return err
		}
		if defaultDeliveryMode != "" {
			group.DefaultDeliveryMode = defaultDeliveryMode
		}
		if err := validateAdminGroup(group); err != nil {
			return err
		}
		if err := a.Store.UpdateGroup(ctx, group); err != nil {
			return err
		}
		a.recordGroupAdminAudit(r, admin, "group.updated", name)
	case "delete":
		previousName := strings.ToLower(strings.TrimSpace(r.FormValue("previous_name")))
		if !validGroupName(previousName) {
			return errors.New("group name is invalid")
		}
		if err := a.Store.DeleteGroup(ctx, previousName); err != nil {
			return err
		}
		a.recordGroupAdminAudit(r, admin, "group.deleted", previousName)
	default:
		return errors.New("choose a group action")
	}
	return nil
}

func (a *App) adminGroupModeratorsAPI(w http.ResponseWriter, r *http.Request) {
	session, admin, ok := a.currentAdmin(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Administrator authentication is required.")
		return
	}
	group, err := a.Store.GroupByName(r.Context(), strings.ToLower(strings.TrimSpace(chi.URLParam(r, "group"))))
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "Group not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	if r.Method == http.MethodGet {
		moderators, err := a.Store.ListGroupModerators(r.Context(), group.ID)
		if err != nil {
			a.internalError(w, r, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": moderators})
		return
	}
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Use GET or POST for group moderators.")
		return
	}
	if !a.validSessionCSRF(r, session) {
		writeAPIError(w, http.StatusForbidden, "FORBIDDEN", "Request verification failed.")
		return
	}
	var request struct {
		Username string `json:"username"`
		Action   string `json:"action"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || strings.TrimSpace(request.Username) == "" || (request.Action != "grant" && request.Action != "revoke") {
		writeAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", "A user name and grant or revoke action are required.")
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, "VALIDATION_FAILED", "A user name and grant or revoke action are required.")
		return
	}
	user, err := a.Store.UserByUsername(r.Context(), strings.TrimSpace(request.Username))
	if errors.Is(err, sql.ErrNoRows) {
		writeAPIError(w, http.StatusNotFound, "NOT_FOUND", "User not found.")
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	enabled := request.Action == "grant"
	if err := a.Store.SetGroupModerator(r.Context(), group.ID, user.ID, admin.ID, enabled); err != nil {
		if errors.Is(err, store.ErrIneligibleGroupModerator) {
			writeAPIError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Only active verified users can moderate a group.")
			return
		}
		a.internalError(w, r, err)
		return
	}
	event := "group.moderator.revoked"
	if enabled {
		event = "group.moderator.granted"
	}
	a.recordGroupModeratorAudit(r, admin, event, group.Name, user.ID)
	moderators, err := a.Store.ListGroupModerators(r.Context(), group.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": moderators})
}

func formatDigestSize(size int64) string {
	if size <= 0 {
		return ""
	}
	for _, unit := range []struct {
		label string
		value int64
	}{{"TB", 1 << 40}, {"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10}} {
		if size%unit.value == 0 {
			return fmt.Sprintf("%d%s", size/unit.value, unit.label)
		}
	}
	return strconv.FormatInt(size, 10)
}

func validateAdminGroup(group store.Group) error {
	if !validGroupName(group.Name) || len(group.Description) > 500 ||
		(group.Visibility != "public" && group.Visibility != "private") ||
		(group.MembershipModerated && group.Visibility != "public") ||
		(group.Posting != "open" && group.Posting != "subscribers_only" && group.Posting != "moderated") ||
		(group.NonMemberPolicy != "" && !store.ValidNonMemberPolicy(group.NonMemberPolicy)) ||
		!validGroupMailingSettings(group) ||
		(group.DefaultDeliveryMode != "" && group.DefaultDeliveryMode != "realtime" && group.DefaultDeliveryMode != "digest" && group.DefaultDeliveryMode != "nomail" && group.DefaultDeliveryMode != "announcement") {
		return errors.New("group settings are invalid")
	}
	return nil
}

func parseGroupMailingSettings(r *http.Request, group *store.Group) error {
	group.Moderated = r.FormValue("moderated") == "on"
	group.AnnouncementOnly = r.FormValue("announcement_only") == "on"
	group.ReplyTo = strings.TrimSpace(r.FormValue("reply_to"))
	group.RetentionDays = 0
	if value := strings.TrimSpace(r.FormValue("retention_days")); value != "" {
		days, err := strconv.Atoi(value)
		if err != nil || days < 0 || days > 36500 {
			return errors.New("group retention must be between 0 and 36500 days")
		}
		group.RetentionDays = days
	}
	group.MaxMessageBytes = 0
	if value := strings.TrimSpace(r.FormValue("max_message_bytes")); value != "" {
		size, err := config.ParseByteSize(value)
		if err != nil || size < 0 || size > 1<<40 {
			return errors.New("group message limit must be a byte size such as 1MB")
		}
		group.MaxMessageBytes = size
	}
	group.AllowedMIMETypes = nil
	for _, value := range strings.FieldsFunc(r.FormValue("allowed_mime_types"), func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
		value = strings.ToLower(strings.TrimSpace(value))
		if value != "" {
			if !validGroupMIMEType(value) {
				return errors.New("allowed MIME types must use type/subtype syntax")
			}
			group.AllowedMIMETypes = append(group.AllowedMIMETypes, value)
		}
	}
	group.HeaderPrefix = r.FormValue("header_prefix")
	group.FooterText = r.FormValue("footer_text")
	group.WelcomeTemplate = optionalGroupTemplate(r.FormValue("welcome_template"))
	group.GoodbyeTemplate = optionalGroupTemplate(r.FormValue("goodbye_template"))
	group.AutoresponseTemplate = optionalGroupTemplate(r.FormValue("autoresponse_template"))
	return nil
}

func validGroupMailingSettings(group store.Group) bool {
	if group.RetentionDays < 0 || group.RetentionDays > 36500 || group.MaxMessageBytes < 0 || group.MaxMessageBytes > 1<<40 || len(group.ReplyTo) > 320 || strings.ContainsAny(group.ReplyTo, "\r\n\x00") || len(group.HeaderPrefix) > 8192 || len(group.FooterText) > 8192 {
		return false
	}
	if group.ReplyTo != "" && group.ReplyTo != "list" && group.ReplyTo != "original" {
		if _, err := mail.ParseAddress(group.ReplyTo); err != nil {
			return false
		}
	}
	for _, value := range []*string{group.WelcomeTemplate, group.GoodbyeTemplate, group.AutoresponseTemplate} {
		if value != nil && len(*value) > 8192 {
			return false
		}
	}
	for _, value := range group.AllowedMIMETypes {
		if !validGroupMIMEType(value) {
			return false
		}
	}
	return true
}

func validGroupMIMEType(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if strings.HasSuffix(value, "/*") {
		value = strings.TrimSuffix(value, "*") + "x"
	}
	mediaType, _, err := mime.ParseMediaType(value)
	return err == nil && strings.Contains(mediaType, "/")
}

func optionalGroupTemplate(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func senderPatternValues(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' })
}

func (a *App) groupAPIData(r *http.Request, group store.Group) any {
	if _, _, ok := a.currentAdmin(r); ok {
		return adminGroupResponse(group)
	}
	if _, _, ok := a.adminAPIIdentity(r); ok {
		return adminGroupResponse(group)
	}
	return group
}

func (a *App) groupAPIListData(r *http.Request, groups []store.Group) any {
	data := make([]any, 0, len(groups))
	for _, group := range groups {
		data = append(data, a.groupAPIData(r, group))
	}
	return data
}

func adminGroupResponse(group store.Group) map[string]any {
	return map[string]any{
		"id": group.ID, "name": group.Name, "description": group.Description,
		"visibility": group.Visibility, "posting_policy": group.Posting, "non_member_policy": group.NonMemberPolicy,
		"membership_moderated": group.MembershipModerated,
		"emergency_moderation": group.EmergencyModeration, "notify_rejections": group.NotifyRejections,
		"hold_senders": group.HoldSenders, "accept_senders": group.AcceptSenders,
		"reject_senders": group.RejectSenders, "discard_senders": group.DiscardSenders,
		"default_delivery_mode": group.DefaultDeliveryMode, "peering_enabled": group.Peering,
		"moderated": group.Moderated, "reply_to": group.ReplyTo,
		"retention_days": group.RetentionDays, "max_message_bytes": group.MaxMessageBytes,
		"allowed_mime_types": group.AllowedMIMETypes, "welcome_template": group.WelcomeTemplate,
		"goodbye_template": group.GoodbyeTemplate, "autoresponse_template": group.AutoresponseTemplate,
		"announcement_only": group.AnnouncementOnly, "header_prefix": group.HeaderPrefix,
		"footer_text": group.FooterText,
		"org_id":      group.OrgID, "created_at": group.CreatedAt,
		"article_high": group.ArticleHigh, "article_low": group.ArticleLow,
		"digest_settings": group.Digest,
	}
}

var groupAdminTemplate = template.Must(template.New("admin-groups").Funcs(serverPageTemplateFuncs()).Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" class="theme-{{.Theme}}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Groups · usenexus</title><link rel="stylesheet" href="/static/css/common.css"><link rel="stylesheet" href="/static/css/components.css"><link rel="stylesheet" href="/static/css/admin.css"></head>
<body><a class="skip-link" href="#main-content">Skip to main content</a><a class="skip-link" href="#admin-navigation">Skip to navigation</a><input type="checkbox" id="nav-toggle" class="nav-checkbox" aria-label="Toggle administration navigation"><header class="topbar"><label for="nav-toggle" class="nav-toggle" aria-label="Toggle administration navigation">☰</label><a href="/server/{{.AdminPath}}" class="site-brand">usenexus</a><span class="status status-ok" aria-label="Signed in as {{.Username}}">{{.Username}}</span><form method="post" action="/server/auth/logout"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit">Sign out</button></form></header><div class="grid"><nav id="admin-navigation" class="sidebar" aria-label="Administration"><label for="nav-toggle" class="nav-toggle" aria-label="Close administration navigation">Close</label><a class="dropdown-item" href="/server/{{.AdminPath}}">Dashboard</a><strong>Server</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/groups">Groups</a><a class="dropdown-item" href="/server/{{.AdminPath}}/users">Users</a><a class="dropdown-item" href="/server/{{.AdminPath}}/domains">Domains</a><a class="dropdown-item" href="/server/{{.AdminPath}}/scheduler">Scheduler</a><a class="dropdown-item" href="/server/{{.AdminPath}}/email">Email</a><a class="dropdown-item" href="/server/{{.AdminPath}}/backup">Backup</a><a class="dropdown-item" href="/server/{{.AdminPath}}/info">Information</a><strong>Security</strong><a class="dropdown-item" href="/server/{{.AdminPath}}/security/ratelimit">Rate limits</a><a class="dropdown-item" href="/server/{{.AdminPath}}/network/geoip">GeoIP</a><a class="dropdown-item" href="/server/{{.AdminPath}}/logs/audit">Audit log</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peers">NNTP peers</a><a class="dropdown-item" href="/server/{{.AdminPath}}/peer-controls">Peer control review</a></nav><main id="main-content" class="site-main"><div class="container container-lg"><header class="page-header"><h1 class="page-title">Group administration</h1></header><p>Signed in as {{.Username}}.</p>{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}{{if .Status}}<p role="status">{{.Status}}</p>{{end}}
<section aria-labelledby="create-group"><h2 id="create-group">Create group</h2><form class="stack" method="post"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="create"><div class="form-group"><label for="new-name">Name</label><input class="input" id="new-name" name="name" required minlength="3" maxlength="200" pattern="[a-z0-9._+-]+"></div><div class="form-group"><label for="new-description">Description</label><textarea class="input" id="new-description" name="description" maxlength="500"></textarea></div><div class="form-group"><label for="new-visibility">Visibility</label><select class="input" id="new-visibility" name="visibility"><option value="public">Public</option><option value="private">Private</option></select></div><label class="check"><input type="checkbox" name="membership_moderated"><span class="check-box"></span><span class="check-label"> {{t $.Lang "Require moderator approval for new members"}}</span></label><div class="form-group"><label for="new-posting">Posting policy</label><select class="input" id="new-posting" name="posting_policy"><option value="open">Open</option><option value="subscribers_only">Subscribers only</option><option value="moderated">Moderated</option></select></div><div class="form-group"><label for="new-non-member-policy">Non-member posting policy</label><select class="input" id="new-non-member-policy" name="non_member_policy"><option value="hold" selected>Hold for moderation</option><option value="reject">Reject with reason</option><option value="discard">Discard silently</option><option value="accept">Accept without moderation</option></select></div><div class="form-group"><label for="new-default-delivery">Default delivery for new subscribers</label><select class="input" id="new-default-delivery" name="default_delivery_mode"><option value="realtime" selected>Realtime</option><option value="digest">Digest</option><option value="nomail">No mail</option><option value="announcement">Announcements only</option></select></div><label class="check"><input type="checkbox" name="peering_enabled" checked><span class="check-box"></span><span class="check-label"> Allow peer exchange</span></label><label class="check"><input type="checkbox" name="emergency_moderation"><span class="check-box"></span><span class="check-label"> Hold every post for moderation</span></label><label class="check"><input type="checkbox" name="notify_rejections" checked><span class="check-box"></span><span class="check-label"> {{t $.Lang "Email rejected senders with the moderator reason"}}</span></label><div class="form-group"><label for="new-hold-senders">Hold senders (addresses or globs, one per line)</label><textarea class="input" id="new-hold-senders" name="hold_senders" rows="3"></textarea></div><div class="form-group"><label for="new-accept-senders">Accept senders</label><textarea class="input" id="new-accept-senders" name="accept_senders" rows="3"></textarea></div><div class="form-group"><label for="new-reject-senders">Reject senders</label><textarea class="input" id="new-reject-senders" name="reject_senders" rows="3"></textarea></div><div class="form-group"><label for="new-discard-senders">Discard senders</label><textarea class="input" id="new-discard-senders" name="discard_senders" rows="3"></textarea></div><fieldset class="stack"><legend>Mailing list behavior</legend><label class="check"><input type="checkbox" name="moderated"><span class="check-box"></span><span class="check-label"> Hold unapproved posts</span></label><label class="check"><input type="checkbox" name="announcement_only"><span class="check-box"></span><span class="check-label"> Reject non-moderator posts</span></label><div class="form-group"><label for="new-reply-to">Reply-To override</label><input class="input" id="new-reply-to" name="reply_to" maxlength="320"></div><div class="form-group"><label for="new-retention-days">Article retention days (0 means indefinite)</label><input class="input" id="new-retention-days" type="number" name="retention_days" min="0" max="36500" value="0"></div><div class="form-group"><label for="new-max-message-bytes">Maximum message size (0 uses server default)</label><input class="input" id="new-max-message-bytes" name="max_message_bytes" placeholder="e.g. 1MB"></div><div class="form-group"><label for="new-allowed-mime-types">Allowed MIME types (one per line; empty allows all)</label><textarea class="input" id="new-allowed-mime-types" name="allowed_mime_types" rows="3"></textarea></div><div class="form-group"><label for="new-header-prefix">Email subject prefix</label><input class="input" id="new-header-prefix" name="header_prefix" maxlength="8192"></div><div class="form-group"><label for="new-footer-text">Email footer</label><textarea class="input" id="new-footer-text" name="footer_text" maxlength="8192"></textarea></div><div class="form-group"><label for="new-welcome-template">Welcome email template (empty disables)</label><textarea class="input" id="new-welcome-template" name="welcome_template" maxlength="8192"></textarea></div><div class="form-group"><label for="new-goodbye-template">Goodbye email template (empty disables)</label><textarea class="input" id="new-goodbye-template" name="goodbye_template" maxlength="8192"></textarea></div><div class="form-group"><label for="new-autoresponse-template">Autoresponse email template (empty disables)</label><textarea class="input" id="new-autoresponse-template" name="autoresponse_template" maxlength="8192"></textarea></div></fieldset><button class="btn btn-primary" type="submit">Create group</button></form></section>
<section aria-labelledby="existing-groups"><h2 id="existing-groups">Existing groups</h2>{{if .Groups}}{{range .Groups}}<article><h3>{{.Name}}</h3><form class="stack" method="post"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="action" value="update"><input type="hidden" name="previous_name" value="{{.Name}}"><div class="form-group"><label for="name-{{.ID}}">Name</label><input class="input" id="name-{{.ID}}" name="name" value="{{.Name}}" required minlength="3" maxlength="200" pattern="[a-z0-9._+-]+"></div><div class="form-group"><label for="description-{{.ID}}">Description</label><textarea class="input" id="description-{{.ID}}" name="description" maxlength="500">{{.Description}}</textarea></div><div class="form-group"><label for="visibility-{{.ID}}">Visibility</label><select class="input" id="visibility-{{.ID}}" name="visibility"><option value="public" {{if eq .Visibility "public"}}selected{{end}}>Public</option><option value="private" {{if eq .Visibility "private"}}selected{{end}}>Private</option></select></div><label class="check"><input type="checkbox" name="membership_moderated" {{if .MembershipModerated}}checked{{end}}><span class="check-box"></span><span class="check-label"> {{t $.Lang "Require moderator approval for new members"}}</span></label><div class="form-group"><label for="posting-{{.ID}}">Posting policy</label><select class="input" id="posting-{{.ID}}" name="posting_policy"><option value="open" {{if eq .Posting "open"}}selected{{end}}>Open</option><option value="subscribers_only" {{if eq .Posting "subscribers_only"}}selected{{end}}>Subscribers only</option><option value="moderated" {{if eq .Posting "moderated"}}selected{{end}}>Moderated</option></select></div><div class="form-group"><label for="non-member-policy-{{.ID}}">Non-member posting policy</label><select class="input" id="non-member-policy-{{.ID}}" name="non_member_policy"><option value="hold" {{if eq .NonMemberPolicy "hold"}}selected{{end}}>Hold for moderation</option><option value="reject" {{if eq .NonMemberPolicy "reject"}}selected{{end}}>Reject with reason</option><option value="discard" {{if eq .NonMemberPolicy "discard"}}selected{{end}}>Discard silently</option><option value="accept" {{if eq .NonMemberPolicy "accept"}}selected{{end}}>Accept without moderation</option></select></div><div class="form-group"><label for="default-delivery-{{.ID}}">Default delivery for new subscribers</label><select class="input" id="default-delivery-{{.ID}}" name="default_delivery_mode"><option value="realtime" {{if eq .DefaultDeliveryMode "realtime"}}selected{{end}}>Realtime</option><option value="digest" {{if eq .DefaultDeliveryMode "digest"}}selected{{end}}>Digest</option><option value="nomail" {{if eq .DefaultDeliveryMode "nomail"}}selected{{end}}>No mail</option><option value="announcement" {{if eq .DefaultDeliveryMode "announcement"}}selected{{end}}>Announcements only</option></select></div><label class="check"><input type="checkbox" name="peering_enabled" {{if .Peering}}checked{{end}}><span class="check-box"></span><span class="check-label"> Allow peer exchange</span></label><label class="check"><input type="checkbox" name="emergency_moderation" {{if .EmergencyModeration}}checked{{end}}><span class="check-box"></span><span class="check-label"> Hold every post for moderation</span></label><label class="check"><input type="checkbox" name="notify_rejections" {{if .NotifyRejections}}checked{{end}}><span class="check-box"></span><span class="check-label"> {{t $.Lang "Email rejected senders with the moderator reason"}}</span></label><div class="form-group"><label for="hold-senders-{{.ID}}">Hold senders (addresses or globs, one per line)</label><textarea class="input" id="hold-senders-{{.ID}}" name="hold_senders" rows="3">{{range .HoldSenders}}{{.}}{{"\n"}}{{end}}</textarea></div><div class="form-group"><label for="accept-senders-{{.ID}}">Accept senders</label><textarea class="input" id="accept-senders-{{.ID}}" name="accept_senders" rows="3">{{range .AcceptSenders}}{{.}}{{"\n"}}{{end}}</textarea></div><div class="form-group"><label for="reject-senders-{{.ID}}">Reject senders</label><textarea class="input" id="reject-senders-{{.ID}}" name="reject_senders" rows="3">{{range .RejectSenders}}{{.}}{{"\n"}}{{end}}</textarea></div><div class="form-group"><label for="discard-senders-{{.ID}}">Discard senders</label><textarea class="input" id="discard-senders-{{.ID}}" name="discard_senders" rows="3">{{range .DiscardSenders}}{{.}}{{"\n"}}{{end}}</textarea></div><p>Article numbers {{.ArticleLow}}–{{.ArticleHigh}}</p><fieldset class="stack"><legend>Mailing list behavior</legend><label class="check"><input type="checkbox" name="moderated" {{if .Moderated}}checked{{end}}><span class="check-box"></span><span class="check-label"> Hold unapproved posts</span></label><label class="check"><input type="checkbox" name="announcement_only" {{if .AnnouncementOnly}}checked{{end}}><span class="check-box"></span><span class="check-label"> Reject non-moderator posts</span></label><div class="form-group"><label for="reply-to-{{.ID}}">Reply-To override</label><input class="input" id="reply-to-{{.ID}}" name="reply_to" maxlength="320" value="{{.ReplyTo}}"></div><div class="form-group"><label for="retention-days-{{.ID}}">Article retention days (0 means indefinite)</label><input class="input" id="retention-days-{{.ID}}" type="number" name="retention_days" min="0" max="36500" value="{{.RetentionDays}}"></div><div class="form-group"><label for="max-message-bytes-{{.ID}}">Maximum message size (0 uses server default)</label><input class="input" id="max-message-bytes-{{.ID}}" name="max_message_bytes" value="{{.MaxMessageBytes}}"></div><div class="form-group"><label for="allowed-mime-types-{{.ID}}">Allowed MIME types (one per line; empty allows all)</label><textarea class="input" id="allowed-mime-types-{{.ID}}" name="allowed_mime_types" rows="3">{{range .AllowedMIMETypes}}{{.}}{{"\n"}}{{end}}</textarea></div><div class="form-group"><label for="header-prefix-{{.ID}}">Email subject prefix</label><input class="input" id="header-prefix-{{.ID}}" name="header_prefix" maxlength="8192" value="{{.HeaderPrefix}}"></div><div class="form-group"><label for="footer-text-{{.ID}}">Email footer</label><textarea class="input" id="footer-text-{{.ID}}" name="footer_text" maxlength="8192">{{.FooterText}}</textarea></div><div class="form-group"><label for="welcome-template-{{.ID}}">Welcome email template (empty disables)</label><textarea class="input" id="welcome-template-{{.ID}}" name="welcome_template" maxlength="8192">{{if .WelcomeTemplate}}{{.WelcomeTemplate}}{{end}}</textarea></div><div class="form-group"><label for="goodbye-template-{{.ID}}">Goodbye email template (empty disables)</label><textarea class="input" id="goodbye-template-{{.ID}}" name="goodbye_template" maxlength="8192">{{if .GoodbyeTemplate}}{{.GoodbyeTemplate}}{{end}}</textarea></div><div class="form-group"><label for="autoresponse-template-{{.ID}}">Autoresponse email template (empty disables)</label><textarea class="input" id="autoresponse-template-{{.ID}}" name="autoresponse_template" maxlength="8192">{{if .AutoresponseTemplate}}{{.AutoresponseTemplate}}{{end}}</textarea></div></fieldset><button class="btn btn-primary" type="submit">Save group</button></form><form class="stack" method="post"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="action" value="digest_settings"><input type="hidden" name="previous_name" value="{{.Name}}"><div class="form-group"><label for="digest-window-{{.ID}}">Digest delivery</label><select class="input" id="digest-window-{{.ID}}" name="digest_window"><option value="daily" {{if eq .Digest.Window "daily"}}selected{{end}}>Daily</option><option value="weekly" {{if eq .Digest.Window "weekly"}}selected{{end}}>Weekly</option><option value="threshold" {{if eq .Digest.Window "threshold"}}selected{{end}}>When a threshold is reached</option></select></div><div class="form-group"><label for="digest-count-{{.ID}}">Article-count threshold (0 disables)</label><input class="input" id="digest-count-{{.ID}}" type="number" name="count_threshold" min="0" max="10000" value="{{.Digest.CountThreshold}}"></div><div class="form-group"><label for="digest-size-{{.ID}}">Message-size threshold (optional; e.g. 1MB)</label><input class="input" id="digest-size-{{.ID}}" type="text" name="size_threshold" maxlength="32" value="{{index $.DigestSizes .ID}}"></div><button class="btn btn-primary" type="submit">Save digest settings</button></form><form class="stack" method="post"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="action" value="delete"><input type="hidden" name="previous_name" value="{{.Name}}"><button class="btn btn-danger" type="button" popovertarget="delete-group-{{.ID}}">Delete {{.Name}}</button><div class="modal stack" id="delete-group-{{.ID}}" popover role="dialog" aria-labelledby="delete-group-title-{{.ID}}"><h2 id="delete-group-title-{{.ID}}">Delete {{.Name}}?</h2><p>This permanently deletes the group, its articles, subscriptions, and moderation data.</p><div class="cluster"><button class="btn btn-danger" type="submit">Confirm delete</button><button class="btn btn-secondary" type="button" popovertarget="delete-group-{{.ID}}" popovertargetaction="hide">Cancel</button></div></div></form></article>{{end}}{{else}}<p>No groups exist yet.</p>{{end}}</section>{{range .Groups}}<section aria-labelledby="moderators-{{.ID}}"><h2 id="moderators-{{.ID}}">{{.Name}} moderators</h2>{{range index $.Moderators .ID}}<p>{{.Username}}</p>{{end}}<form class="stack" method="post"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="action" value="moderator"><input type="hidden" name="previous_name" value="{{.Name}}"><div class="form-group"><label for="moderator-user-{{.ID}}">User name</label><input class="input" id="moderator-user-{{.ID}}" name="username" required maxlength="64"></div><div class="form-group"><label for="moderator-action-{{.ID}}">Role change</label><select class="input" id="moderator-action-{{.ID}}" name="moderator_action"><option value="grant">Promote to moderator</option><option value="revoke">Demote from moderator</option></select></div><button class="btn btn-primary" type="submit">Save moderator role</button></form></section>{{end}}</main><footer class="admin-footer"><div class="admin-footer-content"><span class="admin-footer-version"><a href="/server/{{.AdminPath}}/info">usenexus {{.Version}}</a></span><span class="admin-footer-separator">·</span><span class="admin-footer-status"><span class="status status-{{.HealthCSS}}" title="Server health: {{.Health}}">●</span>{{.Health}}</span></div></footer></body></html>`))

func groupAdminError(err error) string {
	if err == nil {
		return "Group operation failed."
	}
	if errors.Is(err, store.ErrIneligibleGroupModerator) {
		return "Only active, verified users can moderate a group."
	}
	if strings.Contains(err.Error(), "group settings are invalid") || strings.Contains(err.Error(), "group name is invalid") {
		return "Group settings are invalid. Check the name, description, visibility, posting, and non-member policies."
	}
	return "Group operation failed. Check the group name and try again."
}

func (a *App) recordGroupAdminAudit(r *http.Request, admin store.Admin, event, name string) {
	a.recordAudit(r, audit.Entry{
		Event: event, Category: "groups", Severity: "info",
		Actor:  audit.Actor{Type: "admin", ID: admin.ID},
		Target: map[string]any{"type": "group", "id": name}, Result: "success",
	})
}

func (a *App) recordGroupModeratorAudit(r *http.Request, admin store.Admin, event, groupName, userID string) {
	a.recordAudit(r, audit.Entry{
		Event: event, Category: "groups", Severity: "info",
		Actor:  audit.Actor{Type: "admin", ID: admin.ID},
		Target: map[string]any{"type": "group_moderator", "id": userID, "group": groupName}, Result: "success",
	})
}
