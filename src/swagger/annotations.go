package swagger

import (
	"encoding/json"
	"regexp"
	"strings"
)

var annotationPathParameterPattern = regexp.MustCompile(`\{([^{}]+)\}`)

// Config contains the runtime values substituted into the generated OpenAPI document.
type Config struct {
	APIVersion         string
	AdminPath          string
	AdminSessionCookie string
	UserSessionCookie  string
}

// DefaultConfig builds the annotation document with stable placeholders for runtime values.
func DefaultConfig() Config {
	return Config{APIVersion: "{api_version}", AdminPath: "{admin_path}", AdminSessionCookie: "{admin_session_cookie}", UserSessionCookie: "{user_session_cookie}"}
}

// GenerateJSON converts the Go route annotations to deterministic OpenAPI JSON.
func GenerateJSON() ([]byte, error) {
	data, err := json.MarshalIndent(document(DefaultConfig()), "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func emailTemplateEditorRequestBody() map[string]any {
	return map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
		"type":       "object",
		"required":   []string{"subject", "body"},
		"properties": map[string]any{"subject": map[string]any{"type": "string"}, "body": map[string]any{"type": "string"}},
	}}}}
}

func userAccountSettingsSchema(required bool) map[string]any {
	schema := map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{
		"display_name": map[string]any{"type": "string", "maxLength": 100},
		"bio":          map[string]any{"type": "string", "maxLength": 500},
		"location":     map[string]any{"type": "string", "maxLength": 200},
		"website":      map[string]any{"type": "string", "format": "uri", "pattern": "^https://", "maxLength": 2048},
		"timezone":     map[string]any{"type": []string{"string", "null"}, "description": "IANA timezone name, or null for Auto-detect"},
	}}
	if required {
		schema["required"] = []string{"display_name", "bio", "location", "website", "timezone"}
	}
	return schema
}

func userAccountSettingsResponse() map[string]any {
	return map[string]any{"description": "Account settings", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "required": []string{"ok", "data"}, "properties": map[string]any{"ok": map[string]string{"type": "boolean"}, "data": userAccountSettingsSchema(true)}}}}}
}

func groupSettingsRequest(required []string) map[string]any {
	schema := map[string]any{
		"type": "object", "additionalProperties": false,
		"properties": map[string]any{
			"name": map[string]any{"type": "string", "maxLength": 200}, "description": map[string]any{"type": "string", "maxLength": 500},
			"visibility": map[string]any{"type": "string", "enum": []string{"public", "private"}}, "posting_policy": map[string]any{"type": "string", "enum": []string{"open", "subscribers_only", "moderated"}},
			"membership_moderated": map[string]any{"type": "boolean"}, "non_member_policy": map[string]any{"type": "string", "enum": []string{"hold", "reject", "discard", "accept"}},
			"emergency_moderation": map[string]any{"type": "boolean"}, "notify_rejections": map[string]any{"type": "boolean"},
			"hold_senders": map[string]any{"type": "array", "items": map[string]string{"type": "string"}}, "accept_senders": map[string]any{"type": "array", "items": map[string]string{"type": "string"}},
			"reject_senders": map[string]any{"type": "array", "items": map[string]string{"type": "string"}}, "discard_senders": map[string]any{"type": "array", "items": map[string]string{"type": "string"}},
			"peering_enabled": map[string]any{"type": "boolean"}, "default_delivery_mode": map[string]any{"type": "string", "enum": []string{"realtime", "digest", "nomail", "announcement"}},
			"moderated": map[string]any{"type": "boolean"}, "reply_to": map[string]any{"type": "string", "maxLength": 320},
			"retention_days": map[string]any{"type": "integer", "minimum": 0, "maximum": 36500}, "max_message_bytes": map[string]any{"type": "integer", "minimum": 0},
			"allowed_mime_types": map[string]any{"type": "array", "items": map[string]string{"type": "string"}},
			"welcome_template":   map[string]any{"type": []string{"string", "null"}}, "goodbye_template": map[string]any{"type": []string{"string", "null"}}, "autoresponse_template": map[string]any{"type": []string{"string", "null"}},
			"announcement_only": map[string]any{"type": "boolean"}, "header_prefix": map[string]any{"type": "string", "maxLength": 8192}, "footer_text": map[string]any{"type": "string", "maxLength": 8192},
		},
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	return map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
}

func document(cfg Config) map[string]any {
	emailTemplatesPath := "/server/" + cfg.AdminPath + "/email/templates"
	emailSettingsAPIPath := "/server/" + cfg.AdminPath + "/email"
	rateLimitAPIPath := "/server/" + cfg.AdminPath + "/security/ratelimit"
	geoIPAPIPath := "/server/" + cfg.AdminPath + "/network/geoip"
	adminPrivacyAPIPath := "/server/" + cfg.AdminPath + "/privacy"
	adminNotificationsPolicyAPIPath := "/server/" + cfg.AdminPath + "/notifications"
	adminSecurityReportsAPIPath := "/server/" + cfg.AdminPath + "/security/reports"
	adminSecurityPolicyAPIPath := "/server/" + cfg.AdminPath + "/security/policy"
	torAPIPath := "/server/" + cfg.AdminPath + "/network/tor"
	i2pAPIPath := "/server/" + cfg.AdminPath + "/network/i2p"
	schedulerAPIPath := "/server/" + cfg.AdminPath + "/scheduler"
	groupModeratorsAPIPath := "/server/" + cfg.AdminPath + "/groups/{group}/moderators"
	adminOrgInviteAPIPath := "/server/" + cfg.AdminPath + "/orgs/invites"
	adminSecurityAPIPath := "/server/" + cfg.AdminPath + "/{admin_username}/profile/security"
	adminPasskeyAPIPath := adminSecurityAPIPath + "/passkey"
	adminTokensAPIPath := "/server/" + cfg.AdminPath + "/security/tokens"
	adminPagesAPIPath := "/server/" + cfg.AdminPath + "/pages"
	adminAuthAPIPath := "/server/" + cfg.AdminPath + "/security/auth"
	adminUsersAPIPath := "/server/" + cfg.AdminPath + "/users"
	adminUserInvitesAPIPath := adminUsersAPIPath + "/invites"
	adminNotificationsAPIPath := "/server/" + cfg.AdminPath + "/{admin_username}/notifications"
	clientUsersAdminAPIPath := "/server/client-admin/users"
	webhooksAPIPath := "/webhooks"
	peersAPIPath := "/peers"
	backupAPIPath := "/server/" + cfg.AdminPath + "/backup"
	domainAPIPath := "/server/" + cfg.AdminPath + "/domains"
	userSecurityAPIPath := "/users/security"
	userPasskeysAPIPath := userSecurityAPIPath + "/passkeys"
	document := map[string]any{
		"openapi": "3.1.0",
		"info":    map[string]string{"title": "usenexus API", "version": cfg.APIVersion, "description": "HTTP API for groups, articles, regular-user settings and tokens, administrator controls, and public health status."},
		"servers": []map[string]string{{"url": "/api/" + cfg.APIVersion}},
		"x-unversioned-aliases": map[string]string{
			"/api/healthz": "/server/healthz",
			"/api/swagger": "/server/swagger",
			"/api/graphql": "/server/graphql",
			"/api/mcp":     "/server/mcp",
			"/mcp":         "/server/mcp",
		},
		"paths": map[string]any{
			"/":                        map[string]any{"get": map[string]any{"summary": "API root", "responses": map[string]any{"200": map[string]string{"description": "API information"}}}},
			"/api/autodiscover":        map[string]any{"get": map[string]any{"summary": "Discover the current API, origins, overlays, and CLI versions", "servers": []map[string]string{{"url": "/"}}, "responses": map[string]string{"200": "API autodiscovery document"}}},
			"/cli/binaries/{filename}": map[string]any{"get": map[string]any{"summary": "Download a published CLI release binary", "parameters": []map[string]any{{"name": "filename", "in": "path", "required": true, "schema": map[string]string{"type": "string"}}}, "responses": map[string]string{"200": "CLI release binary", "404": "Binary is not published or its checksum is invalid"}}},
			"/groups": map[string]any{
				"get":  map[string]any{"summary": "List public groups", "responses": map[string]any{"200": map[string]string{"description": "Public group summaries"}}},
				"post": map[string]any{"summary": "Create a group", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "requestBody": groupSettingsRequest([]string{"name", "visibility", "posting_policy"}), "responses": map[string]any{"201": map[string]string{"description": "Group created"}, "401": map[string]string{"description": "Administrator session or bearer token required"}, "403": map[string]string{"description": "CSRF verification failed or token scope does not allow changes"}}},
			},
			"/groups/{group}": map[string]any{
				"get":    map[string]any{"summary": "Read group details", "responses": map[string]string{"200": "Group settings and article watermarks", "404": "Group not found"}},
				"patch":  map[string]any{"summary": "Rename a group or update its settings", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "requestBody": groupSettingsRequest(nil), "responses": map[string]string{"200": "Group updated", "401": "Administrator session or bearer token required", "403": "CSRF verification failed or token scope does not allow changes", "404": "Group not found", "422": "Invalid group settings"}},
				"delete": map[string]any{"summary": "Delete a group", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Group deleted", "401": "Administrator session or bearer token required", "403": "CSRF verification failed or token scope does not allow changes", "404": "Group not found"}},
			},
			"/groups/{group}/articles": map[string]any{"get": map[string]any{"summary": "List recent public group articles", "parameters": []map[string]any{{"name": "group", "in": "path", "required": true, "schema": map[string]string{"type": "string"}}}, "responses": map[string]any{"200": map[string]string{"description": "Article header summaries"}}}},
			"/groups/{group}/subscriptions": map[string]any{
				"get":    map[string]any{"summary": "Read membership or list members as a moderator", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]any{"200": map[string]string{"description": "Caller membership or paginated member summaries"}, "401": map[string]string{"description": "Authentication required"}}},
				"post":   map[string]any{"summary": "Request group membership with email confirmation", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]any{"202": map[string]string{"description": "Confirmation email sent"}, "503": map[string]string{"description": "Email confirmation unavailable"}}},
				"patch":  map[string]any{"summary": "Update the caller's delivery mode and tag preferences", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]any{"200": map[string]string{"description": "Membership preferences updated"}, "404": map[string]string{"description": "Subscription not found"}}},
				"delete": map[string]any{"summary": "Unsubscribe the caller or remove a member as a moderator", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]any{"200": map[string]string{"description": "Subscription removed"}, "403": map[string]string{"description": "Moderator permission required"}}},
			},
			"/groups/{group}/subscriptions/requests":                   map[string]any{"get": map[string]any{"summary": "List confirmed pending membership requests", "security": []map[string][]string{{"adminSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Pending request summaries without requester email", "403": "Moderator scope required"}}},
			"/groups/{group}/subscriptions/requests/{subscription_id}": map[string]any{"post": map[string]any{"summary": "Approve or reject a confirmed pending membership request", "security": []map[string][]string{{"adminSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Audited request decision", "403": "Moderator scope required", "422": "Invalid decision"}}},
			"/groups/{group}/moderation": map[string]any{
				"get": map[string]any{"summary": "List held articles as a moderator", "responses": map[string]map[string]string{"200": {"description": "Pending article summaries"}, "401": {"description": "Authentication required"}, "403": {"description": "Moderator permission required"}}},
			},
			"/groups/{group}/moderation/{message_id}": map[string]any{
				"post": map[string]any{"summary": "Approve or reject a held article", "requestBody": map[string]any{"required": true}, "responses": map[string]map[string]string{"200": {"description": "Moderation decision recorded"}, "401": {"description": "Authentication required"}, "403": {"description": "Moderator permission required"}, "404": {"description": "Held article not found"}}},
			},
			"/groups/{group}/subscribers": map[string]any{
				"get":    map[string]any{"summary": "List group subscribers as a moderator", "responses": map[string]string{"200": "Subscriber summaries", "401": "Authentication required", "403": "Moderator permission required"}},
				"post":   map[string]any{"summary": "Add an active verified user as a group subscriber", "responses": map[string]string{"201": "Subscriber added", "401": "Authentication required", "403": "Moderator permission required", "422": "Invalid subscriber settings"}},
				"patch":  map[string]any{"summary": "Change a subscriber delivery mode", "responses": map[string]string{"200": "Subscriber updated", "401": "Authentication required", "403": "Moderator permission required", "404": "Subscriber not found"}},
				"delete": map[string]any{"summary": "Remove a group subscriber", "responses": map[string]string{"200": "Subscriber removed", "401": "Authentication required", "403": "Moderator permission required", "404": "Subscriber not found"}},
			},
			"/groups/{group}/subscribers/import": map[string]any{"post": map[string]any{"summary": "Import subscribers from CSV", "requestBody": map[string]any{"required": true, "content": map[string]any{"text/csv": map[string]any{"schema": map[string]string{"type": "string"}}}}, "responses": map[string]any{"200": map[string]string{"description": "Import validation or result summary"}, "400": map[string]string{"description": "Invalid CSV"}, "403": map[string]string{"description": "Moderator permission required"}}}},
			backupAPIPath: map[string]any{
				"get":  map[string]any{"summary": "List administrator backups", "responses": map[string]string{"200": "Backup metadata"}},
				"post": map[string]any{"summary": "Create an administrator backup", "responses": map[string]string{"202": "Backup job accepted"}},
			},
			backupAPIPath + "/{id}":          map[string]any{"get": map[string]any{"summary": "Read backup status", "responses": map[string]string{"200": "Backup metadata", "404": "Backup not found"}}, "delete": map[string]any{"summary": "Delete a backup", "responses": map[string]string{"200": "Backup deleted", "409": "Retained incrementals depend on this base backup"}}},
			backupAPIPath + "/{id}/download": map[string]any{"get": map[string]any{"summary": "Download a backup archive", "responses": map[string]string{"200": "Backup archive bytes"}}},
			backupAPIPath + "/restore": map[string]any{"post": map[string]any{
				"summary": "Restore from a backup archive",
				"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
					"type": "object", "required": []string{"backup_file", "confirm"},
					"properties": map[string]any{
						"backup_file": map[string]string{"type": "string"}, "password": map[string]string{"type": "string", "format": "password"},
						"scheduled_backup_password": map[string]string{"type": "string", "format": "password"}, "confirm": map[string]any{"type": "string", "enum": []string{"RESTORE"}},
					},
				}}}},
				"responses": map[string]string{"202": "Restore job accepted", "400": "Invalid request or scheduled-backup password required", "422": "Backup rejected", "503": "Restore unavailable"},
			}},
			backupAPIPath + "/test":               map[string]any{"post": map[string]any{"summary": "Verify a backup without restoring it", "responses": map[string]string{"200": "Backup verified", "422": "Backup verification failed"}}},
			backupAPIPath + "/settings":           map[string]any{"get": map[string]any{"summary": "Read backup and import settings", "responses": map[string]string{"200": "Backup and import settings"}}, "patch": map[string]any{"summary": "Update backup and import settings", "responses": map[string]string{"200": "Backup and import settings updated", "422": "Invalid settings"}}},
			domainAPIPath:                         map[string]any{"get": map[string]any{"summary": "List custom domains", "responses": map[string]string{"200": "Domain metadata"}}},
			domainAPIPath + "/{domain}":           map[string]any{"get": map[string]any{"summary": "Read custom domain status", "responses": map[string]string{"200": "Domain status"}}, "delete": map[string]any{"summary": "Delete a custom domain", "responses": map[string]string{"200": "Domain deleted"}}},
			domainAPIPath + "/{domain}/suspend":   map[string]any{"post": map[string]any{"summary": "Suspend a custom domain", "responses": map[string]string{"200": "Domain suspended"}}},
			domainAPIPath + "/{domain}/unsuspend": map[string]any{"post": map[string]any{"summary": "Unsuspend a custom domain", "responses": map[string]string{"200": "Domain active"}}},
			domainAPIPath + "/{domain}/ssl/renew": map[string]any{"post": map[string]any{"summary": "Renew a custom domain certificate", "responses": map[string]string{"202": "Certificate renewal accepted"}}},
			groupModeratorsAPIPath: map[string]any{
				"get":  map[string]any{"summary": "List group moderators", "security": []map[string][]string{{"adminSession": {}}}, "responses": map[string]any{"200": map[string]string{"description": "Assigned moderators"}, "401": map[string]string{"description": "Administrator session required"}}},
				"post": map[string]any{"summary": "Grant or revoke a group moderator role", "security": []map[string][]string{{"adminSession": {}}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "required": []string{"username", "action"}, "properties": map[string]any{"username": map[string]string{"type": "string"}, "action": map[string]any{"type": "string", "enum": []string{"grant", "revoke"}}}}}}}, "responses": map[string]any{"200": map[string]string{"description": "Updated moderator assignments"}, "401": map[string]string{"description": "Administrator session required"}, "403": map[string]string{"description": "CSRF verification failed"}, "422": map[string]string{"description": "User cannot moderate this group"}}},
			},
			adminOrgInviteAPIPath:                                       map[string]any{"post": map[string]any{"summary": "Create an organization creation invite code", "security": []map[string][]string{{"adminSession": {}}}, "responses": map[string]any{"200": map[string]string{"description": "One-time creation code"}, "403": map[string]string{"description": "CSRF verification failed"}}}},
			"/server/" + cfg.AdminPath + "/orgs":                        map[string]any{"post": map[string]any{"summary": "Create an organization as a server administrator", "security": []map[string][]string{{"adminSession": {}}}, "responses": map[string]string{"201": "Organization created", "422": "Invalid organization settings"}}},
			adminSecurityAPIPath:                                        map[string]any{"get": map[string]any{"summary": "Read administrator TOTP status", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "MFA status, passkey summary, and recovery key count", "401": "Administrator authentication required"}}},
			adminSecurityAPIPath + "/totp/setup":                        map[string]any{"post": map[string]any{"summary": "Start password-confirmed TOTP setup", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "TOTP secret and QR payload", "422": "Current password required"}}},
			adminSecurityAPIPath + "/totp/verify":                       map[string]any{"post": map[string]any{"summary": "Verify TOTP and display recovery keys once", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Recovery keys; acknowledgement required", "422": "Invalid or expired authenticator code"}}},
			adminSecurityAPIPath + "/recovery-keys/ack":                 map[string]any{"post": map[string]any{"summary": "Acknowledge saved recovery keys", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "MFA state updated", "410": "Acknowledgement expired"}}},
			adminSecurityAPIPath + "/totp/disable":                      map[string]any{"post": map[string]any{"summary": "Disable TOTP after password and one-time proof", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "TOTP disabled", "422": "Invalid password or one-time proof"}}},
			adminSecurityAPIPath + "/totp/recovery-keys":                map[string]any{"post": map[string]any{"summary": "Regenerate TOTP recovery keys", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Replacement recovery keys; acknowledgement required", "422": "Invalid password or authenticator code"}}},
			adminPasskeyAPIPath + "/setup":                              map[string]any{"post": map[string]any{"summary": "Start password-confirmed WebAuthn registration", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "WebAuthn creation options and ceremony identifier", "422": "Current password required"}}},
			adminPasskeyAPIPath + "/register":                           map[string]any{"post": map[string]any{"summary": "Verify passkey attestation and display recovery keys once", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Recovery keys; acknowledgement required", "422": "Invalid attestation or expired ceremony"}}},
			adminPasskeyAPIPath + "/{id}":                               map[string]any{"patch": map[string]any{"summary": "Rename an administrator passkey", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Passkey renamed", "404": "Passkey not found"}}, "delete": map[string]any{"summary": "Revoke an administrator passkey", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Passkey revoked", "404": "Passkey not found"}}},
			adminPagesAPIPath + "/help":                                 map[string]any{"get": map[string]any{"summary": "Read public and MCP help page settings", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Help page Markdown and MCP project section", "401": "Administrator bearer authentication required"}}, "patch": map[string]any{"summary": "Update public and MCP help page settings", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Help page settings updated", "401": "Administrator bearer authentication required", "422": "Invalid help page settings"}}},
			adminPagesAPIPath:                                           map[string]any{"get": map[string]any{"summary": "Read all page settings", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Public page Markdown, contact settings, and help settings"}}},
			adminPagesAPIPath + "/about":                                map[string]any{"get": map[string]any{"summary": "Read about page Markdown", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "About page content"}}, "patch": map[string]any{"summary": "Update about page Markdown", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Page updated", "422": "Invalid page content"}}},
			adminPagesAPIPath + "/privacy":                              map[string]any{"get": map[string]any{"summary": "Read privacy page Markdown", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Privacy page content"}}, "patch": map[string]any{"summary": "Update privacy page Markdown", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Page updated", "422": "Invalid page content"}}},
			adminPagesAPIPath + "/terms":                                map[string]any{"get": map[string]any{"summary": "Read terms page Markdown", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Terms page content"}}, "patch": map[string]any{"summary": "Update terms page Markdown", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Page updated", "422": "Invalid page content"}}},
			adminPagesAPIPath + "/contact":                              map[string]any{"get": map[string]any{"summary": "Read contact page settings including the general recipient email", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Enabled, recipient_email, CAPTCHA provider, and success message"}}, "patch": map[string]any{"summary": "Update contact page settings; omitted fields remain unchanged, including recipient_email for server.contact.general.email", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Contact settings updated", "400": "Unknown contact settings field", "422": "Invalid contact settings or recipient email"}}},
			adminPagesAPIPath + "/{page}":                               map[string]any{"delete": map[string]any{"summary": "Reset a public Markdown page to its default", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Page override removed", "404": "Page not found"}}},
			adminPagesAPIPath + "/{page}/preview":                       map[string]any{"post": map[string]any{"summary": "Render page Markdown without saving", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Sanitized HTML preview", "422": "Invalid page content"}}},
			adminTokensAPIPath:                                          map[string]any{"get": map[string]any{"summary": "List administrator API tokens", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Token metadata; secret hashes are never returned", "401": "Administrator bearer authentication required"}}},
			adminTokensAPIPath + "/{id}":                                map[string]any{"delete": map[string]any{"summary": "Revoke an administrator API token", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Token revoked", "401": "Administrator bearer authentication required", "404": "Token not found"}}},
			adminTokensAPIPath + "/{id}/rotate":                         map[string]any{"post": map[string]any{"summary": "Rotate an administrator API token", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "New token value, shown once", "401": "Administrator bearer authentication required", "404": "Token not found"}}},
			adminAuthAPIPath:                                            map[string]any{"get": map[string]any{"summary": "Read authentication settings and provider summaries", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Authentication settings", "401": "Administrator bearer authentication required"}}, "patch": map[string]any{"summary": "Update authentication settings", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Authentication settings updated", "401": "Administrator bearer authentication required", "422": "Invalid authentication settings"}}},
			adminAuthAPIPath + "/oidc/providers":                        map[string]any{"get": map[string]any{"summary": "List OIDC providers with secrets redacted", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "OIDC provider summaries"}}, "post": map[string]any{"summary": "Create an OIDC provider", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"201": "OIDC provider created", "422": "Invalid OIDC provider"}}},
			adminAuthAPIPath + "/oidc/providers/{provider}":             map[string]any{"get": map[string]any{"summary": "Read an OIDC provider with secrets redacted", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "OIDC provider", "404": "Provider not found"}}, "patch": map[string]any{"summary": "Update an OIDC provider", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "OIDC provider updated", "422": "Invalid OIDC provider"}}, "delete": map[string]any{"summary": "Delete an OIDC provider", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "OIDC provider deleted"}}},
			adminAuthAPIPath + "/oidc/providers/{provider}/test":        map[string]any{"post": map[string]any{"summary": "Test OIDC discovery and key endpoints", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Provider test passed", "502": "Provider test failed"}}},
			adminAuthAPIPath + "/oidc/providers/{provider}/identities":  map[string]any{"post": map[string]any{"summary": "Link an existing local account to a provisioned OIDC identity", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"201": "External identity linked", "422": "Invalid, inactive, or conflicting identity link"}}},
			adminAuthAPIPath + "/ldap/providers":                        map[string]any{"get": map[string]any{"summary": "List LDAP providers with secrets redacted", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "LDAP provider summaries"}}, "post": map[string]any{"summary": "Create an LDAP provider", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"201": "LDAP provider created", "422": "Invalid LDAP provider"}}},
			adminAuthAPIPath + "/ldap/providers/{provider}":             map[string]any{"get": map[string]any{"summary": "Read an LDAP provider with secrets redacted", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "LDAP provider", "404": "Provider not found"}}, "patch": map[string]any{"summary": "Update an LDAP provider", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "LDAP provider updated", "422": "Invalid LDAP provider"}}, "delete": map[string]any{"summary": "Delete an LDAP provider", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "LDAP provider deleted"}}},
			adminAuthAPIPath + "/ldap/providers/{provider}/test":        map[string]any{"post": map[string]any{"summary": "Test LDAP bind and sample user/group lookup", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Provider test passed", "502": "Provider test failed"}}},
			adminAuthAPIPath + "/ldap/providers/{provider}/identities":  map[string]any{"post": map[string]any{"summary": "Link an existing local account to a provisioned LDAP identity", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"201": "External identity linked", "422": "Invalid, inactive, or conflicting identity link"}}},
			adminAuthAPIPath + "/saml/providers":                        map[string]any{"get": map[string]any{"summary": "List SAML providers with secrets redacted", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "SAML provider summaries"}}, "post": map[string]any{"summary": "Create a SAML provider and generate its SP keypair when configured", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"201": "SAML provider created", "422": "Invalid SAML provider"}}},
			adminAuthAPIPath + "/saml/providers/{provider}":             map[string]any{"get": map[string]any{"summary": "Read a SAML provider with private key redacted", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "SAML provider", "404": "Provider not found"}}, "patch": map[string]any{"summary": "Update a SAML provider", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "SAML provider updated", "422": "Invalid SAML provider"}}, "delete": map[string]any{"summary": "Delete a SAML provider", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "SAML provider deleted"}}},
			adminAuthAPIPath + "/saml/providers/{provider}/test":        map[string]any{"post": map[string]any{"summary": "Test SAML metadata and service-provider certificate", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Provider test passed", "502": "Provider test failed"}}},
			adminAuthAPIPath + "/saml/providers/{provider}/identities":  map[string]any{"post": map[string]any{"summary": "Link an existing local account to a provisioned SAML identity", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"201": "External identity linked", "422": "Invalid, inactive, or conflicting identity link"}}},
			adminAuthAPIPath + "/saml/providers/{provider}/metadata":    map[string]any{"get": map[string]any{"summary": "Download SAML service-provider metadata", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "SAML metadata XML"}}},
			adminAuthAPIPath + "/saml/providers/{provider}/certificate": map[string]any{"post": map[string]any{"summary": "Regenerate or upload the SAML service-provider certificate", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Certificate updated", "422": "Invalid certificate"}}},
			"/server/auth/passkey/challenge":                            map[string]any{"post": map[string]any{"summary": "Get WebAuthn passkey authentication options", "responses": map[string]string{"200": "WebAuthn request options", "422": "Invalid request"}}},
			"/server/auth/passkey/verify":                               map[string]any{"post": map[string]any{"summary": "Verify a WebAuthn passkey response", "responses": map[string]string{"200": "Authenticated administrator or regular-user session", "401": "Passkey verification failed"}}},
			"/users/security":                                           map[string]any{"get": map[string]any{"summary": "Read current user's security settings", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "TOTP, passkey, recovery-key and active-session status", "401": "User authentication required"}}},
			"/users/security/password":                                  map[string]any{"post": map[string]any{"summary": "Change the current user's password", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Password updated", "403": "CSRF verification failed", "422": "Current password or new password is invalid"}}},
			"/users/security/sessions":                                  map[string]any{"get": map[string]any{"summary": "List current user's active sessions", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Active sessions", "401": "User authentication required"}}},
			"/users/security/sessions/{session_id}":                     map[string]any{"delete": map[string]any{"summary": "Revoke one of the current user's sessions", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Session revoked", "404": "Session not found"}}},
			"/users/security/2fa":                                       map[string]any{"get": map[string]any{"summary": "Read current user's TOTP status", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "TOTP status", "401": "User authentication required"}}},
			"/users/security/2fa/disable":                               map[string]any{"post": map[string]any{"summary": "Disable TOTP for the current user", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "TOTP disabled", "422": "Invalid password or one-time proof"}}},
			"/users/security/recovery":                                  map[string]any{"get": map[string]any{"summary": "Read current user's recovery-key status", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Recovery-key status", "401": "User authentication required"}}},
			"/users/security/recovery/regenerate":                       map[string]any{"post": map[string]any{"summary": "Regenerate current user's recovery keys", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Replacement recovery keys; acknowledgement required", "422": "Invalid password or authenticator code"}}},
			"/users/security/recovery-keys/ack":                         map[string]any{"post": map[string]any{"summary": "Acknowledge saved user recovery keys", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "MFA state updated", "410": "Acknowledgement expired"}}},
			"/users/security/passkeys":                                  map[string]any{"get": map[string]any{"summary": "List current user's passkeys", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Passkey summaries", "401": "User authentication required"}}, "post": map[string]any{"summary": "Set up or register a user passkey", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "WebAuthn options or one-time recovery keys", "422": "Invalid passkey stage"}}},
			"/users/security/passkeys/{passkey_id}":                     map[string]any{"delete": map[string]any{"summary": "Remove a current user's passkey", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Passkey revoked", "404": "Passkey not found"}}},
			clientUsersAdminAPIPath:                                     map[string]any{"get": map[string]any{"summary": "List users for the administrator CLI", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Paginated user summaries", "401": "Administrator authentication required"}}, "post": map[string]any{"summary": "Create a user invitation for the administrator CLI", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"201": "Single-use invite created", "422": "Invalid username or email"}}},
			clientUsersAdminAPIPath + "/{user_id}":                      map[string]any{"patch": map[string]any{"summary": "Suspend or unsuspend a user", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "User suspension state updated", "404": "User not found"}}},
			"/articles/search":                                          map[string]any{"get": map[string]any{"summary": "Search active articles in public groups", "responses": map[string]string{"200": "Matching public article summaries"}}},
			"/articles/{message_id}/cancel":                             map[string]any{"post": map[string]any{"summary": "Cancel an active article", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Article cancelled", "404": "Active article not found"}}},
			"/groups/{group}/senders/{action}":                          map[string]any{"post": map[string]any{"summary": "Hold or unhold a sender for a group", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Sender rule updated", "422": "Invalid sender rule"}}},
			"/audit-logs":                                               map[string]any{"get": map[string]any{"summary": "Search administrator audit events", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Filtered audit events"}}},
			"/audit-logs/export":                                        map[string]any{"get": map[string]any{"summary": "Export administrator audit events as CSV or JSON", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Audit event export"}}},
			"/server/status":                                            map[string]any{"get": map[string]any{"summary": "Read operational server status for the administrator CLI", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Operational status summary"}}},
			adminUsersAPIPath:                                           map[string]any{"get": map[string]any{"summary": "List regular users for server administrators", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Paginated user records", "400": "Invalid pagination", "401": "Administrator authentication required"}}},
			adminUserInvitesAPIPath: map[string]any{
				"get": map[string]any{
					"summary":   "List user invitation codes without their one-time secrets",
					"security":  []map[string][]string{{"adminBearer": {}}},
					"responses": map[string]string{"200": "User invite summaries", "401": "Administrator bearer token required"},
				},
				"post": map[string]any{
					"summary":  "Create a single-use user invitation bound to a username",
					"security": []map[string][]string{{"adminBearer": {}}},
					"requestBody": map[string]any{
						"required": true,
						"content": map[string]any{
							"application/json": map[string]any{
								"schema": map[string]any{
									"type":     "object",
									"required": []string{"username"},
									"properties": map[string]any{
										"username":   map[string]string{"type": "string"},
										"expires_at": map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
									},
								},
							},
						},
					},
					"responses": map[string]string{"201": "Invite details and the one-time code", "401": "Administrator bearer token required", "403": "Read-only token", "409": "Username already exists or has an active invite", "422": "Invalid invite request"},
				},
			},
			adminUserInvitesAPIPath + "/{id}": map[string]any{"get": map[string]any{"summary": "Read a user invite summary", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "User invite summary", "401": "Administrator bearer token required", "404": "Invite not found"}}, "delete": map[string]any{"summary": "Revoke an active user invite", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Invite revoked", "401": "Administrator bearer token required", "403": "Read-only token", "404": "Active invite not found"}}},
			adminNotificationsAPIPath: map[string]any{
				"get":    map[string]any{"summary": "List the administrator's notifications, newest first", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Notifications with unread state", "401": "Administrator token required"}},
				"delete": map[string]any{"summary": "Clear the administrator's notification center", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Notifications cleared", "401": "Administrator token required", "403": "Read-only token"}},
			},
			adminNotificationsAPIPath + "/ws":                     map[string]any{"get": map[string]any{"summary": "Open the administrator's live notification WebSocket", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"101": "WebSocket connection upgraded", "401": "Administrator Bearer token required", "403": "Token does not belong to the path administrator"}}},
			adminNotificationsAPIPath + "/{notification_id}/read": map[string]any{"post": map[string]any{"summary": "Mark one administrator notification as read", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Notification marked read", "401": "Administrator token required", "403": "Read-only token", "404": "Notification not found"}}},
			adminNotificationsAPIPath + "/read-all":               map[string]any{"post": map[string]any{"summary": "Mark all administrator notifications as read", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Notifications marked read", "401": "Administrator token required", "403": "Read-only token"}}},
			adminNotificationsAPIPath + "/preferences": map[string]any{
				"get":   map[string]any{"summary": "Read administrator notification preferences", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Notification preferences", "401": "Administrator token required"}},
				"patch": map[string]any{"summary": "Update administrator notification preferences", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Preferences updated", "401": "Administrator token required", "403": "Read-only token", "422": "Invalid preferences"}},
			},
			"/imports/{format}": map[string]any{"post": map[string]any{
				"summary":  "Import INN, Mailman, or mbox data",
				"security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}},
				"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
					"type": "object", "additionalProperties": false, "properties": map[string]any{
						"dry_run": map[string]string{"type": "boolean"}, "skip_errors": map[string]string{"type": "boolean"},
						"inn_spool_dir": map[string]string{"type": "string"}, "active_file": map[string]string{"type": "string"},
						"newsgroups_file": map[string]string{"type": "string"}, "peer_config_file": map[string]string{"type": "string"},
						"group_filter": map[string]string{"type": "string"}, "lists_dir": map[string]string{"type": "string"},
						"list": map[string]string{"type": "string"}, "skip_archives": map[string]string{"type": "boolean"},
						"mbox_file": map[string]string{"type": "string"}, "database_dsn": map[string]string{"type": "string"},
						"group": map[string]string{"type": "string"}, "create_group": map[string]string{"type": "boolean"},
					},
				}}}},
				"responses": map[string]string{"200": "Import counts, errors, and source-setting warnings, including peers", "422": "Invalid format or source options"},
			}},
			"/server/config/reload":        map[string]any{"post": map[string]any{"summary": "Reload the server configuration", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Configuration reload result", "422": "Configuration validation failed"}}},
			webhooksAPIPath:                map[string]any{"get": map[string]any{"summary": "List webhook endpoints", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Webhook endpoints with secrets redacted"}}, "post": map[string]any{"summary": "Create a webhook endpoint", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"201": "Webhook created"}}},
			webhooksAPIPath + "/{webhook}": map[string]any{"get": map[string]any{"summary": "Read webhook status and recent deliveries", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Webhook details"}}, "patch": map[string]any{"summary": "Update or enable a webhook", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Webhook updated"}}, "delete": map[string]any{"summary": "Delete a webhook", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Webhook deleted"}}},
			"/articles/{message_id}":       map[string]any{"get": map[string]any{"summary": "Read a public article summary", "parameters": []map[string]any{{"name": "message_id", "in": "path", "required": true, "schema": map[string]string{"type": "string"}}}, "responses": map[string]any{"200": map[string]string{"description": "Article summary"}, "404": map[string]string{"description": "Article not found"}}}},
			peersAPIPath: map[string]any{
				"get":  map[string]any{"summary": "List configured NNTP peers", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]any{"200": map[string]string{"description": "Peer summaries without credentials"}, "401": map[string]string{"description": "Administrator bearer token required"}}},
				"post": map[string]any{"summary": "Create an NNTP peer", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]any{"201": map[string]string{"description": "Peer created"}, "401": map[string]string{"description": "Administrator bearer token required"}, "422": map[string]string{"description": "Invalid peer settings"}}},
			},
			peersAPIPath + "/{peer}": map[string]any{
				"get":    map[string]any{"summary": "Read an NNTP peer", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Peer summary and connection state", "404": "Peer not found"}},
				"patch":  map[string]any{"summary": "Update an NNTP peer", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Peer updated", "403": "Read-only token", "422": "Invalid peer settings"}},
				"delete": map[string]any{"summary": "Delete an NNTP peer", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Peer deleted", "403": "Read-only token", "404": "Peer not found"}},
			},
			peersAPIPath + "/{peer}/test":                  map[string]any{"post": map[string]any{"summary": "Test NNTP connectivity and authentication", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Peer handshake succeeded", "403": "Read-only token", "422": "Peer test failed"}}},
			"/server/healthz":                              map[string]any{"get": map[string]any{"summary": "Read public-safe server health", "responses": map[string]any{"200": map[string]string{"description": "Healthy or degraded health response"}, "503": map[string]string{"description": "A critical database or disk check is unhealthy"}}}},
			"/server/privacy":                              map[string]any{"get": map[string]any{"summary": "Read privacy policy", "responses": map[string]any{"200": map[string]string{"description": "Deployment privacy settings"}}}},
			"/server/terms":                                map[string]any{"get": map[string]any{"summary": "Read terms of service", "responses": map[string]any{"200": map[string]string{"description": "Terms of service content"}}}},
			"/server/about":                                map[string]any{"get": map[string]any{"summary": "Read localized about content as Markdown source", "responses": map[string]any{"200": map[string]string{"description": "About title, localized Markdown content, and format"}}}},
			"/server/contact":                              map[string]any{"get": map[string]any{"summary": "Read contact form metadata and a fresh captcha challenge", "responses": map[string]string{"200": "Contact form metadata and captcha challenge"}}, "post": map[string]any{"summary": "Submit a contact report for review and confirmed delivery", "responses": map[string]string{"200": "Review confirmation or submission result", "422": "Invalid form or captcha response"}}},
			"/server/security":                             map[string]any{"get": map[string]any{"summary": "Read security contact and disclosure metadata", "responses": map[string]string{"200": "Security contact channels, key, policy, and report URLs"}}},
			"/server/security/policy":                      map[string]any{"get": map[string]any{"summary": "Read the vulnerability disclosure policy", "responses": map[string]string{"200": "Markdown disclosure policy"}}},
			"/server/security/thanks":                      map[string]any{"get": map[string]any{"summary": "Read the security hall of fame", "responses": map[string]string{"200": "Disclosure credits"}}},
			"/server/dpo":                                  map[string]any{"get": map[string]any{"summary": "Read the data protection officer contact", "responses": map[string]string{"200": "DPO contact and privacy URL"}}},
			"/server/help":                                 map[string]any{"get": map[string]any{"summary": "Read localized help content and registered help pages", "responses": map[string]string{"200": "Help page content and links"}}},
			"/server/help/mcp":                             map[string]any{"get": map[string]any{"summary": "Read MCP usage and tool discovery help", "responses": map[string]string{"200": "MCP endpoint aliases, authentication, tools, and project metadata"}}},
			"/server/reports/{name}":                       map[string]any{"post": map[string]any{"summary": "Accept and sanitize browser security and network reports", "parameters": []map[string]any{{"name": "name", "in": "path", "required": true, "schema": map[string]any{"type": "string", "enum": []string{"csp", "nel", "deprecation", "intervention", "crash", "error", "default"}}}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/csp-report": map[string]any{"schema": map[string]string{"type": "object"}}, "application/reports+json": map[string]any{"schema": map[string]any{"type": "array", "items": map[string]string{"type": "object"}}}, "application/json": map[string]any{"schema": map[string]string{"type": "object"}}}}, "responses": map[string]string{"204": "Report accepted without a response body", "400": "Malformed report", "415": "Unsupported report content type", "429": "Per-IP report limit exceeded"}}},
			"/server/" + cfg.AdminPath + "/reports":        map[string]any{"get": map[string]any{"summary": "List sanitized browser reports for administrators", "security": []map[string][]string{{"adminBearer": {}}}, "parameters": []map[string]any{{"name": "type", "in": "query", "schema": map[string]string{"type": "string"}}, {"name": "from", "in": "query", "schema": map[string]string{"type": "string", "format": "date"}}, {"name": "to", "in": "query", "schema": map[string]string{"type": "string", "format": "date"}}, {"name": "source", "in": "query", "schema": map[string]string{"type": "string"}}}, "responses": map[string]string{"200": "Recent sanitized report entries", "400": "Invalid filters", "401": "Administrator bearer token required"}}},
			"/server/" + cfg.AdminPath + "/reports/{type}": map[string]any{"get": map[string]any{"summary": "List sanitized browser reports of one type", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Recent sanitized report entries", "400": "Invalid filters", "401": "Administrator bearer token required"}}},
			"/server/auth/check":                           map[string]any{"get": map[string]any{"summary": "Validate an owner, operator, user, or agent bearer token", "security": []map[string][]string{{"adminBearer": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Token kind and scope", "401": "Invalid token"}}},
			"/server/mcp":                                  map[string]any{"post": map[string]any{"summary": "Execute an authenticated MCP request", "security": []map[string][]string{{"adminBearer": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "MCP JSON-RPC response", "401": "Bearer token required"}}},
			"/server/swagger":                              map[string]any{"get": map[string]any{"summary": "Read the OpenAPI JSON document", "responses": map[string]string{"200": "OpenAPI 3.1 JSON document"}}},
			"/server/graphql": map[string]any{
				"get": map[string]any{
					"summary":    "Execute a read-only GraphQL query",
					"parameters": []map[string]any{{"name": "query", "in": "query", "required": true, "schema": map[string]string{"type": "string"}}},
					"responses":  map[string]any{"200": map[string]string{"description": "GraphQL result"}},
				},
				"post": map[string]any{"summary": "Execute a read-only GraphQL query", "responses": map[string]any{"200": map[string]string{"description": "GraphQL result"}}},
			},
			"/server/auth/login": map[string]any{
				"post": map[string]any{"summary": "Authenticate an administrator or regular user", "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "required": []string{"identifier", "password"}, "properties": map[string]any{"identifier": map[string]string{"type": "string"}, "password": map[string]string{"type": "string", "format": "password"}}}}}}, "responses": map[string]any{"200": map[string]string{"description": "Bearer token or partial-session challenge"}, "401": map[string]string{"description": "Invalid credentials"}}},
			},
			"/server/preferences": map[string]any{
				"get":  map[string]any{"summary": "Read current request preferences", "responses": map[string]string{"200": "Current preferences"}},
				"post": map[string]any{"summary": "Update guest preference cookies", "responses": map[string]string{"200": "Preferences saved"}},
			},
			"/server/preferences/sync":        map[string]any{"get": map[string]any{"summary": "Export and share preferences", "responses": map[string]string{"200": "Preferences and import URL/code"}}},
			"/server/preferences/sync/import": map[string]any{"get": map[string]any{"summary": "Import preferences from a share code", "responses": map[string]string{"200": "Applied and ignored preference fields"}}},
			"/server/auth/2fa":                map[string]any{"post": map[string]any{"summary": "Complete a pending administrator or user second-factor challenge", "responses": map[string]string{"200": "Authenticated bearer token or browser session", "401": "Invalid challenge or second factor"}}},
			"/server/auth/recovery/use":       map[string]any{"post": map[string]any{"summary": "Complete a pending login with a recovery key", "responses": map[string]string{"200": "Authenticated bearer token or browser session with remaining key count", "401": "Invalid challenge or recovery key"}}},
			emailSettingsAPIPath: map[string]any{
				"get":   map[string]any{"summary": "Get outbound email settings", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]any{"200": map[string]string{"description": "SMTP settings with password redacted"}}},
				"patch": map[string]any{"summary": "Save and test outbound SMTP settings", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]any{"200": map[string]string{"description": "Settings saved and relay status returned"}, "422": map[string]string{"description": "Invalid SMTP settings"}}},
			},
			emailSettingsAPIPath + "/test": map[string]any{"post": map[string]any{"summary": "Queue a test email", "security": []map[string][]string{{"adminBearer": {}}}, "requestBody": map[string]any{"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "properties": map[string]any{"recipient": map[string]any{"type": "string", "format": "email"}}}}}}, "responses": map[string]any{"202": map[string]string{"description": "Test email accepted by SMTP with masked recipient"}, "422": map[string]string{"description": "Recipient email is required or invalid"}, "502": map[string]string{"description": "Email delivery failed"}, "503": map[string]string{"description": "SMTP is not configured"}}}},
			emailTemplatesPath:             map[string]any{"get": map[string]any{"summary": "List email templates", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]any{"200": map[string]string{"description": "Template names and custom status"}}}},
			emailTemplatesPath + "/{name}": map[string]any{
				"get": map[string]any{"summary": "Read an email template subject and body", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]any{"200": map[string]string{"description": "Template subject, body, and custom status"}, "404": map[string]string{"description": "Template not found"}}},
				"put": map[string]any{"summary": "Save a custom email template subject and body", "security": []map[string][]string{{"adminBearer": {}}}, "requestBody": emailTemplateEditorRequestBody(), "responses": map[string]any{"200": map[string]string{"description": "Template updated"}, "422": map[string]string{"description": "Invalid template"}}},
			},
			emailTemplatesPath + "/{name}/reset":   map[string]any{"post": map[string]any{"summary": "Reset a template to its embedded default", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]any{"200": map[string]string{"description": "Template reset"}}}},
			emailTemplatesPath + "/{name}/preview": map[string]any{"post": map[string]any{"summary": "Preview an email template subject and body", "security": []map[string][]string{{"adminBearer": {}}}, "requestBody": emailTemplateEditorRequestBody(), "responses": map[string]any{"200": map[string]string{"description": "Rendered subject and body"}, "422": map[string]string{"description": "Invalid template"}}}},
			emailTemplatesPath + "/{name}/test":    map[string]any{"post": map[string]any{"summary": "Send a test email rendered from a template", "security": []map[string][]string{{"adminBearer": {}}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "required": []string{"to"}, "properties": map[string]any{"to": map[string]any{"type": "string", "format": "email"}, "subject": map[string]any{"type": "string"}, "body": map[string]any{"type": "string"}}}}}}, "responses": map[string]any{"200": map[string]string{"description": "Test email sent"}, "422": map[string]string{"description": "Invalid template test values"}, "503": map[string]string{"description": "SMTP is not configured"}}}},

			"/users/tokens": map[string]any{
				"get":  map[string]any{"summary": "List the authenticated user's API tokens", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]any{"200": map[string]string{"description": "Token metadata; token secrets are redacted"}}},
				"post": map[string]any{"summary": "Create an API token", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]any{"201": map[string]string{"description": "Created token; secret returned once"}, "403": map[string]string{"description": "Token scope does not allow writes"}}},
			},
			"/users/tokens/{id}":        map[string]any{"get": map[string]any{"summary": "Read metadata for one of the authenticated user's API tokens", "security": []map[string][]string{{"userBearer": {}}}, "parameters": []map[string]any{{"name": "id", "in": "path", "required": true, "schema": map[string]string{"type": "integer"}}}, "responses": map[string]string{"200": "Token metadata with its secret hash redacted", "401": "Authentication required", "404": "Token not found"}}, "delete": map[string]any{"summary": "Revoke one of the authenticated user's API tokens", "security": []map[string][]string{{"userBearer": {}}}, "parameters": []map[string]any{{"name": "id", "in": "path", "required": true, "schema": map[string]string{"type": "integer"}}}, "responses": map[string]any{"200": map[string]string{"description": "Token revoked"}, "403": map[string]string{"description": "Token scope does not allow writes"}}}},
			"/users/tokens/{id}/rotate": map[string]any{"post": map[string]any{"summary": "Rotate one of the authenticated user's API tokens", "security": []map[string][]string{{"userBearer": {}}}, "parameters": []map[string]any{{"name": "id", "in": "path", "required": true, "schema": map[string]string{"type": "integer"}}}, "responses": map[string]any{"200": map[string]string{"description": "New token value returned once"}, "401": map[string]string{"description": "Authentication required"}, "404": map[string]string{"description": "Token not found"}}}},
			"/users/settings": map[string]any{
				"get":   map[string]any{"summary": "Get the authenticated user's account settings", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]any{"200": userAccountSettingsResponse(), "401": map[string]string{"description": "Authentication required"}}},
				"patch": map[string]any{"summary": "Partially update the authenticated user's account settings", "security": []map[string][]string{{"userBearer": {}}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": userAccountSettingsSchema(false), "example": map[string]any{"display_name": "Alex Reader", "timezone": nil}}}}, "responses": map[string]any{"200": userAccountSettingsResponse(), "400": map[string]string{"description": "Invalid request or unknown field"}, "401": map[string]string{"description": "Authentication required"}, "422": map[string]string{"description": "Account settings failed validation"}}},
			},
			"/users/settings/privacy": map[string]any{
				"get":   map[string]any{"summary": "Read the caller's privacy settings", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]string{"200": "Flat privacy settings object", "401": "Authentication required"}},
				"patch": map[string]any{"summary": "Partially update the caller's privacy settings", "security": []map[string][]string{{"userBearer": {}}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{"visibility": map[string]any{"type": "string", "enum": []string{"public", "private"}}, "show_email": map[string]string{"type": "boolean"}, "show_activity": map[string]string{"type": "boolean"}, "show_orgs": map[string]string{"type": "boolean"}, "searchable": map[string]string{"type": "boolean"}, "org_visibility": map[string]string{"type": "boolean"}}}}}}, "responses": map[string]string{"200": "Updated flat privacy settings", "400": "Unknown field or empty patch", "422": "Invalid setting"}},
			},
			"/users/settings/appearance": map[string]any{
				"get":   map[string]any{"summary": "Read the caller's appearance settings", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]string{"200": "Flat appearance settings object", "401": "Authentication required"}},
				"patch": map[string]any{"summary": "Partially update the caller's appearance settings", "security": []map[string][]string{{"userBearer": {}}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{"theme": map[string]any{"type": "string", "enum": []string{"dark", "light", "auto"}}, "font_size": map[string]any{"type": "string", "enum": []string{"small", "medium", "large"}}, "date_format": map[string]any{"type": "string", "enum": []string{"auto", "YYYY-MM-DD", "MM/DD/YYYY", "DD/MM/YYYY"}}, "time_format": map[string]any{"type": "string", "enum": []string{"auto", "12h", "24h"}}, "reduce_motion": map[string]string{"type": "boolean"}}}}}}, "responses": map[string]string{"200": "Updated flat appearance settings", "400": "Unknown field or empty patch", "422": "Invalid setting"}},
			},
			"/users/consents": map[string]any{
				"get":   map[string]any{"summary": "Read the caller's latest consent values and append-only history", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]string{"200": "Latest consent choices and history", "401": "Authentication required"}},
				"patch": map[string]any{"summary": "Append consent choices using the current server policy version", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]string{"200": "Updated choices and history", "400": "Invalid consent categories or values", "401": "Authentication required"}},
			},
			"/users/consents/import": map[string]any{"post": map[string]any{"summary": "Import the caller's percent-encoded cookie consent snapshot", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]string{"200": "Imported choices and history", "400": "Invalid cookie consent snapshot", "401": "Authentication required"}}},
			"/users/notifications": map[string]any{
				"get":    map[string]any{"summary": "Read the caller's notification history", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]string{"200": "Notifications", "401": "Authentication required"}},
				"delete": map[string]any{"summary": "Clear the caller's notification history", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]string{"200": "Notifications cleared", "401": "Authentication required"}},
			},
			"/users/notifications/ws":                     map[string]any{"get": map[string]any{"summary": "Open the caller's live notification WebSocket", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]string{"101": "WebSocket connection upgraded", "401": "User Bearer token required"}}},
			"/users/notifications/{notification_id}/read": map[string]any{"post": map[string]any{"summary": "Mark one of the caller's notifications as read", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]string{"200": "Notification updated", "404": "Notification not found"}}},
			"/users/notifications/read-all":               map[string]any{"post": map[string]any{"summary": "Mark all of the caller's notifications as read", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]string{"200": "Notifications updated", "401": "Authentication required"}}},
			"/users/notifications/preferences": map[string]any{
				"get":   map[string]any{"summary": "Read the caller's event-level notification preferences", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]string{"200": "Notification preferences with required security events locked on", "401": "Authentication required"}},
				"patch": map[string]any{"summary": "Update optional event-level notification preferences", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]string{"200": "Updated notification preferences", "400": "Invalid channel or event value", "422": "Required security event cannot be disabled"}},
			},
			userSecurityAPIPath: map[string]any{
				"get": map[string]any{"summary": "Read user security status", "responses": map[string]string{"200": "Security settings and available factors"}},
			},
			userSecurityAPIPath + "/sessions":            map[string]any{"get": map[string]any{"summary": "List the caller's active sessions", "responses": map[string]string{"200": "Active user sessions"}}},
			userSecurityAPIPath + "/2fa":                 map[string]any{"get": map[string]any{"summary": "Read authenticator enrollment status", "responses": map[string]string{"200": "Two-factor authentication status"}}},
			userSecurityAPIPath + "/2fa/start":           map[string]any{"post": map[string]any{"summary": "Start password-confirmed TOTP enrollment", "responses": map[string]string{"200": "TOTP secret, QR payload, and expiry", "422": "Current password required"}}},
			userSecurityAPIPath + "/2fa/verify":          map[string]any{"post": map[string]any{"summary": "Verify pending TOTP enrollment", "responses": map[string]string{"200": "One-time recovery keys and acknowledgement ID", "422": "Invalid or expired authenticator code"}}},
			userSecurityAPIPath + "/recovery":            map[string]any{"get": map[string]any{"summary": "Read recovery key status", "responses": map[string]string{"200": "Recovery key counts and acknowledgement state"}}},
			userSecurityAPIPath + "/password":            map[string]any{"post": map[string]any{"summary": "Change the caller's password", "responses": map[string]string{"200": "Password changed", "422": "Password or verification failed"}}},
			userSecurityAPIPath + "/2fa/disable":         map[string]any{"post": map[string]any{"summary": "Disable user two-factor authentication", "responses": map[string]string{"200": "Two-factor authentication disabled"}}},
			userSecurityAPIPath + "/recovery/regenerate": map[string]any{"post": map[string]any{"summary": "Regenerate user recovery keys", "responses": map[string]string{"200": "New recovery keys and acknowledgement ID returned once"}}},
			userSecurityAPIPath + "/recovery-keys/ack":   map[string]any{"post": map[string]any{"summary": "Acknowledge recovery keys with their one-time ID", "responses": map[string]string{"200": "Pending credential activated", "410": "Acknowledgement expired or invalid"}}},
			userPasskeysAPIPath: map[string]any{
				"get": map[string]any{"summary": "List registered user passkeys", "responses": map[string]string{"200": "Passkey metadata"}},
			},
			userPasskeysAPIPath + "/registration/start":    map[string]any{"post": map[string]any{"summary": "Start WebAuthn registration", "responses": map[string]string{"200": "Creation options and server-side challenge ID", "422": "Current password required"}}},
			userPasskeysAPIPath + "/registration/complete": map[string]any{"post": map[string]any{"summary": "Complete WebAuthn registration", "responses": map[string]string{"200": "One-time recovery keys and acknowledgement ID", "422": "Invalid passkey response"}}},
			userPasskeysAPIPath + "/{passkey_id}":          map[string]any{"delete": map[string]any{"summary": "Revoke a user passkey", "responses": map[string]string{"200": "Passkey revoked"}}},
			"/users/domains": map[string]any{
				"get":  map[string]any{"summary": "List the caller's custom domains", "responses": map[string]string{"200": "User domain records"}},
				"post": map[string]any{"summary": "Add a custom domain", "responses": map[string]string{"201": "Domain created", "422": "Invalid domain"}},
			},
			"/users/domains/{domain}":           map[string]any{"get": map[string]any{"summary": "Read custom domain status", "responses": map[string]string{"200": "Domain settings and status"}}, "delete": map[string]any{"summary": "Remove a custom domain", "responses": map[string]string{"200": "Domain removed"}}},
			"/users/domains/{domain}/dns":       map[string]any{"get": map[string]any{"summary": "Read DNS verification instructions", "responses": map[string]string{"200": "DNS record instructions"}}},
			"/users/domains/{domain}/ssl":       map[string]any{"get": map[string]any{"summary": "Read domain TLS certificate status", "responses": map[string]string{"200": "TLS status"}}, "post": map[string]any{"summary": "Request a TLS certificate", "responses": map[string]string{"202": "Certificate request queued"}}},
			"/users/domains/{domain}/verify":    map[string]any{"post": map[string]any{"summary": "Verify domain ownership", "responses": map[string]string{"200": "Verification result"}}},
			"/users/domains/{domain}/ssl/renew": map[string]any{"post": map[string]any{"summary": "Renew the domain TLS certificate", "responses": map[string]string{"202": "Certificate renewal queued"}}},
			"/orgs": map[string]any{
				"get":  map[string]any{"summary": "List visible organizations", "responses": map[string]string{"200": "Public organizations and organizations visible to the caller"}},
				"post": map[string]any{"summary": "Create an organization", "responses": map[string]string{"201": "Organization created", "422": "Invalid organization settings"}},
			},
			"/orgs/{slug}": map[string]any{
				"get":    map[string]any{"summary": "Read a visible organization profile", "responses": map[string]string{"200": "Organization profile", "404": "Organization not found or private"}},
				"patch":  map[string]any{"summary": "Update organization settings", "responses": map[string]string{"200": "Organization updated"}},
				"delete": map[string]any{"summary": "Delete an organization", "responses": map[string]string{"200": "Organization deleted"}},
			},
			"/users/avatar": map[string]any{
				"get":    map[string]any{"summary": "Read the current user's avatar URLs", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Avatar type and generated size URLs"}},
				"post":   map[string]any{"summary": "Upload a raster avatar for the current user", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Generated avatar variants", "422": "Invalid image or upload"}},
				"patch":  map[string]any{"summary": "Reset the current user's avatar to Gravatar", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Gravatar URLs", "422": "External avatar URLs are unsupported"}},
				"delete": map[string]any{"summary": "Reset the current user's avatar to Gravatar", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Gravatar URLs"}},
			},
			"/orgs/{slug}/avatar": map[string]any{
				"get":    map[string]any{"summary": "Read visible organization avatar URLs", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Organization avatar URLs", "404": "Organization not found or private"}},
				"post":   map[string]any{"summary": "Upload an organization avatar", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Generated avatar variants", "403": "Organization administrator required"}},
				"patch":  map[string]any{"summary": "Reset organization avatar to the built-in default", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Default avatar URLs"}},
				"delete": map[string]any{"summary": "Reset organization avatar to the built-in default", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Default avatar URLs"}},
			},
			"/orgs/{slug}/invites": map[string]any{
				"get":  map[string]any{"summary": "List pending organization invitations", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Pending invite metadata without token hashes or secrets", "403": "Organization owner or admin access required"}},
				"post": map[string]any{"summary": "Create and email an organization invitation", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"201": "Invitation delivered", "409": "Duplicate pending invite", "503": "Invite delivery unavailable; no invite retained"}},
			},
			"/orgs/{slug}/invites/{inviteID}":             map[string]any{"delete": map[string]any{"summary": "Revoke a pending organization invitation", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Invitation revoked", "404": "Invitation not found"}}},
			"/orgs/{slug}/security/sessions":              map[string]any{"get": map[string]any{"summary": "List active sessions for organization members", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Paginated session ID, user, activity, network, and user-agent details", "403": "Organization owner or admin access required"}}},
			"/orgs/{slug}/security/sessions/{session_id}": map[string]any{"delete": map[string]any{"summary": "End an organization member session", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"204": "Session ended", "403": "Organization role cannot end the selected session", "404": "Session not found"}}},
			"/orgs/{slug}/members/me":                     map[string]any{"delete": map[string]any{"summary": "Leave an organization", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"204": "Membership ended", "409": "Last owner must transfer ownership before leaving"}}},
			"/orgs/invite/accept/{token}":                 map[string]any{"post": map[string]any{"summary": "Accept an organization invitation", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Invitation accepted", "403": "Verified account email does not match invitation", "404": "Invitation not found or expired"}}},
			"/orgs/{slug}/settings":                       map[string]any{"get": map[string]any{"summary": "Read organization settings", "responses": map[string]string{"200": "Organization settings"}}, "patch": map[string]any{"summary": "Update organization settings", "responses": map[string]string{"200": "Organization settings updated"}}},
			"/orgs/{slug}/email":                          map[string]any{"get": map[string]any{"summary": "Read organization email and verification state", "responses": map[string]string{"200": "Organization email and verification state"}}, "put": map[string]any{"summary": "Set organization email", "responses": map[string]string{"202": "Verification link sent", "422": "Invalid email address", "503": "Email delivery unavailable"}}},
			"/orgs/{slug}/email/preferences":              map[string]any{"get": map[string]any{"summary": "Read organization email notification preferences", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Seven organization notification preferences", "403": "Organization owner or admin access required"}}, "put": map[string]any{"summary": "Replace organization email notification preferences", "security": []map[string][]string{{"userSession": {}}, {"userBearer": {}}}, "responses": map[string]string{"200": "Saved organization notification preferences", "400": "All seven preferences must be present and boolean; unknown fields are rejected", "403": "Organization owner or admin access required"}}},
			"/orgs/{slug}/members/{userID}":               map[string]any{"get": map[string]any{"summary": "Read an organization member visible to the caller", "responses": map[string]string{"200": "Member summary", "404": "Member not found or hidden"}}, "patch": map[string]any{"summary": "Update an organization member role", "responses": map[string]string{"200": "Member updated"}}, "delete": map[string]any{"summary": "Remove an organization member", "responses": map[string]string{"200": "Member removed"}}},
			"/orgs/{slug}/domains":                        map[string]any{"get": map[string]any{"summary": "List organization custom domains", "responses": map[string]string{"200": "Organization domains"}}, "post": map[string]any{"summary": "Add an organization custom domain", "responses": map[string]string{"201": "Domain created"}}},
			"/orgs/{slug}/domains/{domain}":               map[string]any{"get": map[string]any{"summary": "Read organization domain status", "responses": map[string]string{"200": "Domain status"}}, "delete": map[string]any{"summary": "Remove organization domain", "responses": map[string]string{"200": "Domain removed"}}},
			"/orgs/{slug}/domains/{domain}/dns":           map[string]any{"get": map[string]any{"summary": "Read organization domain DNS instructions", "responses": map[string]string{"200": "DNS instructions"}}},
			"/orgs/{slug}/domains/{domain}/ssl":           map[string]any{"get": map[string]any{"summary": "Read organization domain TLS status", "responses": map[string]string{"200": "TLS status"}}, "post": map[string]any{"summary": "Request organization domain TLS", "responses": map[string]string{"202": "Certificate request queued"}}},
			"/orgs/{slug}/domains/{domain}/verify":        map[string]any{"post": map[string]any{"summary": "Verify an organization domain", "responses": map[string]string{"200": "Verification result"}}},
			"/orgs/{slug}/domains/{domain}/ssl/renew":     map[string]any{"post": map[string]any{"summary": "Renew organization domain TLS", "responses": map[string]string{"202": "Certificate renewal queued"}}},
			"/orgs/{slug}/transfer":                       map[string]any{"post": map[string]any{"summary": "Transfer organization ownership", "responses": map[string]string{"200": "Transfer initiated"}}},
			"/orgs/{slug}/members":                        map[string]any{"get": map[string]any{"summary": "List visible organization members", "responses": map[string]string{"200": "Member summaries", "404": "Organization not found or private"}}, "post": map[string]any{"summary": "Add an organization member", "responses": map[string]string{"201": "Member added"}}},
			rateLimitAPIPath: map[string]any{
				"get":   map[string]any{"summary": "Read HTTP rate limit settings", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]any{"200": map[string]string{"description": "Current server rate limit settings"}, "401": map[string]string{"description": "Administrator bearer token required"}}},
				"patch": map[string]any{"summary": "Update HTTP rate limit settings", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Settings saved", "401": "Administrator bearer token required", "403": "Token scope does not allow changes", "422": "Invalid rate limit settings"}},
			},
			torAPIPath + "/validate": map[string]any{
				"post": map[string]any{"summary": "Validate Tor settings without saving", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Settings are valid", "401": "Administrator bearer token required", "422": "Settings are invalid"}},
			},
			torAPIPath: map[string]any{
				"get":   map[string]any{"summary": "Read Tor status and settings", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Tor status and settings", "401": "Administrator bearer token required"}},
				"patch": map[string]any{"summary": "Update Tor settings", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Settings saved", "401": "Administrator bearer token required", "403": "Token scope does not allow changes", "422": "Invalid settings", "503": "Tor settings could not be applied"}},
			},
			torAPIPath + "/restart":    map[string]any{"post": map[string]any{"summary": "Restart the Tor provider", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"202": "Restart accepted", "401": "Administrator authentication required", "503": "Tor management unavailable"}}},
			torAPIPath + "/regenerate": map[string]any{"post": map[string]any{"summary": "Regenerate the Tor address", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"202": "Address regeneration accepted", "401": "Administrator authentication required", "503": "Tor management unavailable"}}},
			torAPIPath + "/vanity": map[string]any{
				"get":    map[string]any{"summary": "Read Tor vanity generation status", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Vanity generation status", "401": "Administrator authentication required"}},
				"post":   map[string]any{"summary": "Start Tor vanity address generation", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"202": "Generation accepted", "401": "Administrator authentication required", "422": "Invalid generation request"}},
				"delete": map[string]any{"summary": "Cancel Tor vanity address generation", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Generation cancelled", "401": "Administrator authentication required"}},
			},
			torAPIPath + "/vanity/apply": map[string]any{"post": map[string]any{"summary": "Apply a generated Tor vanity address", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Address applied", "401": "Administrator authentication required", "422": "Address rejected"}}},
			torAPIPath + "/import":       map[string]any{"post": map[string]any{"summary": "Import Tor service keys", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"200": "Keys imported", "401": "Administrator authentication required", "422": "Keys rejected"}}},
			i2pAPIPath: map[string]any{
				"get":   map[string]any{"summary": "Read I2P status and settings", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "I2P status and settings", "401": "Administrator bearer token required"}},
				"patch": map[string]any{"summary": "Update I2P settings", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Settings saved", "401": "Administrator bearer token required", "403": "Token scope does not allow changes", "422": "Invalid settings", "503": "I2P settings could not be applied"}},
			},
			i2pAPIPath + "/validate":   map[string]any{"post": map[string]any{"summary": "Validate I2P settings without saving", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Settings are valid", "401": "Administrator bearer token required", "422": "Settings are invalid"}}},
			i2pAPIPath + "/regenerate": map[string]any{"post": map[string]any{"summary": "Regenerate the I2P address", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"202": "Address regeneration accepted", "401": "Administrator authentication required", "503": "I2P management unavailable"}}},
			i2pAPIPath + "/restart":    map[string]any{"post": map[string]any{"summary": "Restart the I2P provider", "security": []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}, "responses": map[string]string{"202": "Restart accepted", "401": "Administrator authentication required", "503": "I2P management unavailable"}}},
			geoIPAPIPath: map[string]any{
				"get":   map[string]any{"summary": "Read GeoIP country settings and presets", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]any{"200": map[string]string{"description": "GeoIP settings and operator-authored country presets"}, "401": map[string]string{"description": "Administrator bearer token required"}}},
				"patch": map[string]any{"summary": "Save GeoIP country settings and presets", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Settings saved", "401": "Administrator bearer token required", "403": "Token scope does not allow changes", "422": "Invalid GeoIP settings"}},
			},
			geoIPAPIPath + "/update": map[string]any{"post": map[string]any{"summary": "Queue the GeoIP database update task", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"202": "Update accepted", "401": "Administrator bearer token required", "403": "Token scope does not allow changes", "503": "Update task unavailable"}}},
			adminPrivacyAPIPath: map[string]any{
				"get":   map[string]any{"summary": "Read server privacy settings", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Privacy settings", "401": "Administrator bearer token required"}},
				"patch": map[string]any{"summary": "Update server privacy settings", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Settings saved", "400": "Invalid settings", "401": "Administrator bearer token required", "403": "Token scope does not allow changes"}},
			},
			"/server/" + cfg.AdminPath + "/network": map[string]any{
				"get":   map[string]any{"summary": "Read network listeners, TLS, proxy, Tor, and I2P status", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Network overview", "401": "Administrator bearer token required"}},
				"patch": map[string]any{"summary": "Update supported network settings", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Settings saved; restart_required identifies changes requiring restart", "400": "Invalid network settings", "401": "Administrator bearer token required", "403": "Token scope does not allow changes"}},
			},
			adminNotificationsPolicyAPIPath: map[string]any{
				"get":   map[string]any{"summary": "Read server-wide notification policy", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Notification policy", "401": "Administrator bearer token required"}},
				"patch": map[string]any{"summary": "Update server-wide notification policy", "security": []map[string][]string{{"adminBearer": {}}}, "responses": map[string]string{"200": "Settings saved", "400": "Invalid settings", "401": "Administrator bearer token required", "403": "Token scope does not allow changes"}},
			},
			adminSecurityReportsAPIPath: map[string]any{
				"get": map[string]any{"summary": "List security reports", "security": []map[string][]string{{"adminBearer": {}}}, "parameters": []map[string]any{{"name": "status", "in": "query", "schema": map[string]string{"type": "string"}}, {"name": "limit", "in": "query", "schema": map[string]string{"type": "integer"}}, {"name": "offset", "in": "query", "schema": map[string]string{"type": "integer"}}}, "responses": map[string]string{"200": "Paginated report metadata without encrypted bodies", "401": "Administrator bearer token required"}},
			},
			adminSecurityReportsAPIPath + "/{tracking_id}": map[string]any{
				"get":   map[string]any{"summary": "Read and decrypt one security report", "security": []map[string][]string{{"adminBearer": {}}}, "parameters": []map[string]any{{"name": "tracking_id", "in": "path", "required": true, "schema": map[string]string{"type": "string"}}}, "responses": map[string]string{"200": "Report detail", "401": "Administrator bearer token required", "404": "Report not found"}},
				"patch": map[string]any{"summary": "Update a security report", "security": []map[string][]string{{"adminBearer": {}}}, "parameters": []map[string]any{{"name": "tracking_id", "in": "path", "required": true, "schema": map[string]string{"type": "string"}}}, "responses": map[string]string{"200": "Report updated", "400": "Invalid request", "401": "Administrator bearer token required", "403": "Token scope does not allow changes", "404": "Report not found", "422": "Invalid report fields"}},
			},
			adminSecurityPolicyAPIPath: map[string]any{
				"get":    map[string]any{"summary": "Read the operator disclosure policy", "security": adminAPIAuthentication, "responses": map[string]any{"200": adminSecurityPolicyResponse(), "401": map[string]string{"description": "Administrator authentication required"}}},
				"put":    map[string]any{"summary": "Replace the operator disclosure policy", "security": adminAPIAuthentication, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "required": []string{"policy"}, "additionalProperties": false, "properties": map[string]any{"policy": map[string]any{"type": "string", "maxLength": 65536}}}}}}, "responses": map[string]any{"200": adminSecurityPolicyResponse(), "401": map[string]string{"description": "Administrator authentication required"}, "422": map[string]string{"description": "Invalid or oversized policy"}}},
				"delete": map[string]any{"summary": "Reset the operator disclosure policy", "security": adminAPIAuthentication, "responses": map[string]any{"200": adminSecurityPolicyResponse(), "401": map[string]string{"description": "Administrator authentication required"}}},
			},
			schedulerAPIPath: map[string]any{
				"get": map[string]any{"summary": "List persisted scheduled tasks", "security": []map[string][]string{{"adminSession": {}}}, "responses": map[string]any{"200": map[string]string{"description": "Scheduler task records"}, "401": map[string]string{"description": "Administrator session required"}}},
			},
			schedulerAPIPath + "/{id}": map[string]any{
				"get":   map[string]any{"summary": "Read one task and its recent execution history", "security": []map[string][]string{{"adminSession": {}}}, "responses": map[string]string{"200": "Scheduler task and recent runs", "404": "Task not found"}},
				"patch": map[string]any{"summary": "Update a task schedule or enabled state", "security": []map[string][]string{{"adminSession": {}}}, "responses": map[string]string{"200": "Settings saved", "403": "CSRF verification failed", "404": "Task not found", "422": "Invalid settings"}},
			},
			schedulerAPIPath + "/{id}/history": map[string]any{"get": map[string]any{"summary": "Read the latest 100 task executions", "security": []map[string][]string{{"adminSession": {}}}, "responses": map[string]string{"200": "Scheduler execution history", "404": "Task not found"}}},
			schedulerAPIPath + "/{id}/run":     map[string]any{"post": map[string]any{"summary": "Queue an enabled task for immediate execution", "security": []map[string][]string{{"adminSession": {}}}, "responses": map[string]string{"202": "Task accepted", "403": "CSRF verification failed", "409": "Task unavailable"}}},
			schedulerAPIPath + "/{id}/enable":  map[string]any{"post": map[string]any{"summary": "Enable a task", "security": []map[string][]string{{"adminSession": {}}}, "responses": map[string]string{"200": "Task enabled", "403": "CSRF verification failed", "422": "Task cannot be enabled"}}},
			schedulerAPIPath + "/{id}/disable": map[string]any{"post": map[string]any{"summary": "Disable an optional task", "security": []map[string][]string{{"adminSession": {}}}, "responses": map[string]string{"200": "Task disabled", "403": "CSRF verification failed", "422": "Required task cannot be disabled"}}},
			"/users":                           map[string]any{"get": map[string]any{"summary": "Read the authenticated user's profile", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]any{"200": map[string]string{"description": "Current user profile"}, "401": map[string]string{"description": "User authentication required"}}}, "patch": map[string]any{"summary": "Update the authenticated user's profile", "security": []map[string][]string{{"userBearer": {}}}, "responses": map[string]any{"200": map[string]string{"description": "Updated current user profile"}, "401": map[string]string{"description": "User authentication required"}, "422": map[string]string{"description": "Invalid profile fields"}}}},
			"/users/{username}":                map[string]any{"get": map[string]any{"summary": "Read a public user profile", "parameters": []map[string]any{{"name": "username", "in": "path", "required": true, "schema": map[string]string{"type": "string"}}}, "responses": map[string]any{"200": map[string]string{"description": "Public profile with privacy-filtered fields"}, "404": map[string]string{"description": "Profile not found or private"}}}},
		},
		"components": map[string]any{"securitySchemes": map[string]any{"adminBearer": map[string]string{"type": "http", "scheme": "bearer", "bearerFormat": "adm_*"}, "adminSession": map[string]string{"type": "apiKey", "in": "cookie", "name": cfg.AdminSessionCookie}, "metricsGrafanaBearer": map[string]string{"type": "http", "scheme": "bearer", "bearerFormat": "Grafana metrics service token"}, "metricsLokiBearer": map[string]string{"type": "http", "scheme": "bearer", "bearerFormat": "Loki metrics service token"}, "metricsPrometheusBearer": map[string]string{"type": "http", "scheme": "bearer", "bearerFormat": "Prometheus metrics service token"}, "orgBearer": map[string]string{"type": "http", "scheme": "bearer", "bearerFormat": "org_*"}, "setupBearer": map[string]string{"type": "http", "scheme": "bearer", "bearerFormat": "32 hexadecimal characters; one-time setup credential"}, "userBearer": map[string]string{"type": "http", "scheme": "bearer"}, "userSession": map[string]string{"type": "apiKey", "in": "cookie", "name": cfg.UserSessionCookie}}},
	}
	paths := document["paths"].(map[string]any)
	reportSchema := map[string]string{"type": "object"}
	reportListSchema := map[string]any{"type": "array", "items": reportSchema}
	for _, name := range []string{"csp", "nel", "default", "deprecation", "intervention", "crash", "error"} {
		content := map[string]any{}
		switch name {
		case "csp":
			content["application/csp-report"] = map[string]any{"schema": reportSchema}
			content["application/reports+json"] = map[string]any{"schema": reportListSchema}
		case "error":
			content["application/json"] = map[string]any{"schema": reportSchema}
		default:
			content["application/reports+json"] = map[string]any{"schema": reportListSchema}
		}
		paths["/server/reports/"+name] = map[string]any{
			"post": map[string]any{
				"summary":     "Accept and sanitize " + name + " browser reports",
				"requestBody": map[string]any{"required": true, "content": content},
				"responses":   map[string]string{"204": "Report accepted without a response body", "400": "Malformed report", "415": "Unsupported report content type", "429": "Per-IP report limit exceeded"},
			},
		}
	}
	adminSecurity := []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}
	userSecurity := []map[string][]string{{"userSession": {}}, {"userBearer": {}}}
	organizationAuditSecurity := []map[string][]string{{"userSession": {}}, {"userBearer": {}}, {"orgBearer": {}}, {"adminSession": {}}, {"adminBearer": {}}}
	addOperation := func(path, method, summary, success string, security []map[string][]string, errors map[string]string) {
		operations, ok := paths[path].(map[string]any)
		if !ok {
			operations = make(map[string]any)
			paths[path] = operations
		}
		responses := map[string]string{"200": success}
		for status, description := range errors {
			responses[status] = description
		}
		operation := map[string]any{"summary": summary, "responses": responses}
		if security != nil {
			operation["security"] = security
		}
		operations[method] = operation
	}
	adminPath := "/server/" + cfg.AdminPath
	adminProfilePath := adminPath + "/{admin_username}/profile"
	adminBearerSecurity := []map[string][]string{{"adminBearer": {}}}
	setupSecurity := []map[string][]string{{"setupBearer": {}}}
	addOperation(adminPath+"/restart", "post", "Request a graceful server restart", "A confirmed restart is accepted only when a supervising service manager is available; active requests are drained before process restart", adminSecurity, map[string]string{"401": "Administrator authentication required", "403": "Write-capable token or CSRF verification required", "409": "No supervising service manager is available", "422": "The typed restart confirmation is invalid"})
	addOperation(adminPath+"/nodes", "get", "List cluster nodes", "Node summaries without private IP addresses", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/nodes/api-key", "put", "Set or replace the cluster API key", "Stores only the SHA-256 hash of the global cluster API key", adminSecurity, map[string]string{"401": "Administrator authentication required", "403": "Read-only token", "422": "Invalid cluster API key"})
	addOperation(adminPath+"/nodes/api-key", "delete", "Remove the cluster API key", "Removes the global cluster API key without affecting joined nodes", adminSecurity, map[string]string{"401": "Administrator authentication required", "403": "Read-only token"})
	addOperation("/server/cluster/identity", "get", "Read cluster identity for automated join", "Returns the target process and cluster role to a caller authenticated by the cluster API key", adminBearerSecurity, map[string]string{"401": "Cluster API key authentication required"})
	addOperation(adminPath+"/nodes/tokens", "post", "Generate a one-time cluster join token", "Plaintext token returned once for a hostname-bound join", adminSecurity, map[string]string{"401": "Administrator authentication required", "403": "Read-only token", "409": "Cluster storage is not ready", "422": "Invalid join hostname"})
	addOperation(adminPath+"/nodes/join", "post", "Join an existing cluster", "Node joined using a one-time token", adminSecurity, map[string]string{"401": "Administrator authentication required", "403": "Read-only token", "409": "Cluster join prerequisites failed"})
	addOperation(adminPath+"/nodes/leave", "post", "Remove this node from the cluster", "Node removed from the local cluster registry", adminSecurity, map[string]string{"401": "Administrator authentication required", "403": "Read-only token", "409": "Node is not registered in a cluster"})
	addOperation(adminPath+"/nodes/{node}", "get", "Read cluster node details", "Node summary and latest heartbeat telemetry", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Node not found"})
	addOperation(adminPath+"/nodes/settings", "get", "Read local cluster node identity", "Current node identity settings", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/nodes/settings", "patch", "Update local cluster node identity", "Identity settings saved and local configuration reloaded", adminSecurity, map[string]string{"400": "Invalid identity settings", "401": "Administrator authentication required", "403": "Read-only token", "409": "Duplicate or immutable node identity", "500": "Identity persistence failed"})
	addOperation(adminProfilePath, "get", "Read the authenticated administrator profile", "Own username and account and notification email verification state", adminBearerSecurity, map[string]string{"401": "Administrator bearer authentication required", "404": "Administrator profile not found"})
	addOperation(adminProfilePath, "patch", "Update the authenticated administrator profile", "Updates username or email settings; address changes require current-password confirmation and may remain pending verification", adminBearerSecurity, map[string]string{"401": "Administrator bearer authentication required", "403": "Reauthentication or write scope required", "404": "Administrator profile not found", "409": "Profile conflict", "422": "Invalid profile settings", "503": "Verification email unavailable"})
	addOperation(adminProfilePath+"/password", "post", "Change the authenticated administrator password", "204 on success; preserves the current browser session and revokes every other administrator session", adminBearerSecurity, map[string]string{"401": "Administrator bearer authentication required", "403": "Current password verification failed", "404": "Administrator profile not found", "422": "Invalid password change"})
	addOperation(adminProfilePath+"/token", "get", "Read the dedicated profile token metadata", "Masked metadata for the named profile token; 404 when none exists", adminBearerSecurity, map[string]string{"401": "Administrator bearer authentication required", "404": "Administrator profile or profile token not found"})
	addOperation(adminProfilePath+"/token", "post", "Create or regenerate the dedicated profile token", "Returns the new profile token once; creates with 201 or regenerates in place with 200, preserving scope and expiry", adminBearerSecurity, map[string]string{"401": "Administrator bearer authentication required", "403": "Write scope required", "404": "Administrator profile not found", "409": "Multiple profile tokens require repair"})
	profilePasswordOperation := paths[adminProfilePath+"/password"].(map[string]any)["post"].(map[string]any)
	profilePasswordResponses := profilePasswordOperation["responses"].(map[string]string)
	delete(profilePasswordResponses, "200")
	profilePasswordResponses["204"] = "Password changed"
	profileTokenOperation := paths[adminProfilePath+"/token"].(map[string]any)["post"].(map[string]any)
	profileTokenResponses := profileTokenOperation["responses"].(map[string]string)
	profileTokenResponses["201"] = "Profile token created and shown once"
	addOperation("/server/metrics", "get", "Read Prometheus metrics", "Complete Prometheus text exposition", []map[string][]string{{"metricsPrometheusBearer": {}}}, map[string]string{"401": "Valid Prometheus metrics token required", "403": "Metrics service disabled"})
	addOperation("/server/metrics/prometheus", "get", "Read Prometheus metrics", "Complete Prometheus text exposition", []map[string][]string{{"metricsPrometheusBearer": {}}}, map[string]string{"401": "Valid Prometheus metrics token required", "403": "Metrics service disabled"})
	addOperation("/server/metrics/grafana", "get", "Read Grafana dashboard", "Importable Grafana dashboard JSON", []map[string][]string{{"metricsGrafanaBearer": {}}}, map[string]string{"401": "Valid Grafana metrics token required", "403": "Metrics service disabled"})
	addOperation("/server/metrics/loki", "get", "Read Loki delivery status", "Non-secret Loki sink delivery state", []map[string][]string{{"metricsLokiBearer": {}}}, map[string]string{"401": "Valid Loki metrics token required", "403": "Metrics service disabled"})
	addOperation(adminPath+"/setup", "get", "Read setup wizard status", "Current step and per-step done or pending status; an unacknowledged token step remains pending", setupSecurity, map[string]string{"401": "Valid setup Bearer token required"})
	addOperation(adminPath+"/setup/verify", "post", "Verify the one-time setup credential", "Setup credential accepted", setupSecurity, map[string]string{"401": "Invalid setup credential"})
	addOperation(adminPath+"/setup/recovery", "post", "Recover primary administrator credentials", "New profile token returned once", setupSecurity, map[string]string{"401": "Invalid setup credential", "409": "Credential recovery is not pending", "422": "Password does not meet policy"})
	addOperation(adminPath+"/setup/account", "post", "Create the primary administrator account", "Administrator account created", setupSecurity, map[string]string{"409": "Setup step is out of order", "422": "Invalid administrator details"})
	addOperation(adminPath+"/setup/token", "post", "Create the administrator API token", "One-time API token and next wizard step", setupSecurity, map[string]string{"409": "Setup step is out of order"})
	addOperation(adminPath+"/setup/config", "post", "Save initial server configuration", "Server configuration saved", setupSecurity, map[string]string{"409": "Setup step is out of order", "422": "Invalid configuration"})
	addOperation(adminPath+"/setup/security", "post", "Save initial security settings", "Security settings saved", setupSecurity, map[string]string{"409": "Setup step is out of order", "422": "Invalid security settings"})
	addOperation(adminPath+"/setup/totp/setup", "post", "Start setup-scoped TOTP enrollment", "TOTP secret and QR payload", setupSecurity, map[string]string{"409": "TOTP setup is unavailable"})
	addOperation(adminPath+"/setup/totp/verify", "post", "Verify setup-scoped TOTP enrollment", "One-time recovery keys and acknowledgement ID", setupSecurity, map[string]string{"422": "Invalid TOTP code"})
	addOperation(adminPath+"/setup/totp/recovery-keys/ack", "post", "Acknowledge saved setup recovery keys", "TOTP enrollment activated", setupSecurity, map[string]string{"422": "Recovery key acknowledgement is invalid"})
	addOperation(adminPath+"/setup/services", "post", "Configure optional server services", "Optional service configuration saved", setupSecurity, map[string]string{"409": "Setup step is out of order", "422": "Invalid service settings"})
	addOperation(adminPath+"/setup/complete", "post", "Complete initial server setup", "Setup token invalidated", setupSecurity, map[string]string{"409": "Setup steps are incomplete"})
	addOperation("/orgs/{slug}/tokens", "get", "List organization API tokens", "Organization token metadata without secrets", userSecurity, map[string]string{"401": "Authentication required", "403": "Organization owner or administrator required"})
	addOperation("/orgs/{slug}/tokens", "post", "Create an organization API token", "Created token secret returned once", userSecurity, map[string]string{"401": "Authentication required", "403": "Organization owner or administrator required", "422": "Invalid token settings"})
	addOperation("/orgs/{slug}/tokens/{tokenID}", "get", "Read organization API token metadata", "Organization token metadata without the token hash", userSecurity, map[string]string{"400": "Invalid token ID", "401": "Authentication required", "404": "Token not found"})
	addOperation("/orgs/{slug}/tokens/{tokenID}", "delete", "Revoke an organization API token", "Organization token revoked", userSecurity, map[string]string{"400": "Invalid token ID", "401": "Authentication required", "404": "Token not found"})
	addOperation("/orgs/{slug}/tokens/{tokenID}/rotate", "post", "Rotate an organization API token", "New token value returned once", userSecurity, map[string]string{"400": "Invalid token ID", "401": "Authentication required", "404": "Token not found"})
	addOperation("/orgs/{slug}/repos", "get", "List public organization repositories", "Public repository summaries", nil, map[string]string{"404": "Organization not found or private"})
	addOperation("/orgs/{slug}/teams", "get", "List organization teams", "Team summaries", userSecurity, map[string]string{"401": "Authentication required", "403": "Organization membership required", "404": "Organization not found"})
	addOperation("/orgs/{slug}/security/audit", "get", "List filtered organization audit events", "Paginated, organization-isolated audit events; only owners and administrators may read them", organizationAuditSecurity, map[string]string{"401": "Authentication required", "403": "Organization owner or administrator required", "404": "Organization not found"})
	addOperation("/orgs/{slug}/security/audit/export", "post", "Request an organization audit export", "Generate a bounded JSON, CSV, or PDF export and return its download URL", organizationAuditSecurity, map[string]string{"400": "Invalid export request", "401": "Authentication required", "403": "Organization owner or administrator required", "413": "Export exceeds size limits", "422": "Invalid export format or date range"})
	addOperation("/orgs/{slug}/security/audit/export/{id}", "get", "Download an organization audit export", "Download a short-lived export belonging to this organization", organizationAuditSecurity, map[string]string{"401": "Authentication required", "403": "Organization owner or administrator required", "404": "Export not found or expired"})
	addOperation("/orgs/{slug}/security/audit/retention", "get", "Read organization audit retention", "Read the per-organization audit retention period", organizationAuditSecurity, map[string]string{"401": "Authentication required", "403": "Organization owner or administrator required", "404": "Organization not found"})
	addOperation("/orgs/{slug}/security/audit/retention", "patch", "Update organization audit retention", "Set the retention period; only the organization owner may update it", organizationAuditSecurity, map[string]string{"401": "Authentication required", "403": "Only the organization owner may update retention", "422": "Retention must be at least 90 days"})
	addOperation(adminPath+"/logs", "get", "List server logs", "Available log files and metadata", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/logs/{type}", "get", "Read a server log", "Log entries for the requested log type", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Log type not found"})
	addOperation(adminPath+"/logs/{type}", "delete", "Clear a server log", "Log cleared", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Log type not found", "422": "Log type cannot be cleared"})
	addOperation(adminPath+"/logs/{type}/download", "get", "Download a server log", "Log file download", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Log type not found"})
	addOperation(adminPath+"/logs/settings", "get", "Read log format and syslog settings", "Validated log settings and allowed formats", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/logs/settings", "patch", "Update log format and syslog settings", "Settings applied by hot reload and audited", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid log settings"})
	addOperation(adminPath+"/logs/{type}/export", "get", "Export a filtered server log", "Bounded text, CEF or NDJSON attachment", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Log type not found", "413": "Export exceeds 100 MiB", "422": "Invalid filters or format"})
	addOperation(adminPath+"/logs/security/fail2ban", "get", "Generate Fail2ban rules", "Filter and jail text for operator installation", adminSecurity, map[string]string{"401": "Administrator authentication required", "409": "Fail2ban format is not selected"})
	addOperation(adminPath+"/logs/test-format", "post", "Render a sample log entry", "Deterministic sample without writing or contacting a sink", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid kind, format or custom template"})
	addOperation(adminPath+"/users", "post", "Create an activated regular-user account", "Creates a pending account and returns a one-time activation URL only when email delivery is unavailable", adminSecurity, map[string]string{"401": "Administrator authentication required", "409": "Username or email is already in use", "422": "Invalid account details", "503": "Public activation origin is not configured"})
	adminAPIPath := adminPath
	addOperation(adminPath+"/{admin_username}/profile/security/sessions", "get", "List the signed-in administrator's active sessions", "Session metadata with opaque IDs and a current-session marker; never returns credentials", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Administrator account not found"})
	addOperation(adminPath+"/{admin_username}/profile/security/sessions/{id}", "delete", "End one of the signed-in administrator's sessions", "Revoke one non-current session and audit the acting administrator", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Session not found", "409": "Current session cannot revoke itself"})
	addOperation(adminAPIPath+"/roles", "get", "List regular-user roles", "List immutable built-in and configurable custom roles", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminAPIPath+"/roles", "post", "Create a regular-user role", "Create a role with canonical regular-user permissions", adminSecurity, map[string]string{"401": "Administrator authentication required", "409": "Role name already exists", "422": "Invalid role name or permissions"})
	addOperation(adminAPIPath+"/roles/{id}", "get", "Get a regular-user role", "Read built-in or custom role details", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Role not found"})
	addOperation(adminAPIPath+"/roles/{id}", "patch", "Update a custom regular-user role", "Update the name and permission set of a custom role", adminSecurity, map[string]string{"401": "Administrator authentication required", "403": "Built-in roles are immutable", "404": "Role not found", "409": "Role name already exists", "422": "Invalid role name or permissions"})
	addOperation(adminAPIPath+"/roles/{id}", "delete", "Delete a custom regular-user role", "Reassign users transactionally to replacement_role_id and delete the custom role", adminSecurity, map[string]string{"401": "Administrator authentication required", "403": "Built-in roles are immutable", "404": "Role or replacement role not found", "422": "Replacement role is invalid"})
	addOperation(adminPath+"/moderation/users/{id}/role", "put", "Assign a regular-user role", "Assign an existing built-in or custom role to a regular user", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "User not found", "422": "Selected role does not exist"})
	addOperation(adminPath+"/moderation/users", "get", "List users for moderation", "Paginated user moderation summaries", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/moderation/users/{id}", "get", "Read a user moderation record", "Masked user details, authentication status, and recent activity", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "User not found"})
	addOperation(adminPath+"/moderation/users/{id}", "delete", "Schedule user deletion", "Disable login immediately and schedule deletion after the retention period", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "User not found", "422": "Confirmation or reason is invalid"})
	addOperation(adminPath+"/moderation/users/{id}/disable", "post", "Disable a user account", "Disable login and revoke active sessions", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "User not found"})
	addOperation(adminPath+"/moderation/users/{id}/enable", "post", "Enable a user account", "Enable login unless email verification is pending", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "User not found"})
	addOperation(adminPath+"/moderation/users/{id}/sessions/revoke", "post", "Revoke user sessions", "Revoke all active sessions for a user", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "User not found"})
	addOperation(adminPath+"/moderation/users/{id}/password-reset", "post", "Send a user a password reset link", "A single-use one-hour link is sent to the verified account email and is never returned to the administrator", adminSecurity, map[string]string{"400": "Invalid request", "401": "Administrator authentication required", "404": "User not found", "409": "The user email is not verified", "422": "Invalid audit reason", "503": "Outbound email is not configured"})
	addOperation(adminPath+"/moderation/users/{id}/2fa/disable", "post", "Disable a user's authenticator app", "Remove TOTP and recovery keys after typed username confirmation; preserve passkeys and revoke all sessions", adminSecurity, map[string]string{"400": "Invalid request", "401": "Administrator authentication required", "404": "User not found", "409": "MFA is not enabled", "422": "Username confirmation or audit reason is invalid"})
	moderationMFADisableOperation := paths[adminPath+"/moderation/users/{id}/2fa/disable"].(map[string]any)["post"].(map[string]any)
	moderationMFADisableOperation["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"confirm", "username", "reason"}, "properties": map[string]any{"confirm": map[string]any{"type": "boolean", "const": true}, "username": map[string]any{"type": "string", "minLength": 1}, "reason": map[string]any{"type": "string", "minLength": 10, "maxLength": 500}}}}}}
	moderationMFADisableOperation["responses"] = map[string]any{"200": map[string]string{"description": "Authenticator removed; passkeys remain and every session is revoked"}, "400": map[string]string{"description": "Invalid request"}, "401": map[string]string{"description": "Administrator authentication required"}, "404": map[string]string{"description": "User not found"}, "409": map[string]string{"description": "MFA is not enabled"}, "422": map[string]string{"description": "Username confirmation or audit reason is invalid"}}
	moderationPasswordResetOperation := paths[adminPath+"/moderation/users/{id}/password-reset"].(map[string]any)["post"].(map[string]any)
	moderationPasswordResetOperation["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"reason"}, "properties": map[string]any{"reason": map[string]any{"type": "string", "minLength": 10, "maxLength": 500}}}}}}
	moderationPasswordResetOperation["responses"] = map[string]any{"202": map[string]string{"description": "Password reset email sent"}, "400": map[string]string{"description": "Invalid request"}, "401": map[string]string{"description": "Administrator authentication required"}, "404": map[string]string{"description": "User not found"}, "409": map[string]string{"description": "User email is not verified"}, "422": map[string]string{"description": "Invalid audit reason"}, "503": map[string]string{"description": "Outbound email is not configured"}}
	addOperation("/server/auth/activate/{token}", "get", "Validate a direct user activation token", "Web route renders a form; API route returns generic validity without consuming the token", nil, map[string]string{"400": "Invalid web activation token", "404": "Invalid API activation token"})
	addOperation("/server/auth/activate/{token}", "post", "Activate a user account", "Web route accepts a CSRF-protected form; API route accepts JSON password and atomically consumes the activation token", nil, map[string]string{"400": "Invalid activation details", "403": "Activation form CSRF check failed", "404": "Invalid API activation token", "422": "Password requirements were not met"})
	addOperation(adminPath+"/moderation/orgs", "get", "List organizations for moderation", "Paginated organization moderation summaries", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/moderation/orgs/{org_id}", "get", "Read an organization moderation record", "Organization moderation details", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Organization not found"})
	addOperation(adminPath+"/moderation/orgs/{org_id}", "delete", "Delete an organization moderation record", "Organization deleted", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Organization not found"})
	addOperation(adminPath+"/moderation/orgs/{org_id}/disable", "post", "Disable an organization", "Organization disabled", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Organization not found"})
	addOperation(adminPath+"/moderation/orgs/{org_id}/enable", "post", "Enable an organization", "Organization enabled", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Organization not found"})
	addOperation(adminPath+"/network/blocklists", "get", "Read blocklist settings", "Blocklist configuration", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/network/blocklists", "patch", "Update blocklist settings", "Blocklist settings saved", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid settings"})
	addOperation(adminPath+"/network/blocklists/stats", "get", "Read blocklist statistics", "Blocklist counts and update status", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/network/blocklists/check/{ip}", "get", "Check an address against blocklists", "Blocklist match status", adminSecurity, map[string]string{"400": "Invalid address", "401": "Administrator authentication required"})
	addOperation(adminPath+"/network/blocklists/update", "post", "Update all blocklists", "Blocklist update accepted", adminSecurity, map[string]string{"401": "Administrator authentication required", "503": "Blocklist update unavailable"})
	addOperation(adminPath+"/network/blocklists/update/{id}", "post", "Update one blocklist", "Blocklist update accepted", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Blocklist not found"})
	addOperation(adminPath+"/network/blocklists/sources", "post", "Add a blocklist source", "Blocklist source created", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid source"})
	addOperation(adminPath+"/network/blocklists/sources/{id}", "patch", "Update a blocklist source", "Blocklist source updated", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Blocklist source not found", "422": "Invalid source"})
	addOperation(adminPath+"/network/blocklists/sources/{id}", "delete", "Remove a blocklist source", "Blocklist source removed", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Blocklist source not found"})
	addOperation(adminPath+"/announcements", "get", "Read site announcements", "The enabled state and full announcement list", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/announcements", "patch", "Replace site announcements", "The saved enabled state and full announcement list", adminSecurity, map[string]string{"400": "Invalid announcement request", "401": "Administrator authentication required", "422": "Invalid announcement settings", "503": "Announcement settings could not be saved"})
	announcementsOperation := paths[adminPath+"/announcements"].(map[string]any)["patch"].(map[string]any)
	announcementMessageSchema := map[string]any{
		"type":     "object",
		"required": []string{"id", "type", "title", "message", "dismissible"},
		"properties": map[string]any{
			"id":          map[string]string{"type": "string"},
			"type":        map[string]any{"type": "string", "enum": []string{"warning", "info", "error", "success"}},
			"title":       map[string]string{"type": "string"},
			"message":     map[string]string{"type": "string"},
			"start":       map[string]string{"type": "string", "format": "date-time"},
			"end":         map[string]string{"type": "string", "format": "date-time"},
			"dismissible": map[string]string{"type": "boolean"},
		},
	}
	announcementsSchema := map[string]any{
		"type":     "object",
		"required": []string{"enabled", "messages"},
		"properties": map[string]any{
			"enabled":  map[string]string{"type": "boolean"},
			"messages": map[string]any{"type": "array", "items": announcementMessageSchema},
		},
	}
	announcementsOperation["requestBody"] = map[string]any{
		"required": true,
		"content": map[string]any{
			"application/json": map[string]any{"schema": map[string]any{
				"type":     "object",
				"required": []string{"web"},
				"properties": map[string]any{"web": map[string]any{
					"type":       "object",
					"required":   []string{"announcements"},
					"properties": map[string]any{"announcements": announcementsSchema},
				}},
			}},
		},
	}
	addOperation(adminPath+"/footer", "get", "Read custom footer content", "The stored HTML and sanitized preview", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/footer", "patch", "Update custom footer content", "The stored HTML and sanitized preview", adminSecurity, map[string]string{"400": "Invalid footer request", "401": "Administrator authentication required", "422": "Footer HTML is invalid"})
	footerOperation := paths[adminPath+"/footer"].(map[string]any)["patch"].(map[string]any)
	footerOperation["requestBody"] = map[string]any{
		"required": true,
		"content": map[string]any{
			"application/json": map[string]any{"schema": map[string]any{
				"type":     "object",
				"required": []string{"html"},
				"properties": map[string]any{
					"html": map[string]any{"type": "string", "maxLength": 262144},
				},
			}},
		},
	}
	addOperation(adminPath+"/security/allowlist", "get", "List allowlist entries", "Allowlist entries", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/security/allowlist", "post", "Add an allowlist entry", "Allowlist entry created", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid allowlist entry"})
	addOperation(adminPath+"/security/allowlist/{id}", "delete", "Remove an allowlist entry", "Allowlist entry removed", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Allowlist entry not found"})
	addOperation(adminPath+"/security/allowlist/check/{ip}", "get", "Check an address against the allowlist", "Allowlist match status", adminSecurity, map[string]string{"400": "Invalid address", "401": "Administrator authentication required"})
	addOperation(adminPath+"/security/blocked-ips", "get", "List blocked IP addresses", "Blocked address records", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/security/blocked-ips", "post", "Block an IP address", "IP address blocked", adminSecurity, map[string]string{"401": "Administrator authentication required", "409": "An active block already exists", "422": "Invalid block settings"})
	blockedIPPost := paths[adminPath+"/security/blocked-ips"].(map[string]any)["post"].(map[string]any)
	blockedIPSchema := map[string]any{
		"type":     "object",
		"required": []string{"ip"},
		"properties": map[string]any{
			"ip":       map[string]any{"type": "string", "description": "An IP address or CIDR; normalized before storage"},
			"reason":   map[string]any{"type": "string", "maxLength": 500, "default": "manual"},
			"duration": map[string]any{"type": "string", "pattern": "^[1-9][0-9]*[mhd]$", "description": "Optional duration from 1m through 365d; omitted means permanent"},
		},
	}
	blockedIPPost["requestBody"] = map[string]any{
		"required": true,
		"content": map[string]any{
			"application/json": map[string]any{"schema": blockedIPSchema},
		},
	}
	addOperation(adminPath+"/security/blocked-ips/{ip}", "get", "Read an IP block", "IP block details", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "IP block not found"})
	addOperation(adminPath+"/security/blocked-ips/{ip}", "delete", "Release an IP block", "IP block released", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "IP block not found"})
	addOperation(adminPath+"/security/blocked-ips/{ip}", "patch", "Extend or make an IP block permanent", "IP block updated", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "IP block not found", "422": "Invalid extension"})
	addOperation(adminPath+"/security/blocked-ips/bulk", "post", "Unblock IP addresses in bulk", "Blocks released with unknown entries listed", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid bulk action"})
	addOperation(adminPath+"/security/blocked-ips/export", "get", "Export blocked IP addresses", "CSV or JSON attachment", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid export format"})
	addOperation(adminPath+"/security/blocked-ips/expired", "delete", "Remove expired IP blocks", "Expired IP blocks removed", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/updates", "get", "Read update status", "Current release channel and pending update", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/updates", "patch", "Update release settings", "Update settings saved", adminSecurity, map[string]string{"400": "Unknown setting", "401": "Administrator authentication required", "422": "Invalid settings"})
	addOperation(adminPath+"/updates/check", "post", "Check for updates", "Latest eligible release status", adminSecurity, map[string]string{"401": "Administrator authentication required", "502": "Release check failed"})
	addOperation(adminPath+"/updates/apply", "post", "Stage and apply an update", "Verified update staged and restart requested", adminSecurity, map[string]string{"401": "Administrator authentication required", "409": "No update available or server not elevated"})
	addOperation(adminPath+"/updates/dismiss", "post", "Dismiss an update banner", "Version dismissed for this administrator", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid version"})
	addOperation(adminPath+"/security/settings", "get", "Read IP-block security settings", "IP-block settings", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/security/settings", "patch", "Update security settings including account lockout thresholds", "Security settings saved", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid settings"})
	addOperation(adminPath+"/security/locked-accounts", "get", "List locked user and administrator accounts", "Locked account identifiers and expiry times", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	for _, kind := range []string{"user", "admin"} {
		addOperation(adminPath+"/security/locked-accounts/"+kind+"/{id}", "delete", "Unlock an account", "Account lock and failure history removed", adminSecurity, map[string]string{"400": "Invalid account ID", "401": "Administrator authentication required", "404": "Account lock not found"})
	}
	addOperation(adminPath+"/settings", "get", "Read server settings", "Editable server settings with secrets redacted", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/settings", "patch", "Update server settings", "Server settings saved with reload status", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid settings"})
	addOperation(adminPath+"/settings/database", "put", "Save database connection settings", "Settings take effect after restart; credentials are write-only", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid database settings", "503": "Settings could not be saved"})
	addOperation(adminPath+"/settings/database/test", "post", "Test database connection settings", "Tests a submitted connection without saving it", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Connection test failed"})
	addOperation(adminPath+"/status", "get", "Read detailed server status", "Admin-only operational status and component checks", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/stats", "get", "Read server statistics", "Request, uptime, connection, and database-pool statistics", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/admins/count", "get", "Read the aggregate administrator count", "Total administrator count without account details", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/admins/invite", "post", "Create a server administrator invitation", "Returns the invitation URL once", adminSecurity, map[string]string{"400": "Invalid invitation", "401": "Administrator authentication required"})
	adminInviteOperations := paths[adminPath+"/admins/invite"].(map[string]any)
	adminInviteCreateOperation := adminInviteOperations["post"].(map[string]any)
	adminInviteCreateOperation["requestBody"] = map[string]any{
		"required": true,
		"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"expires_at": map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
				"max_uses":   map[string]any{"type": "integer", "minimum": 0, "maximum": 100, "default": 1},
			},
		}}},
	}
	adminInviteCreateOperation["responses"] = map[string]any{
		"201": map[string]any{
			"description": "Invitation created; its URL is returned once",
			"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"required":             []string{"ok", "data"},
				"properties": map[string]any{
					"ok": map[string]any{"const": true},
					"data": map[string]any{
						"type":                 "object",
						"additionalProperties": false,
						"required":             []string{"id", "url", "expires_at", "max_uses"},
						"properties": map[string]any{
							"id":         map[string]any{"type": "string"},
							"url":        map[string]any{"type": "string", "format": "uri"},
							"expires_at": map[string]any{"type": []string{"string", "null"}, "format": "date-time"},
							"max_uses":   map[string]any{"type": "integer", "minimum": 0, "maximum": 100},
						},
					},
				},
			}}},
		},
		"400": map[string]string{"description": "Invalid invitation"},
		"401": map[string]string{"description": "Administrator authentication required"},
	}
	addOperation(adminPath+"/admins/invites", "get", "List the caller's own administrator invitations", "Invitation IDs, statuses, use counts, limits, expirations, and creation times; never URLs or token hashes", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/admins/invites/{id}", "delete", "Revoke the caller's own administrator invitation", "Invitation status is revoked; another administrator's invitation is not found", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Invitation not found or not owned by the caller"})
	addOperation(adminPath+"/admins/{username}", "delete", "Delete a non-primary administrator by known username", "Administrator access and credentials removed", adminSecurity, map[string]string{"401": "Administrator authentication required", "403": "Write-capable token or CSRF verification required", "404": "Administrator not found", "409": "Primary or current administrator cannot be deleted"})
	addOperation(adminPath+"/admins/{username}/disable", "post", "Disable a known administrator account", "Requires a 10–500 character reason; revokes sessions and tokens and returns change metadata", adminSecurity, map[string]string{"401": "Administrator authentication required", "403": "Write-capable token or CSRF verification required", "404": "Administrator not found", "409": "Current or final active administrator cannot be disabled", "422": "Invalid reason or request", "503": "Account is disabled but session cleanup must be retried"})
	addOperation(adminPath+"/admins/{username}/enable", "post", "Enable a known administrator account", "Requires a 10–500 character reason and returns change metadata", adminSecurity, map[string]string{"401": "Administrator authentication required", "403": "Write-capable token or CSRF verification required", "404": "Administrator not found", "409": "Current administrator cannot enable itself", "422": "Invalid reason or request"})
	addOperation(adminPath+"/compliance", "get", "Read compliance status", "Enabled compliance standards and checklist status", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/compliance/standards", "get", "List compliance standards", "Supported standards and enabled states", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/compliance/standards", "patch", "Update a compliance standard", "Standard state saved", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid standard setting"})
	addOperation(adminPath+"/compliance/report", "post", "Generate a compliance report", "Report generation accepted", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid report request"})
	addOperation(adminPath+"/compliance/report/{report_id}", "get", "Read compliance report status", "Queued status or immutable report snapshot", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Report not found"})
	addOperation(adminPath+"/compliance/audit", "get", "Read compliance audit events", "Filtered compliance audit events", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid audit filters"})
	addOperation(adminPath+"/compliance/breaches", "get", "List compliance breaches", "Breach records", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/compliance/breaches", "post", "Report a compliance breach", "Breach record and initial timeline event", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid breach details"})
	addOperation(adminPath+"/compliance/breaches/{breach_id}", "get", "Read a compliance breach", "Breach record and timeline", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Breach not found"})
	addOperation(adminPath+"/compliance/breaches/{breach_id}", "patch", "Update a compliance breach", "Updated breach record and timeline event", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Breach not found", "422": "Invalid update or lifecycle transition"})
	for _, action := range []string{"investigate", "contain", "notify", "resolve"} {
		addOperation(adminPath+"/compliance/breaches/{breach_id}/"+action, "post", "Breach action: "+action, "Breach lifecycle action recorded", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Breach not found", "409": "Invalid lifecycle transition", "503": "Notification delivery unavailable"})
	}
	for _, view := range []string{"affected", "timeline", "report"} {
		addOperation(adminPath+"/compliance/breaches/{breach_id}/"+view, "get", "Read breach "+view, "Breach "+view+" data", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Breach not found"})
	}
	addOperation(adminPath+"/branding", "get", "Read server branding settings", "Branding settings", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/branding", "patch", "Update server branding settings", "Branding settings saved", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid branding settings"})
	addOperation(adminPath+"/ssl", "get", "Read server TLS settings", "TLS settings with secret values redacted", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/ssl", "patch", "Update server TLS settings", "TLS settings saved", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid TLS settings"})
	addOperation(adminPath+"/metrics", "get", "Read server metrics settings", "Metrics settings with service tokens masked", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/metrics", "patch", "Update server metrics settings", "Metrics settings saved; token values are never returned", adminSecurity, map[string]string{"400": "Invalid metrics settings", "401": "Administrator authentication required", "403": "Read-only administrator token"})
	addOperation(adminPath+"/settings/cache", "get", "Read cache settings", "Connection settings with credential values omitted", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/settings/cache", "patch", "Update cache settings", "Cache settings saved; a restart is required to apply changes", adminSecurity, map[string]string{"400": "Unknown or invalid cache setting", "401": "Administrator authentication required", "403": "Read-only administrator token", "422": "Invalid cache settings"})
	addOperation(adminPath+"/url/settings", "get", "Read URL detection settings", "URL settings, detected domains, and inferred wildcard", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/url/settings", "patch", "Update URL detection settings", "URL settings saved and applied without restart", adminSecurity, map[string]string{"400": "Unknown or readonly setting", "401": "Administrator authentication required", "403": "Read-only administrator token", "422": "Invalid URL setting"})
	addOperation(adminPath+"/ssl/dns-credentials", "get", "Read DNS credential status without values", "Provider and configured variable names", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/ssl/dns-credentials", "patch", "Update encrypted DNS credentials", "Credential status without secret values", adminSecurity, map[string]string{"401": "Administrator authentication required", "403": "Current password verification failed", "422": "Invalid provider credentials"})
	addOperation(adminPath+"/ssl/renew", "post", "Force renewal of an app-managed server certificate", "Certificate renewal completed", adminSecurity, map[string]string{"401": "Administrator authentication required", "403": "Read-only token", "409": "Certificate is system-managed or user-managed", "503": "Certificate renewal failed"})
	addOperation(adminPath+"/web", "get", "Read web settings", "Web settings", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/web", "patch", "Update web settings", "Web settings saved", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid web settings"})
	addOperation(adminPath+"/web/robots", "get", "Read robots.txt settings", "Robots.txt settings", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/web/robots", "patch", "Update robots.txt settings", "Robots.txt settings saved", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid robots.txt settings"})
	addOperation(adminPath+"/web/robots/preview", "get", "Preview robots.txt", "Rendered robots.txt content", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/web/security", "get", "Read security.txt settings", "Security.txt settings", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/web/security", "patch", "Update security.txt settings", "Security.txt settings saved", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid security.txt settings"})
	addOperation(adminPath+"/web/security/preview", "get", "Preview security.txt", "Rendered security.txt content", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/web/well-known", "get", "Read well-known resource settings", "Well-known resource settings", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/web/well-known/preview/{name}", "get", "Preview a well-known resource", "Rendered resource content", adminSecurity, map[string]string{"401": "Administrator authentication required", "404": "Resource not found"})
	addOperation(adminPath+"/{admin_username}/preferences", "get", "Read administrator preferences", "Administrator preferences", adminSecurity, map[string]string{"401": "Administrator authentication required"})
	addOperation(adminPath+"/{admin_username}/preferences", "patch", "Update administrator preferences", "Administrator preferences saved", adminSecurity, map[string]string{"401": "Administrator authentication required", "422": "Invalid preferences"})
	addOperation("/server/auth/invite/user/{token}", "get", "Validate a user invitation", "Web route renders the acceptance form; API route returns validity, fixed username, and expiry without consuming the invite", nil, map[string]string{"404": "Invitation unavailable"})
	addOperation("/server/auth/invite/user/{token}", "post", "Accept a user invitation", "Web route accepts a CSRF-protected form; API route accepts JSON email and password and atomically creates the account", nil, map[string]string{"400": "Invalid account details", "404": "Invitation unavailable", "422": "Invitation details are invalid"})
	addOperation("/server/auth/invite/server/{token}", "get", "Validate a server administrator invitation", "Renders the web acceptance form or returns generic API validity without account identity", nil, map[string]string{"404": "Invitation unavailable"})
	addOperation("/server/auth/invite/server/{token}", "post", "Accept a server administrator invitation", "Creates an administrator from the CSRF-protected web form or JSON API", nil, map[string]string{"400": "Invalid account details", "404": "Invitation unavailable", "409": "Account details are unavailable"})
	addOperation("/server/auth/logout", "post", "Log out the current session", "Session ended", userSecurity, map[string]string{"401": "Authentication required"})
	addOperation("/server/auth/refresh", "post", "Refresh a web session", "Rotates the administrator or regular-user session cookie and returns its new expiry; bearer tokens cannot be refreshed", nil, map[string]string{"400": "Bearer token or ambiguous simultaneous sessions", "401": "Authentication required", "403": "CSRF verification failed"})
	addOperation("/server/auth/password/forgot", "post", "Request a password reset", "Web route accepts a form; API route accepts JSON identifier or email and returns a generic accepted response", nil, map[string]string{"400": "Invalid request", "202": "Generic reset response"})
	addOperation("/server/auth/username/forgot", "post", "Request a username reminder", "Sends a username reminder only for a matching verified account and always returns a generic response", nil, map[string]string{"400": "Invalid email address", "202": "Generic reminder response"})
	addOperation("/server/auth/password/reset", "post", "Complete a password reset", "Password changed; the one-time reset token was consumed", nil, map[string]string{"400": "Invalid request", "404": "Reset token is invalid or expired", "422": "Password does not meet requirements"})
	forcedPasswordChangePath := "/server/auth/password/change-required"
	forcedPasswordSecurity := []map[string][]string{{"adminSession": {}}, {"userSession": {}}}
	addOperation(forcedPasswordChangePath, "post", "Change an expired account password", "Restricted account session password changed and session ID rotated", forcedPasswordSecurity, map[string]string{"401": "Restricted account session required", "403": "CSRF validation failed", "422": "Password does not meet requirements or was used recently"})
	forcedPasswordOperation := paths[forcedPasswordChangePath].(map[string]any)["post"].(map[string]any)
	forcedPasswordOperation["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "required": []string{"new_password"}, "properties": map[string]any{"new_password": map[string]any{"type": "string", "minLength": 12, "maxLength": 1024}}}}}}
	addOperation("/server/auth/verify", "post", "Verify an account email address", "Email verified; the one-time verification token was consumed", nil, map[string]string{"400": "Verification token is invalid, expired, or consumed"})
	addOperation("/server/auth/register", "post", "Register a user account", "Web form or JSON API creates the account; API returns a masked email and activation status", nil, map[string]string{"400": "Invalid registration details", "409": "Account already exists", "422": "Registration details failed validation"})
	addOperation("/server/auth/ldap", "get", "List enabled LDAP login providers", "Returns provider IDs and display names for login selection", nil, map[string]string{"404": "LDAP authentication is disabled"})
	addOperation("/server/auth/ldap/{provider}", "post", "Authenticate with an LDAP provider", "Accepts username and password; returns a bearer token or a short-lived MFA challenge", nil, map[string]string{"202": "Second-factor verification required", "401": "Invalid credentials", "409": "Browser username confirmation required"})
	addOperation("/server/auth/saml/{provider}/metadata", "get", "Read SAML service-provider metadata", "SAML metadata document", nil, map[string]string{"404": "Provider not found"})
	addOperation("/users/data/export", "post", "Request a personal data export", "Export request accepted with request ID and status URL", userSecurity, map[string]string{"401": "Fresh identity verification required", "409": "An active export already exists"})
	addOperation("/users/data/export/{id}", "get", "Download a personal data export", "Encrypted personal data export", userSecurity, map[string]string{"404": "Export unavailable"})
	addOperation("/users/data/requests/{request_id}", "get", "Read a personal data request status", "Authenticated user's request state", userSecurity, map[string]string{"404": "Request not found"})
	addOperation("/users/data/delete", "post", "Request account deletion", "Deletion request accepted with request ID and status capability", userSecurity, map[string]string{"401": "Fresh identity verification required", "409": "Ownership transfer required or active request exists"})
	addOperation("/users/data/delete/{request_id}/cancel", "post", "Cancel a queued account deletion", "Deletion request cancelled", userSecurity, map[string]string{"401": "Fresh identity verification required", "404": "Queued deletion request not found"})
	addOperation("/users/reauthenticate", "post", "Verify identity for a sensitive account action", "Session-bound reauthentication proof issued", userSecurity, map[string]string{"401": "Credentials or second factor are invalid"})
	addOperation("/users/reauthenticate/passkey/challenge", "post", "Start passkey reauthentication", "Short-lived passkey challenge", userSecurity, map[string]string{"401": "Authentication required", "422": "Passkey reauthentication is unavailable"})
	addOperation("/users/{username}/followers", "get", "List public followers for a user", "Privacy-filtered follower summaries", nil, map[string]string{"404": "User not found or private"})
	addOperation("/users/{username}/following", "get", "List public users followed by a user", "Privacy-filtered following summaries", nil, map[string]string{"404": "User not found or private"})
	addOperation("/users/{username}/repos", "get", "List public repositories for a user", "Public repository summaries", nil, map[string]string{"404": "User not found or private"})
	for path, raw := range paths {
		if path == "/orgs" || path == "/orgs/{slug}" || strings.HasPrefix(path, "/orgs/{slug}/") {
			markMountedWhen(raw, "server.orgs.enabled")
		}
		if path == "/server/auth/ldap" {
			markMountedWhen(raw, "LDAP provider list enabled")
		}
		if path == "/server/auth/ldap/{provider}" {
			markMountedWhen(raw, "LDAP provider {provider} enabled")
		}
		if path == "/users" || strings.HasPrefix(path, "/users/") {
			markMountedWhen(raw, "users.enabled")
		}
		normalizeResponses(raw)
		ensurePathParameters(path, raw)
	}
	ensureOperationIDs(document)
	applyOpenAPIOperationSecurity(document)
	applyGraphQLContract(document)
	return document
}

var adminAPIAuthentication = []map[string][]string{{"adminSession": {}}, {"adminBearer": {}}}
var userAPIAuthentication = []map[string][]string{{"userSession": {}}, {"userBearer": {}}}

var openAPIOperationSecurity = map[string]map[string][]map[string][]string{
	"/server/{admin_path}/backup": {
		"get": adminAPIAuthentication, "post": adminAPIAuthentication,
	},
	"/server/{admin_path}/backup/settings": {
		"get": adminAPIAuthentication, "patch": adminAPIAuthentication,
	},
	"/server/{admin_path}/backup/test": {
		"post": adminAPIAuthentication,
	},
	"/server/{admin_path}/backup/restore": {
		"post": adminAPIAuthentication,
	},
	"/server/{admin_path}/backup/{id}": {
		"get": adminAPIAuthentication, "delete": adminAPIAuthentication,
	},
	"/server/{admin_path}/backup/{id}/download": {
		"get": adminAPIAuthentication,
	},
	"/server/{admin_path}/security/policy": {
		"get": adminAPIAuthentication, "put": adminAPIAuthentication, "delete": adminAPIAuthentication,
	},
	"/server/{admin_path}/domains": {
		"get": []map[string][]string{{"adminSession": {}}},
	},
	"/server/{admin_path}/domains/{domain}": {
		"get": []map[string][]string{{"adminSession": {}}}, "delete": []map[string][]string{{"adminSession": {}}},
	},
	"/server/{admin_path}/domains/{domain}/suspend": {
		"post": []map[string][]string{{"adminSession": {}}},
	},
	"/server/{admin_path}/domains/{domain}/unsuspend": {
		"post": []map[string][]string{{"adminSession": {}}},
	},
	"/server/{admin_path}/domains/{domain}/ssl/renew": {
		"post": []map[string][]string{{"adminSession": {}}},
	},
	"/orgs/{slug}/members": {
		"post": userAPIAuthentication,
	},
}

func adminSecurityPolicyResponse() map[string]any {
	return map[string]any{"description": "Effective disclosure policy and whether it uses the built-in default", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "required": []string{"ok", "data"}, "properties": map[string]any{"ok": map[string]string{"type": "boolean"}, "data": map[string]any{"type": "object", "required": []string{"policy", "is_default"}, "properties": map[string]any{"policy": map[string]string{"type": "string"}, "is_default": map[string]string{"type": "boolean"}}}}}}}}
}

func applyOpenAPIOperationSecurity(document map[string]any) {
	paths, _ := document["paths"].(map[string]any)
	for path, methods := range openAPIOperationSecurity {
		operations, _ := paths[path].(map[string]any)
		for method, security := range methods {
			operation, _ := operations[method].(map[string]any)
			if operation != nil {
				operation["security"] = security
			}
		}
	}
}

func applyGraphQLContract(document map[string]any) {
	paths, _ := document["paths"].(map[string]any)
	for path, raw := range paths {
		operations, _ := raw.(map[string]any)
		get, _ := operations["get"].(map[string]any)
		if get == nil {
			continue
		}
		if lenSecurityRequirements(get["security"]) > 0 && graphQLExclusions[path] == "" {
			get["x-graphql-exclude"] = "Authenticated"
		}
		if reason := graphQLExclusions[path]; reason != "" {
			get["x-graphql-exclude"] = reason
		}
		if security := graphQLAuthenticated[path]; security != nil {
			get["security"] = security
		}
		dataSchema, ok := graphqlDataSchemas[path]
		if !ok {
			continue
		}
		responses, _ := get["responses"].(map[string]any)
		response, _ := responses["200"].(map[string]any)
		if response == nil {
			continue
		}
		response["content"] = map[string]any{"application/json": map[string]any{"schema": graphqlEnvelope(dataSchema)}}
		if path == "/articles/search" {
			get["parameters"] = []map[string]any{
				{"name": "group", "in": "query", "schema": graphqlString()},
				{"name": "sender", "in": "query", "schema": graphqlString()},
				{"name": "subject", "in": "query", "schema": graphqlString()},
				{"name": "from", "in": "query", "schema": map[string]any{"type": "string", "format": "date-time"}},
				{"name": "to", "in": "query", "schema": map[string]any{"type": "string", "format": "date-time"}},
				{"name": "limit", "in": "query", "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 100}},
			}
		}
	}
}

func lenSecurityRequirements(value any) int {
	switch security := value.(type) {
	case []any:
		return len(security)
	case []map[string][]string:
		return len(security)
	default:
		return 0
	}
}

var graphQLAuthenticated = map[string][]map[string][]string{
	"/server/{admin_path}/backup/settings":  {{"adminSession": {}}, {"adminBearer": {}}},
	"/server/{admin_path}/backup/{id}":      {{"adminSession": {}}, {"adminBearer": {}}},
	"/server/{admin_path}/domains":          {{"adminSession": {}}},
	"/server/{admin_path}/domains/{domain}": {{"adminSession": {}}},
	"/server/{admin_path}/security/policy":  {{"adminSession": {}}, {"adminBearer": {}}},
	"/groups/{group}/moderation":            {{"userBearer": {}}},
	"/groups/{group}/subscribers":           {{"userBearer": {}}, {"adminBearer": {}}},
	"/orgs/{slug}/domains":                  {{"userBearer": {}}},
	"/orgs/{slug}/domains/{domain}":         {{"userBearer": {}}},
	"/orgs/{slug}/domains/{domain}/dns":     {{"userBearer": {}}},
	"/orgs/{slug}/domains/{domain}/ssl":     {{"userBearer": {}}},
	"/orgs/{slug}/email":                    {{"userBearer": {}}},
	"/orgs/{slug}/members/{userID}":         {{"userBearer": {}}},
	"/orgs/{slug}/settings":                 {{"userBearer": {}}},
	"/users/domains":                        {{"userBearer": {}}},
	"/users/domains/{domain}":               {{"userBearer": {}}},
	"/users/domains/{domain}/dns":           {{"userBearer": {}}},
	"/users/domains/{domain}/ssl":           {{"userBearer": {}}},
	"/users/security":                       {{"userBearer": {}}},
	"/users/security/2fa":                   {{"userBearer": {}}},
	"/users/security/passkeys":              {{"userBearer": {}}},
	"/users/security/recovery":              {{"userBearer": {}}},
	"/users/security/sessions":              {{"userBearer": {}}},
}

var graphQLExclusions = map[string]string{
	"/cli/binaries/{filename}":                  "Binary",
	"/server/{admin_path}/backup/{id}/download": "Binary",
	"/server/auth/activate/{token}":             "Stateful",
	"/server/auth/invite/server/{token}":        "Stateful",
	"/server/auth/invite/user/{token}":          "Stateful",
	"/server/auth/saml/{provider}/metadata":     "Document",
	"/server/contact":                           "Stateful",
	"/server/graphql":                           "Transport",
	"/server/preferences":                       "Personalized",
	"/server/preferences/sync":                  "Personalized",
	"/server/preferences/sync/import":           "Cookie write",
	"/server/swagger":                           "Document",
}

func graphqlEnvelope(data map[string]any) map[string]any {
	return map[string]any{"type": "object", "required": []string{"ok", "data"}, "properties": map[string]any{
		"ok": map[string]any{"type": "boolean"}, "data": data,
	}}
}

func graphqlString() map[string]any  { return map[string]any{"type": "string"} }
func graphqlInteger() map[string]any { return map[string]any{"type": "integer"} }
func graphqlBoolean() map[string]any { return map[string]any{"type": "boolean"} }
func graphqlArray(item map[string]any) map[string]any {
	return map[string]any{"type": "array", "items": item}
}
func graphqlMap(value map[string]any) map[string]any {
	return map[string]any{"type": "object", "additionalProperties": value}
}
func graphqlObject(properties map[string]any, required ...string) map[string]any {
	schema := map[string]any{"type": "object", "properties": properties}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

var graphqlGroupSchema = graphqlObject(map[string]any{
	"id": graphqlString(), "name": graphqlString(), "description": graphqlString(), "visibility": graphqlString(),
	"membership_moderated": graphqlBoolean(), "moderated": graphqlBoolean(), "posting_policy": graphqlString(), "reply_to": graphqlString(),
	"retention_days": graphqlInteger(), "max_message_bytes": graphqlInteger(), "allowed_mime_types": graphqlArray(graphqlString()),
	"welcome_template": graphqlString(), "goodbye_template": graphqlString(), "autoresponse_template": graphqlString(),
	"announcement_only": graphqlBoolean(), "header_prefix": graphqlString(), "footer_text": graphqlString(),
	"non_member_policy": graphqlString(), "notify_rejections": graphqlBoolean(), "default_delivery_mode": graphqlString(),
	"peering_enabled": graphqlBoolean(), "org_id": graphqlString(), "created_at": graphqlString(),
	"article_high": graphqlInteger(), "article_low": graphqlInteger(),
	"digest_settings": graphqlObject(map[string]any{"window": graphqlString(), "count_threshold": graphqlInteger(), "size_threshold_bytes": graphqlInteger()}),
}, "name")

var graphqlArticleSchema = graphqlObject(map[string]any{
	"message_id": graphqlString(), "subject": graphqlString(), "from": graphqlString(),
	"date": graphqlString(), "number": graphqlInteger(), "group": graphqlString(),
}, "message_id")

var graphqlDataSchemas = map[string]map[string]any{
	"/": graphqlObject(map[string]any{"name": graphqlString(), "version": graphqlString(), "api_version": graphqlString(), "endpoints": graphqlArray(graphqlString())}),
	"/api/autodiscover": graphqlObject(map[string]any{
		"api_version": graphqlString(), "origins": graphqlArray(graphqlObject(map[string]any{"name": graphqlString(), "url": graphqlString()})),
		"overlays":     graphqlArray(graphqlObject(map[string]any{"name": graphqlString(), "address": graphqlString()})),
		"cli_versions": graphqlObject(map[string]any{"stable": graphqlString(), "preview": graphqlString()}),
	}),
	"/articles/search":         graphqlArray(graphqlObject(map[string]any{"message_id": graphqlString(), "subject": graphqlString(), "sender": graphqlString(), "created_at": graphqlString(), "origin": graphqlString(), "state": graphqlString()})),
	"/articles/{message_id}":   graphqlObject(map[string]any{"message_id": graphqlString(), "subject": graphqlString(), "from": graphqlString(), "date": graphqlString(), "origin": graphqlString(), "state": graphqlString(), "number": graphqlInteger(), "group": graphqlString()}, "message_id"),
	"/groups":                  graphqlArray(graphqlGroupSchema),
	"/groups/{group}":          graphqlGroupSchema,
	"/groups/{group}/articles": graphqlArray(graphqlArticleSchema),
	"/orgs":                    graphqlArray(graphqlObject(map[string]any{"id": graphqlString(), "slug": graphqlString(), "name": graphqlString(), "description": graphqlString(), "website": graphqlString(), "location": graphqlString(), "visibility": graphqlString(), "default_member_role": graphqlString(), "require_2fa": graphqlBoolean(), "member_count": graphqlInteger(), "created_at": graphqlString()}, "slug", "name")),
	"/orgs/{slug}":             graphqlObject(map[string]any{"id": graphqlString(), "slug": graphqlString(), "name": graphqlString(), "description": graphqlString(), "website": graphqlString(), "location": graphqlString(), "visibility": graphqlString(), "default_member_role": graphqlString(), "require_2fa": graphqlBoolean(), "member_count": graphqlInteger(), "created_at": graphqlString()}, "slug", "name"),
	"/orgs/{slug}/members":     graphqlArray(graphqlObject(map[string]any{"user_id": graphqlString(), "username": graphqlString(), "display_name": graphqlString(), "role": graphqlString(), "profile_visibility": graphqlString(), "joined_at": graphqlString()})),
	"/orgs/{slug}/repos":       graphqlArray(graphqlObject(map[string]any{"name": graphqlString(), "description": graphqlString(), "url": graphqlString(), "stars": graphqlInteger()})),
	"/server/about":            graphqlObject(map[string]any{"title": graphqlString(), "content": graphqlString(), "format": graphqlString()}),
	"/server/auth/ldap":        graphqlArray(graphqlObject(map[string]any{"id": graphqlString(), "name": graphqlString()}, "id", "name")),
	"/server/dpo":              graphqlObject(map[string]any{"name": graphqlString(), "email": graphqlString(), "privacy_url": map[string]any{"type": []string{"string", "null"}}}),
	"/server/healthz": graphqlObject(map[string]any{
		"project": graphqlObject(map[string]any{"name": graphqlString(), "tagline": graphqlString(), "description": graphqlString()}),
		"status":  graphqlString(), "degraded_reasons": graphqlArray(graphqlString()), "pending_restart": graphqlBoolean(), "restart_reason": graphqlArray(graphqlString()),
		"version": graphqlString(), "go_version": graphqlString(),
		"build":  graphqlObject(map[string]any{"commit": graphqlString(), "date": graphqlString()}),
		"uptime": graphqlString(), "mode": graphqlString(), "timestamp": graphqlString(),
		"cluster":  graphqlObject(map[string]any{"enabled": graphqlBoolean(), "status": graphqlString(), "primary": graphqlString(), "nodes": graphqlArray(graphqlString()), "node_count": graphqlInteger(), "role": graphqlString()}),
		"features": graphqlObject(map[string]any{"tor": graphqlObject(map[string]any{"enabled": graphqlBoolean(), "running": graphqlBoolean(), "state": graphqlString(), "status": graphqlString(), "hostname": graphqlString(), "provider": graphqlString()}), "i2p": graphqlObject(map[string]any{"enabled": graphqlBoolean(), "running": graphqlBoolean(), "state": graphqlString(), "status": graphqlString(), "hostname": graphqlString(), "provider": graphqlString()}), "geoip": graphqlBoolean(), "multi_user": graphqlBoolean(), "organizations": graphqlBoolean(), "custom_domains": graphqlBoolean()}),
		"checks":   graphqlMap(map[string]any{"type": "string", "enum": []string{"ok", "degraded", "error"}}),
		"stats":    graphqlMap(graphqlInteger()),
	}),
	"/server/help":                graphqlObject(map[string]any{"title": graphqlString(), "content": graphqlString(), "pages": graphqlArray(graphqlObject(map[string]any{"title": graphqlString(), "url": graphqlString()}))}),
	"/server/help/mcp":            graphqlObject(map[string]any{"title": graphqlString(), "content": graphqlString(), "aliases": graphqlArray(graphqlString()), "tools": graphqlArray(graphqlString()), "project_name": graphqlString()}),
	"/server/privacy":             graphqlObject(map[string]any{"title": graphqlString(), "content": graphqlString(), "format": graphqlString()}),
	"/server/security":            graphqlObject(map[string]any{"contact": graphqlString(), "key": graphqlString(), "policy_url": graphqlString(), "report_url": graphqlString()}),
	"/server/security/policy":     graphqlObject(map[string]any{"title": graphqlString(), "content": graphqlString(), "format": graphqlString()}),
	"/server/security/thanks":     graphqlArray(graphqlObject(map[string]any{"name": graphqlString(), "date": graphqlString()})),
	"/server/terms":               graphqlObject(map[string]any{"title": graphqlString(), "content": graphqlString(), "format": graphqlString()}),
	"/users/{username}":           graphqlObject(map[string]any{"username": graphqlString(), "display_name": graphqlString(), "avatar": graphqlObject(map[string]any{"type": graphqlString(), "urls": graphqlMap(graphqlString())}), "bio": graphqlString(), "location": graphqlString(), "website": graphqlString(), "email": graphqlString(), "visibility": graphqlString(), "verified": graphqlBoolean(), "created_at": graphqlString()}, "username"),
	"/users/{username}/followers": graphqlArray(graphqlObject(map[string]any{"username": graphqlString(), "display_name": graphqlString()})),
	"/users/{username}/following": graphqlArray(graphqlObject(map[string]any{"username": graphqlString(), "display_name": graphqlString()})),
	"/users/{username}/repos":     graphqlArray(graphqlObject(map[string]any{"name": graphqlString(), "description": graphqlString(), "url": graphqlString(), "stars": graphqlInteger()})),
}

func ensureOperationIDs(document map[string]any) {
	paths, _ := document["paths"].(map[string]any)
	for path, rawOperations := range paths {
		operations, _ := rawOperations.(map[string]any)
		for method, rawOperation := range operations {
			operation, _ := rawOperation.(map[string]any)
			if operation == nil || operation["operationId"] != nil {
				continue
			}
			name := strings.Trim(path, "/")
			name = strings.NewReplacer("{", "_by_", "}", "", "/", "_", "-", "_", ".", "_").Replace(name)
			name = strings.ToLower(method + "_" + name)
			name = regexp.MustCompile(`[^a-z0-9_]+`).ReplaceAllString(name, "_")
			name = strings.Trim(name, "_")
			if name == "" {
				name = "api_root"
			}
			operation["operationId"] = name
		}
	}
}

func ensurePathParameters(path string, raw any) {
	operations, ok := raw.(map[string]any)
	if !ok {
		return
	}
	for _, rawOperation := range operations {
		operation, ok := rawOperation.(map[string]any)
		if !ok {
			continue
		}
		parameters, _ := operation["parameters"].([]map[string]any)
		existing := make(map[string]struct{}, len(parameters))
		for _, parameter := range parameters {
			if name, ok := parameter["name"].(string); ok {
				existing[name] = struct{}{}
			}
		}
		for _, match := range annotationPathParameterPattern.FindAllStringSubmatch(path, -1) {
			name := match[1]
			if _, exists := existing[name]; exists {
				continue
			}
			parameters = append(parameters, map[string]any{"name": name, "in": "path", "required": true, "schema": map[string]any{"type": "string"}})
		}
		if len(parameters) > 0 {
			operation["parameters"] = parameters
		}
	}
}

func normalizeResponses(raw any) {
	operations, ok := raw.(map[string]any)
	if !ok {
		return
	}
	for _, rawOperation := range operations {
		operation, ok := rawOperation.(map[string]any)
		if !ok {
			continue
		}
		switch responses := operation["responses"].(type) {
		case map[string]string:
			converted := make(map[string]any, len(responses))
			for status, description := range responses {
				converted[status] = map[string]any{"description": description}
			}
			operation["responses"] = converted
		case map[string]any:
			for status, response := range responses {
				if description, ok := response.(string); ok {
					responses[status] = map[string]any{"description": description}
					continue
				}
				if fields, ok := response.(map[string]string); ok {
					converted := make(map[string]any, len(fields))
					for key, value := range fields {
						converted[key] = value
					}
					responses[status] = converted
				}
			}
		}
	}
}

func markMountedWhen(raw any, condition string) {
	operations, ok := raw.(map[string]any)
	if !ok {
		return
	}
	for _, rawOperation := range operations {
		if operation, ok := rawOperation.(map[string]any); ok {
			operation["x-mounted-when"] = condition
		}
	}
}
