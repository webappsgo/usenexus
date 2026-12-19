# HTTP API

The current API base is `/api/v1`. The version segment comes from
`server.api_version`. Routes below are public unless the access column says
otherwise. Public read routes do not require a token.

Email verification links use the server-rendered
`/server/auth/verify/{token}` route. GET validates the one-time token and shows
a confirmation form without consuming it; the CSRF-protected POST consumes the
token and verifies the address or applies the pending account-email change.
Link scanners therefore cannot verify an address by following the link alone.

The administrator role API at `/api/v1/server/{admin_path}/roles` lists roles,
creates custom roles from the canonical `read`, `write`, `delete`, and
`moderate` permissions, and reads, updates, or deletes a role by ID. Built-in
roles are immutable. Deleting a custom role requires a
`replacement_role_id`; affected users are reassigned in the same transaction.
The server-rendered `/server/{admin_path}/roles` page supports creating and
deleting custom roles without JavaScript.

When at least one LDAP provider is enabled, `GET /api/v1/server/auth/ldap`
returns enabled provider IDs and display names. `POST
/api/v1/server/auth/ldap/{provider}` accepts a JSON `username` and `password`
and returns a bearer token for a linked account. Accounts requiring a second
factor receive a short-lived partial token; new auto-registered accounts must
confirm their username in the browser before they can authenticate through the
API. Invalid provider names and credentials share the `401 INVALID_CREDENTIALS`
response.

Every HTTP response includes an `X-Request-ID`. A valid UUID v4 supplied in
`X-Request-ID`, `X-Correlation-ID`, or `X-Trace-ID` is propagated; otherwise
the server generates one. Rate-limited requests return HTTP 429, a
`Retry-After` header, and `{"ok":false,"error":"RATE_LIMITED","message":"Too many requests"}`.
API routes do not end with `/`; a trailing slash receives a permanent redirect
to the canonical path (for example, `/api/v1/` redirects to `/api/v1`).

Administrator page settings are available at
`/api/v1/server/{admin_path}/pages`. The collection returns all settings;
individual `about`, `privacy`, `terms`, and `contact` resources support GET
and PATCH. The `about`, `privacy`, `terms`, and `help` resources support DELETE
to remove their override. POST to `/{page}/preview` returns sanitized Markdown
HTML without saving. Requests require an administrator session with CSRF
verification or a write-capable administrator bearer token for changes.
The `contact` resource returns and partially updates `enabled`,
`recipient_email`, `captcha`, and `success_message`; the recipient address is
stored as `contact.general.email`, and an invalid address returns 422.

The disclosure-policy API at `/api/v1/server/{admin_path}/security/policy`
requires an administrator session with CSRF verification or an administrator
bearer token. GET returns the effective Markdown and `is_default`; PUT accepts
`{"policy":"..."}` with a maximum of 65,536 UTF-8 bytes; DELETE restores the
built-in policy. The server-rendered editor also has a CSRF-protected Reset to
default action.

Health JSON reports project/build/runtime metadata, enabled features, cached
component checks, aggregate request statistics, and `degraded_reasons` when a
known condition reduces service health. A malformed nonempty `server.token`
adds `server_token_invalid` and reports the `server_token` check as degraded;
operator authentication fails closed until the token is corrected. Normal
operation reports `healthy`, `degraded`, or `unhealthy`; startup database
recovery reports `maintenance`. A degraded dataset leaves the endpoint at HTTP
200; a critical database or disk failure returns HTTP 503.
While database startup recovery is active, health reports `status: maintenance`
with HTTP 503 and the database check marked `error`; other API routes return the
canonical `MAINTENANCE` error and retry headers.
`/server/healthz` negotiates HTML for browsers, formatted page text for
command-line clients, and the paired API's JSON when requested. The versioned
API health route uses flat `key: value` text. `/healthz` is an optional alias
disabled by default with `healthz.root.enabled`.

## Response formats

Versioned API routes return JSON by default. They return plain text when the
request path ends in `.txt`, the request explicitly accepts `text/plain`, or
the User-Agent identifies a non-interactive HTTP client. A `.txt` suffix takes
priority over `Accept: application/json`; otherwise an explicit JSON Accept
header takes priority over HTTP-client detection. Text browsers receive plain
text from API routes. Health text uses flat `key: value` lines; other JSON
success and error responses are rendered as readable text while preserving the
HTTP status.

Frontend routes return HTML by default. `Accept: application/json` delegates
to the corresponding versioned API route, `Accept: text/html` selects HTML,
and `Accept: text/plain` selects formatted text, in that order. Without an
explicit Accept preference, HTTP tools such as curl and wget receive text,
text browsers receive server-rendered HTML with executable scripts removed,
the `usenexus-cli` client receives JSON, and browsers receive HTML. Pages under
`/server/{admin_path}` always remain HTML. Responses that vary by client add
`Vary: Accept, User-Agent`.

Examples:

```sh
curl -q -LSsf https://example.test/api/v1/server/healthz
curl -q -LSsf https://example.test/api/v1/server/healthz.txt
curl -q -LSsf -H 'Accept: application/json' https://example.test/server/healthz
curl -q -LSsf -H 'Accept: text/plain' https://example.test/groups
```

Frontend `.txt` paths are not required; smart client detection selects text.
The `.txt` suffix applies to versioned API routes.

| Method | Path | Access | Behavior |
|---|---|---|---|
| `GET` | `/api/v1` | Public groups anonymously; includes private groups for signed-in users or administrators | API name, version, OpenAPI document path, and the structured data rendered on the homepage. |
| `GET` | `/api/v1/server/about` | Public | `{title, content, format}`; `content` is localized source text from the branding entry (never rendered HTML), or the built-in About Markdown. |
| `GET` | `/api/v1/server/help` | Public | Structured help sections for the web archive, API, NNTP, accounts, and administration. |
| `GET` | `/api/v1/server/help/mcp` | Public | MCP connection help: `{enabled, url, aliases, auth, project}` for configuring an MCP client. |
| `GET` | `/api/v1/server/auth/login` | Public | Login form descriptor for API clients; `POST` on the same path authenticates administrators and regular users. |
| `GET` | `/api/v1/server/auth/register` | Public while registration is open | Registration form descriptor; unavailable when user registration is disabled or private. |
| `GET`, `POST` | `/server/auth/activate/{token}` | Public, one-time activation token | GET validates the token and renders a password form; CSRF-protected POST sets the password and consumes the token atomically. |
| `GET`, `POST` | `/server/auth/verify/{token}` | Public, one-time email-verification token | GET validates without consuming and renders a confirmation form; CSRF-protected POST consumes the token and verifies the address or applies the pending account-email change. |
| `POST` | `/api/v1/server/{admin_path}/users` | Server administrator | Creates a `pending_activation` account and returns a one-use activation URL only when email delivery is unavailable. |
| `GET` | `/api/v1/server/healthz` | Public | Public-safe project, build, runtime, feature, component-check, and aggregate request-statistics health response. Returns 503 for a critical database or disk failure and during database startup maintenance. |
| `GET` | `/api/healthz` | Public | Unversioned alias of the versioned health API. |
| `GET` | `/api/autodiscover` | Public, unversioned | Returns project/version, current API version, public origins, exposed Tor/I2P addresses, and checksum-verified CLI/agent release metadata and minimum versions. The response contains no admin path, secrets, or internal addresses. |
| `GET` | `/api/v1/cli/binaries/{filename}` | Public | Downloads a CLI release binary only when it matches the SHA-256 manifest in `DATA_DIR/cli`; otherwise returns 404. |
| `GET` | `/api/v1/server/privacy` | Public | Deployment privacy settings and disclosures. |
| `GET` | `/api/v1/server/terms` | Public | `{title, content, format}`; returns localized source text with `markdown`, `html`, or `text` format, or the built-in Markdown terms. |
| `GET` | `/api/v1/groups` | Public groups anonymously; includes private groups for signed-in users or administrators | Lists visible groups. |
| `GET` | `/api/v1/groups/{group}` | Public for public groups; signed-in user or administrator session/bearer token for private groups | Returns group settings and article watermarks. |
| `GET` | `/api/v1/groups/{group}/articles` | Public for public groups; signed-in user or administrator session/bearer token for private groups | Returns up to 100 recent article summaries. |
| `GET`, `POST`, `PATCH`, `DELETE` | `/api/v1/groups/{group}/subscriptions` | Signed-in user; group moderator for roster/removal actions | Reads own membership, requests a double-opt-in public-group subscription, updates confirmed delivery preferences, or unsubscribes/removes a member. Private-group membership is invitation-only. POST returns `202` while confirmation is pending. |
| `GET` | `/api/v1/groups/{group}/subscriptions/requests` | Assigned group moderator or server administrator | Lists paginated email-confirmed membership requests for a public group with moderated membership. Returns request ID, username, creation time, comment, and status; never exposes requester email. |
| `POST` | `/api/v1/groups/{group}/subscriptions/requests/{subscription_id}` | Assigned group moderator or server administrator | Approves or rejects a request with `{"decision":"approve"}` or `{"decision":"reject"}`; records the decision in the audit log. |
| `GET` | `/api/v1/groups/{group}/moderation` | Signed-in group moderator or server administrator | Lists pending article summaries. |
| `POST` | `/api/v1/groups/{group}/moderation/{message_id}` | Signed-in group moderator or server administrator | Approves or rejects a held article with an optional reason. |
| `GET`, `POST`, `PATCH`, `DELETE` | `/api/v1/groups/{group}/subscribers` | Signed-in group moderator or server administrator | Lists subscribers, adds an active verified user, changes delivery mode, or removes a subscriber. |
| `POST` | `/api/v1/groups/{group}/subscribers/import` | Signed-in group moderator or server administrator | Imports up to 1,000 CSV rows (`user_id,delivery_mode`, maximum 1 MiB); `?dry_run=true` validates without writing. |
| `GET` | `/api/v1/server/{admin_path}/moderation/users` | Server administrator | Lists regular users with `q`, `status`, `role`, `limit`, and `offset` filters; email addresses are masked. |
| `GET` | `/api/v1/server/{admin_path}/moderation/users/{id}` | Server administrator | Reads one user's masked profile, security status, recent login history, and daily API request totals. |
| `DELETE` | `/api/v1/server/{admin_path}/moderation/users/{id}` | Server administrator | Requires exact username confirmation and a 10–500 character reason; disables login and schedules deletion after 30 days. |
| `POST` | `/api/v1/server/{admin_path}/moderation/users/{id}/disable` | Server administrator | Disables login and revokes active sessions; accepts no request body. |
| `POST` | `/api/v1/server/{admin_path}/moderation/users/{id}/enable` | Server administrator | Enables login unless email verification is pending; accepts no request body. |
| `POST` | `/api/v1/server/{admin_path}/moderation/users/{id}/sessions/revoke` | Server administrator | Revokes all active user sessions and returns the number revoked. |
| `GET` | `/api/v1/server/{admin_path}/status` | Server administrator session or bearer token | Returns detailed operational status and component checks. |
| `GET` | `/api/v1/server/{admin_path}/stats` | Server administrator session or bearer token | Returns uptime, request and connection counts, and server/users database-pool statistics. |
| `POST` | `/api/v1/server/{admin_path}/restart` | Administrator session + CSRF, or write-capable bearer token | Requires JSON `{ "confirm": "RESTART" }` or the matching typed web form. Returns `202` with `{ "ok": true, "data": { "restarting": true } }` when a supervising service manager is available; otherwise returns `409 NO_SUPERVISOR`. Invalid confirmation returns `422`. |
| `GET` | `/api/v1/server/{admin_path}/nodes` | Server administrator bearer token | Lists cluster nodes without publishing private IP addresses. |
| `POST` | `/api/v1/server/{admin_path}/nodes/token` | Write-capable server administrator bearer token | Generates a 15-minute, one-use join token; plaintext is returned once. Requires configured shared cluster storage. |
| `POST` | `/api/v1/server/{admin_path}/nodes/join` | Write-capable server administrator bearer token | Joins this server to an existing cluster using a one-use join token. |
| `POST` | `/api/v1/server/{admin_path}/nodes/leave` | Write-capable server administrator bearer token | Removes this server from the local cluster registry. |
| `GET` | `/api/v1/server/{admin_path}/nodes/{node}` | Server administrator bearer token | Reads a node summary and its latest heartbeat telemetry without probing the remote node. |
| `GET`, `PATCH` | `/api/v1/server/{admin_path}/nodes/settings` | Server administrator bearer token; PATCH requires write scope | Reads or updates local node identity. Node ID is editable only before joining; public URLs must pass public-origin validation and a health check. |
| `GET`, `PATCH` | `/api/v1/server/{admin_path}/settings/cache` | Server administrator bearer token; PATCH requires write scope | Reads or partially updates cache settings. URL credentials and passwords are never returned; PATCH reports that a restart is required. |
| `POST` | `/api/v1/server/{admin_path}/orgs` | Server administrator | Creates an organization. |
| `POST` | `/api/v1/server/{admin_path}/orgs/invites` | Administrator session + CSRF | Creates a one-time organization creation code. |
| `GET`, `POST` | `/api/v1/server/{admin_path}/users/invites` | Server administrator bearer token | Lists invite summaries or creates a single-use invite for a fixed username. The raw code is returned only by creation. |
| `GET`, `DELETE` | `/api/v1/server/{admin_path}/users/invites/{id}` | Server administrator bearer token | Reads invite status or revokes an active invite; responses never include the code or its hash. |
| `GET`, `PATCH` | `/api/v1/server/{admin_path}/{admin_username}/profile` | Administrator bearer token belonging to the path username; PATCH requires write scope | Reads or updates the caller's own username, account email, and notification email. Address changes require the current password; account email changes also require TOTP when enabled and may remain pending email verification. |
| `POST` | `/api/v1/server/{admin_path}/{admin_username}/profile/password` | Administrator bearer token belonging to the path username with write scope | Accepts `current_password` and `new_password`; returns 204 on success, preserves the current browser session, and revokes every other administrator session. |
| `GET` | `/api/v1/server/{admin_path}/{admin_username}/profile/token` | Administrator bearer token belonging to the path username | Returns masked metadata for the dedicated `profile` token, or 404 when it does not exist. |
| `POST` | `/api/v1/server/{admin_path}/{admin_username}/profile/token` | Administrator bearer token belonging to the path username with write scope | Creates the `profile` token (201) or regenerates it in place (200), preserving scope and expiry; the new secret is returned once and other tokens are untouched. |
| `GET`, `POST` | `/api/v1/server/{admin_path}/groups/{group}/moderators` | Server administrator session; POST requires CSRF verification | Lists assigned group moderators or grants/revokes a moderator role with `{"username":"name","action":"grant|revoke"}`. Grants require an active, verified user. |
| `GET` | `/api/v1/server/{admin_path}/{admin_username}/profile/security` | Administrator session or bearer token | Reads TOTP status, registered passkey names and timestamps, and remaining recovery-key count. |
| `GET`, `PATCH` | `/api/v1/server/{admin_path}/security/auth` | Administrator bearer token; PATCH requires a write-capable token | Reads or updates session, password, MFA, and external identity-provider family settings. |
| `GET`, `POST` | `/api/v1/server/{admin_path}/security/auth/{oidc,ldap,saml}/providers` | Administrator bearer token; POST requires a write-capable token | Lists redacted providers or creates a provider. Provider secrets are encrypted at rest and omitted from responses. |
| `GET`, `PATCH`, `DELETE` | `/api/v1/server/{admin_path}/security/auth/{oidc,ldap,saml}/providers/{name}` | Administrator bearer token; mutations require a write-capable token | Reads, updates, or removes a provider. Blank credential fields on update preserve existing credentials. |
| `POST` | `/api/v1/server/{admin_path}/security/auth/{oidc,ldap,saml}/providers/{name}/test` | Write-capable administrator bearer token | Tests provider connectivity and identity mapping without returning credentials. |
| `POST` | `/api/v1/server/{admin_path}/security/auth/{oidc,ldap,saml}/providers/{name}/identities` | Write-capable administrator bearer token | Explicitly links an existing active local user or administrator to a stable external subject. Accepts `account_type`, local `username`, and `external_id`; duplicate links are rejected. |
| `GET`, `POST` | `/api/v1/server/{admin_path}/security/auth/saml/providers/{name}/metadata` and `/certificate` | Administrator bearer token; POST requires a write-capable token | Reads SAML service-provider metadata or uploads/re-generates its certificate and private key. |
| `POST` | `/api/v1/server/{admin_path}/{admin_username}/profile/security/totp/setup` | Administrator session + CSRF, or write-capable admin bearer token | Confirms the current password and returns the setup secret and QR payload. |
| `POST` | `/api/v1/server/{admin_path}/{admin_username}/profile/security/totp/verify` | Administrator session + CSRF, or write-capable admin bearer token | Verifies the authenticator code and returns recovery keys once, pending acknowledgement. |
| `POST` | `/api/v1/server/{admin_path}/{admin_username}/profile/security/recovery-keys/ack` | Administrator session + CSRF, or write-capable admin bearer token | Acknowledges saved recovery keys and completes TOTP or passkey activation, or key regeneration. |
| `POST` | `/api/v1/server/{admin_path}/{admin_username}/profile/security/totp/disable` | Administrator session + CSRF, or write-capable admin bearer token | Requires the current password and authenticator code or recovery key. |
| `POST` | `/api/v1/server/{admin_path}/{admin_username}/profile/security/totp/recovery-keys` | Administrator session + CSRF, or write-capable admin bearer token | Requires the current password and authenticator code; returns replacement recovery keys once. |
| `POST` | `/api/v1/server/{admin_path}/{admin_username}/profile/security/passkey/setup` | Administrator session + CSRF, or write-capable admin bearer token | Confirms the current password and returns WebAuthn creation options. |
| `POST` | `/api/v1/server/{admin_path}/{admin_username}/profile/security/passkey/register` | Administrator session + CSRF, or write-capable admin bearer token | Verifies the passkey attestation and returns recovery keys once, pending acknowledgement. |
| `PATCH`, `DELETE` | `/api/v1/server/{admin_path}/{admin_username}/profile/security/passkey/{id}` | Administrator session + CSRF, or write-capable admin bearer token | Renames or revokes one passkey. |
| `GET` | `/api/v1/server/{admin_path}/{admin_username}/profile/security/sessions` | Matching administrator session or bearer token | Lists the signed-in administrator's active sessions, including opaque IDs, creation and activity timestamps, IP addresses, user agents, and a current-session marker. |
| `DELETE` | `/api/v1/server/{admin_path}/{admin_username}/profile/security/sessions/{id}` | Matching administrator session + CSRF, or write-capable admin bearer token | Revokes one owned session; the current session cannot revoke itself. |
| `POST` | `/server/{admin_path}/{admin_username}/profile/security/sessions/{id}/revoke` | Matching administrator session + CSRF | Server-rendered form action to revoke one other session and return to the security page. |
| `POST` | `/api/v1/server/auth/passkey/challenge` | Public | Returns WebAuthn authentication options. |
| `POST` | `/api/v1/server/auth/passkey/verify` | Public | Verifies an authentication response and creates an administrator or regular-user session according to the credential owner. |
| `GET` | `/api/v1/users/security` | User session or bearer token | Reads the current user's TOTP, passkey, recovery-key, and session status. |
| `POST` | `/api/v1/users/security/password` | User session + CSRF, or write-capable user bearer token | Changes the password after current-password and confirmation checks. |
| `GET` | `/api/v1/users/security/sessions` | User session or bearer token | Lists the current user's active sessions. |
| `DELETE` | `/api/v1/users/security/sessions/{session_id}` | User session or bearer token | Revokes one of the current user's sessions. |
| `GET` | `/api/v1/users/security/2fa` | User session or bearer token | Reads current-user TOTP status. |
| `POST` | `/api/v1/users/security/2fa/start` | User session + CSRF, or write-capable user bearer token | Starts password-confirmed TOTP enrollment and returns the secret, QR payload, and expiry. |
| `POST` | `/api/v1/users/security/2fa/verify` | User session + CSRF, or write-capable user bearer token | Verifies the pending authenticator and returns one-time recovery keys plus an acknowledgement ID. |
| `POST` | `/api/v1/users/security/2fa/disable` | User session or bearer token | Disables TOTP after password and one-time proof. |
| `GET` | `/api/v1/users/security/recovery` | User session or bearer token | Reads recovery-key status. |
| `POST` | `/api/v1/users/security/recovery/regenerate` | User session + CSRF, or write-capable user bearer token | Rotates recovery keys and returns an acknowledgement ID. |
| `POST` | `/api/v1/users/security/recovery-keys/ack` | User session + CSRF, or write-capable user bearer token | Accepts `{ "acknowledgement_id": "…", "acknowledged": true }` and activates only the pending credential bound to that one-time ID. |
| `GET` | `/api/v1/users/security/passkeys` | User session or bearer token | Lists registered passkeys. |
| `POST` | `/api/v1/users/security/passkeys/registration/start` | User session + CSRF, or write-capable user bearer token | Starts WebAuthn registration after current-password confirmation and returns creation options and a challenge ID. |
| `POST` | `/api/v1/users/security/passkeys/registration/complete` | User session + CSRF, or write-capable user bearer token | Accepts the challenge ID, credential, and passkey name; verifies WebAuthn and returns one-time recovery keys and an acknowledgement ID. |
| `DELETE` | `/api/v1/users/security/passkeys/{passkey_id}` | User session or bearer token | Revokes a passkey owned by the current user. |
| `GET`, `POST` | `/api/v1/server/client-admin/users` | Administrator session or bearer token; POST requires CSRF or write access | Lists users or creates a single-use user invitation. |
| `PATCH` | `/api/v1/server/client-admin/users/{user_id}` | Administrator session + CSRF, or write-capable admin bearer token | Suspends or unsuspends a user. |
| `GET` | `/api/v1/server/{admin_path}/users` | Administrator session or bearer token | Lists user records with `limit` (1–100) and `offset` pagination. |
| `GET`, `PATCH` | `/api/v1/server/{admin_path}/notifications` | Administrator bearer token; PATCH requires write scope | Reads or updates server-wide notification defaults and alert thresholds; SMTP credentials are excluded and preserved. |
| `GET`, `PATCH` | `/api/v1/server/{admin_path}/network` | Administrator bearer token; PATCH requires write scope | Reads network listeners, TLS, trusted proxies, Tor, and I2P status, or updates `server.address`, `server.port`, and up to 256 `proxy.additional` entries; the response reports whether a restart is required. |
| `GET`, `DELETE` | `/api/v1/server/{admin_path}/{admin_username}/notifications` | Administrator bearer token; DELETE requires write scope | Lists the caller's newest notifications (optionally `?unread=true`) or clears their notification center. |
| `POST` | `/api/v1/server/{admin_path}/{admin_username}/notifications/{notification_id}/read` | Administrator bearer token with write scope | Marks one owned notification as read. |
| `POST` | `/api/v1/server/{admin_path}/{admin_username}/notifications/read-all` | Administrator bearer token with write scope | Marks all of the caller's notifications as read. |
| `GET`, `PATCH` | `/api/v1/server/{admin_path}/{admin_username}/notifications/preferences` | Administrator bearer token; PATCH requires write scope | Reads or updates personal notification delivery preferences. |
| `GET` | `/api/v1/server/{admin_path}/{admin_username}/notifications/ws` | Administrator bearer token | Opens the live notification WebSocket for the authenticated administrator. |
| `GET` | `/api/v1/articles/search` | Public; returns public-group articles only | Searches by group, sender, subject, and date range. |
| `POST` | `/api/v1/articles/{message_id}/cancel` | Administrator session + CSRF, or write-capable admin bearer token | Cancels an active article. |
| `POST` | `/api/v1/groups/{group}/senders/{action}` | Administrator or assigned group moderator; mutations require CSRF or write access | Holds or unholds a sender for one group. |
| `GET` | `/api/v1/audit-logs` | Administrator session or bearer token | Searches audit events with the supported filters. |
| `GET` | `/api/v1/audit-logs/export` | Administrator session or bearer token | Exports matching audit events as CSV or JSON. |
| `GET` | `/api/v1/server/status` | Administrator session or bearer token | Reads operational health status for the client. |
| `POST` | `/api/v1/server/config/reload` | Administrator session + CSRF, or write-capable admin bearer token | Reloads and validates configuration; returns applied settings and any pending restart reasons. The request has no body. |
| `POST` | `/api/v1/imports/{format}` | Administrator session + CSRF, or write-capable admin bearer token | Imports `inn`, `mailman2`, `mailman3`, or `mbox` data from relative source paths under `DATA_DIR/imports`. INN accepts an optional `peer_config_file` naming a staged `innfeed.conf`; supported peers are imported as enabled outbound peers without credentials. Mailman 3 can read list/domain/site welcome/goodbye bodies from an optional staged `mailman3-template-map.json`; template files remain confined to the import root, and source lists that normalize to the same target name are rejected. Set `dry_run: true` to validate and count without writing. Results include errors and up to 100 warnings; Mailman archive privacy and retention settings are reported without inferred target mappings. The server chooses the article spool path; source and target roots cannot be overridden. |
| `GET` | `/api/v1/articles/{messageID}` | Public for public articles; signed-in user or administrator session for private articles | Returns article metadata; the body is not included. |
| `POST` | `/api/v1/groups` | Administrator session + CSRF, or `adm_` bearer token with write access | Creates a group. Optional settings include `moderated`, `reply_to`, `retention_days`, `max_message_bytes`, `allowed_mime_types`, `welcome_template`, `goodbye_template`, `autoresponse_template`, `announcement_only`, `header_prefix`, and `footer_text`. |
| `PATCH` | `/api/v1/groups/{group}` | Administrator session + CSRF, or `adm_` bearer token with write access | Partially updates group name, description, visibility, posting and non-member policies, sender overrides, peer exchange and delivery settings, plus any mailing-list settings accepted by group creation. |
| `DELETE` | `/api/v1/groups/{group}` | Administrator session + CSRF, or `adm_` bearer token with write access | Deletes a group and its subscriptions, queued deliveries, article links, and moderation queue entries. Archived article bodies remain available only through any other groups that reference them. |
| `GET`, `POST` | `/api/v1/peers` | `adm_` Bearer token; POST requires a write-capable token | Lists configured NNTP peers without credentials or adds a peer with encrypted authentication data. |
| `GET`, `PATCH`, `DELETE` | `/api/v1/peers/{peer}` | `adm_` Bearer token; mutations require a write-capable token | Reads, updates, or removes a configured peer. |
| `POST` | `/api/v1/peers/{peer}/test` | `adm_` Bearer token with write scope | Performs a bounded NNTP greeting, optional TLS/authentication, and capabilities handshake. |
| `GET`, `POST` | `/api/v1/webhooks` | Administrator session or bearer token; POST requires CSRF or write access | Lists webhook endpoints without secrets or creates one with selected events and a signing secret. |
| `GET`, `PATCH`, `DELETE` | `/api/v1/webhooks/{webhook}` | Administrator session or bearer token; mutations require CSRF or write access | Reads status and delivery history, updates or enables an endpoint, or removes it. |
| `GET`, `PATCH` | `/api/v1/server/{admin_path}/security/ratelimit` | `adm_` Bearer token; PATCH requires a write-capable token | Reads or updates persisted per-client HTTP rate limits. |
| `GET` | `/api/v1/server/{admin_path}/security/reports` | Administrator bearer token | Lists security report metadata with optional status and limit/offset pagination; report bodies are omitted. |
| `GET`, `PATCH` | `/api/v1/server/{admin_path}/security/reports/{tracking_id}` | Administrator bearer token; PATCH requires write scope | Reads an audited, decrypted report detail or updates triage fields, including a validated CVE identifier. |
| `GET`, `PATCH` | `/api/v1/server/{admin_path}/security/settings` | Administrator session or bearer token; PATCH requires CSRF or write access | Reads or updates allowlist, blocklist, IP block, and per-account lockout settings. Lockout defaults are 5 failures in 15 minutes for a 15 minute lock, 10 in an hour for a one hour lock, and 15 in 24 hours for a permanent lock. |
| `GET`, `PATCH` | `/api/v1/server/{admin_path}/announcements` | Administrator bearer token; PATCH requires write scope | Reads or replaces `web.announcements`; invalid message IDs, types, timestamps, or time windows return `422`. Changes are persisted and applied immediately. |
| `GET`, `PATCH` | `/api/v1/server/{admin_path}/footer` | Administrator bearer token; PATCH requires write scope | Reads or saves `branding.content.footer`; PATCH accepts `{ "html": "…" }`, returns stored HTML and sanitized preview, and an empty string resets to the built-in footer. Invalid content returns `422`. |
| `GET`, `POST` | `/api/v1/server/{admin_path}/security/blocked-ips` | Administrator session or bearer token; POST requires CSRF or write access | Lists blocks or blocks an `ip` address/CIDR. POST accepts optional `reason` (default `manual`) and `duration` (`1m` through `365d`, using `m`, `h`, or `d`); omitting duration creates a permanent block. Active duplicates return `409`. |
| `GET`, `DELETE`, `PATCH` | `/api/v1/server/{admin_path}/security/blocked-ips/{ip}` | Administrator session or bearer token; mutations require CSRF or write access | Reads or releases a block; PATCH extends it by `1m`–`365d` or makes it permanent. CIDR slashes in the path are written as underscores. |
| `POST` | `/api/v1/server/{admin_path}/security/blocked-ips/bulk` | Administrator session or bearer token; POST requires CSRF or write access | Unblocks 1–500 addresses/CIDRs and reports unknown entries. |
| `GET` | `/api/v1/server/{admin_path}/security/blocked-ips/export` | Administrator session or bearer token | Downloads CSV by default or JSON with `?format=json`. |
| `DELETE` | `/api/v1/server/{admin_path}/security/blocked-ips/expired` | Administrator session or bearer token; DELETE requires CSRF or write access | Permanently purges expired, unreleased blocks; released history is retained for normal cleanup. |
| `GET` | `/api/v1/server/{admin_path}/security/locked-accounts` | Administrator session or bearer token | Lists active per-account locks with kind, opaque account ID, expiry, and permanent-lock status. |
| `DELETE` | `/api/v1/server/{admin_path}/security/locked-accounts/{kind}/{id}` | Administrator session + CSRF, or write-capable admin bearer token | Unlocks a user or administrator and clears its recorded failures. |
| `GET`, `POST` | `/api/v1/server/{admin_path}/compliance/breaches` | Server administrator; POST requires CSRF or write access | Lists or reports a breach. Creation requires occurrence/discovery timestamps, severity, type, summary, description, affected-data categories, a nonnegative affected count, and a detection method. |
| `GET`, `PATCH` | `/api/v1/server/{admin_path}/compliance/breaches/{breach_id}` | Server administrator; PATCH requires CSRF or write access | Reads a breach or changes only its forward-moving lifecycle status and containment notes. |
| `POST` | `/api/v1/server/{admin_path}/compliance/breaches/{breach_id}/{investigate,contain,notify,resolve}` | Server administrator; requires CSRF or write access | Performs the named lifecycle action and records its timeline event. |
| `GET` | `/api/v1/server/{admin_path}/compliance/breaches/{breach_id}/{affected,timeline,report}` | Server administrator | Reads aggregate affected-user counts, the event timeline, or a report. User identities are never returned. |
| `GET`, `PUT` | `/api/v1/server/{admin_path}/network/geoip` | Administrator session; PUT requires CSRF | Reads or saves GeoIP country settings and operator-authored presets. |
| `GET` | `/api/v1/server/{admin_path}/scheduler` | Administrator session | Lists persisted scheduler tasks. |
| `GET` | `/api/v1/server/{admin_path}/scheduler/{id}` | Administrator session | Reads one task and its latest 100 recorded runs. |
| `PATCH` | `/api/v1/server/{admin_path}/scheduler/{id}` | Administrator session + CSRF | Updates a task schedule and/or enabled state. Required tasks cannot be disabled. |
| `POST` | `/api/v1/server/{admin_path}/scheduler/{id}/run` | Administrator session + CSRF | Queues an enabled, registered task for immediate execution. |
| `POST` | `/api/v1/server/{admin_path}/scheduler/{id}/enable` | Administrator session + CSRF | Enables a registered task. |
| `POST` | `/api/v1/server/{admin_path}/scheduler/{id}/disable` | Administrator session + CSRF | Disables a task only when its policy permits it. |
| `GET` | `/api/v1/server/{admin_path}/scheduler/{id}/history` | Administrator session | Returns the latest 100 recorded runs for a task. |
| `GET`, `PATCH` | `/api/v1/server/{admin_path}/backup/settings` | Server administrator; PATCH requires CSRF or a write-capable bearer token | Reads or partially updates daily backup enablement/schedule, hourly incrementals, retention, derived encryption status, and import limits. Requests nest fields under `backup` and/or `import`; encryption passwords are never returned. |
| `POST` | `/api/v1/server/{admin_path}/backup/test` | Server administrator; requires CSRF or a write-capable bearer token | Verifies an existing full or incremental backup, including archive limits and SQLite integrity, without restoring it. Body: `{"backup_file":"…","password":"…"}` when encrypted. |
| `POST` | `/api/v1/server/{admin_path}/backup/restore` | Server administrator; requires CSRF or a write-capable bearer token | Verifies the archive before entering maintenance and requesting a supervised restart. Body: `{"backup_file":"…","password":"…","scheduled_backup_password":"…","confirm":"RESTORE"}`; `password` is required for encrypted archives, and `scheduled_backup_password` is separately required to set future scheduled-backup encryption. Invalid fields return `400 VALIDATION_FAILED`; missing scheduled-backup password returns `400 SCHEDULED_BACKUP_PASSWORD_REQUIRED`; rejected archives return `422`. |
| `GET`, `POST` | `/api/v1/server/{admin_path}/backup` | Server administrator; POST requires CSRF or a write-capable bearer token | Lists backup metadata or creates and verifies a backup. |
| `GET`, `DELETE` | `/api/v1/server/{admin_path}/backup/{id}` | Server administrator; DELETE requires CSRF or a write-capable bearer token | Reads backup metadata or deletes an archive when no retained incremental depends on it. |
| `GET` | `/api/v1/server/{admin_path}/backup/{id}/download` | Server administrator | Downloads a validated archive. |
| `GET` | `/api/v1/server/swagger` | Public | Returns the current OpenAPI JSON document. |
| `GET`, `POST` | `/api/v1/server/graphql` | Public | Read-only GraphQL endpoint. `GET` accepts `query`, optional `variables` JSON, and optional `operationName`; `POST` accepts a JSON request. |
| `POST` | `/api/v1/server/auth/login` | Public | Authenticates an administrator or verified, active regular user; returns a bearer token or a partial-session challenge when second-factor verification is required. |
| `POST` | `/api/v1/server/auth/2fa` | Partial-session | Completes a TOTP or passkey challenge and returns the account's bearer token. |
| `POST` | `/api/v1/server/auth/recovery/use` | Partial-session | Completes login with a one-time recovery key and returns the bearer token and remaining-key count. |
| `POST` | `/api/v1/server/auth/logout` | User or administrator bearer token | Revokes the presented bearer token and returns `{ "logged_out": true }`; it does not revoke other sessions or tokens. |
| `POST` | `/api/v1/server/auth/refresh` | Exactly one administrator or regular-user session cookie plus its CSRF token | Atomically rotates the cookie session ID, invalidates the previous ID, and returns the new `expires_at`. Bearer tokens return `400`; requests carrying both session cookies return `400 AMBIGUOUS_SESSION`. |
| `POST` | `/api/v1/server/auth/password/reset` | Public, rate-limited per source IP | Accepts a reset token and new password in JSON, consumes the token atomically, revokes existing user sessions, and never places the token in the URL. |
| `POST` | `/api/v1/server/auth/password/change-required` | Restricted administrator session with CSRF token | Applies current password policy and history, updates the password timestamp, rotates the session ID, and returns `{ "changed": true }`. |
| `POST` | `/api/v1/server/auth/verify` | Public | Consumes an email verification token and returns only `{ "verified": true }`; invalid, expired, and replayed tokens share one generic error. |
| `POST` | `/api/v1/server/auth/register` | Public, when registration mode is open | Creates a regular-user account from username, email, and password; returns a masked email and `active` or `pending_verification` status. |
| `POST` | `/api/v1/server/auth/password/forgot` | Public, rate-limited per source IP | Requests password-reset email using `identifier` or `email`; always returns a generic `202` response. |
| `POST` | `/api/v1/server/auth/username/forgot` | Public, rate-limited per source IP | Accepts an email and always returns the same generic `202` response; sends a username reminder only when a verified account matches. |
| `GET`, `POST` | `/api/v1/server/auth/activate/{token}` | Public | Validates a direct activation token without consuming it, then accepts a password to activate the account atomically. Invalid and consumed tokens share a generic `404`. |
| `GET`, `POST` | `/api/v1/server/auth/invite/user/{token}` | Public | Validates an invite without consuming it, then atomically creates the fixed-username account from email and password. |
| `POST` | `/api/v1/server/reports/{name}` | Public, rate-limited per source IP | Accepts sanitized browser reports for `csp`, `nel`, `deprecation`, `intervention`, `crash`, `error`, and `default`; returns 204 without echoing report data. |
| `GET` | `/api/v1/server/{admin_path}/reports[/{type}]` | Administrator session or bearer token | Lists recent sanitized reports with optional `type`, `from`, `to`, and `source` filters. |
| `GET` | `/api/v1/server/{admin_path}/admins/count` | Administrator session or bearer token | Returns only the aggregate administrator count; it does not list or reveal other administrator accounts. |
| `DELETE` | `/api/v1/server/{admin_path}/admins/{username}` | Administrator session with CSRF or write-capable bearer token | Deletes a known non-primary administrator and its credentials, sessions, and account-owned records. |
| `POST` | `/api/v1/server/{admin_path}/admins/{username}/disable` | Administrator session with CSRF or write-capable bearer token | Requires JSON `{ "reason": "…" }` (10–500 characters); disables the account, revokes tokens and sessions, and returns `username`, `status`, `changed`, and `active_sessions_revoked`. The final active administrator cannot be disabled. If the separate session store is unavailable, `503 CLEANUP_PENDING` reports the disabled state and the operation can be retried safely. |
| `POST` | `/api/v1/server/{admin_path}/admins/{username}/enable` | Administrator session with CSRF or write-capable bearer token | Requires JSON `{ "reason": "…" }` (10–500 characters); restores login eligibility without restoring revoked credentials and returns change metadata. |
| `POST` | `/api/v1/server/{admin_path}/admins/invite` | Administrator session with CSRF or write-capable bearer token | Accepts optional JSON `expires_at` (RFC 3339 or `null`) and `max_uses` (`0`–`100`, default `1`; `0` means unlimited). Returns `201` with `{ "id", "url", "expires_at", "max_uses" }`; the URL is returned once and only its token hash is stored. |
| `GET` | `/api/v1/server/{admin_path}/admins/invites` | Administrator session or bearer token | Lists only the caller's invites with `id`, `status`, `use_count`, `max_uses`, `expires_at`, and `created_at`; invite URLs and token hashes are never returned. |
| `DELETE` | `/api/v1/server/{admin_path}/admins/invites/{id}` | Administrator session with CSRF or write-capable bearer token | Revokes one invite created by the caller and returns `{ "id": "…", "status": "revoked" }`. Another administrator's invite returns `404`; the revoked row remains in the audit trail. |
| `GET` | `/api/v1/server/auth/invite/server/{token}` | Public | Validates an administrator invite without consuming it or revealing an account identity. |
| `POST` | `/api/v1/server/auth/invite/server/{token}` | Public | Accepts an invite with username, email, and password; consumes one use atomically and returns only a masked email. |
| `GET` | `/api/v1/users/tokens` | Regular-user bearer token | Lists the caller’s tokens with secrets redacted. |
| `POST` | `/api/v1/users/tokens` | Regular-user bearer token with `read-write` or `global` scope | Creates a token; the secret is returned once. |
| `GET` | `/api/v1/users/tokens/{id}` | Regular-user bearer token | Returns metadata for one of the caller's tokens without a token hash or secret. |
| `DELETE` | `/api/v1/users/tokens/{id}` | Regular-user bearer token with `read-write` or `global` scope | Revokes one of the caller’s tokens. |
| `GET`, `PATCH` | `/api/v1/users/settings` | Regular-user bearer token | Reads or partially updates exactly the account settings fields: display name, bio, location, HTTPS website, and nullable IANA timezone. |
| `GET`, `PATCH` | `/api/v1/users/settings/privacy` | Regular-user bearer token | Reads or partially updates the caller's flat privacy settings object. |
| `GET`, `PATCH` | `/api/v1/users/settings/appearance` | Regular-user bearer token | Reads or partially updates the caller's flat appearance settings object, including date and time formats. |
| `GET`, `PATCH` | `/api/v1/users/consents` | Regular-user bearer token | Reads the caller's latest consent values and append-only history, or records optional-category changes using the current server policy version. |
| `POST` | `/api/v1/users/consents/import` | Regular-user bearer token | Imports the caller's percent-encoded cookie consent snapshot as a user assertion; it does not prove when or how the choice was made. |
| `POST` | `/api/v1/users/reauthenticate/passkey/challenge` | Regular-user session or bearer token | Issues five-minute WebAuthn request options bound to the authenticated account and session/token fingerprint. |
| `POST` | `/api/v1/users/reauthenticate` | Regular-user session or bearer token | Verifies the password and any enrolled second factor, then stores a single-use sensitive-action proof for 15 minutes. Passkey proof must include the challenge ID and WebAuthn assertion response. |
| `POST` | `/api/v1/users/data/export` | Regular-user session or bearer token with fresh reauthentication proof | Queues an owner-scoped export; returns `202` with `request_id` and `status_url`. An existing active request is returned rather than duplicated. |
| `GET` | `/api/v1/users/data/requests/{request_id}` | Requesting user's session or bearer token | Reads only the caller's export/deletion state; ready exports include a download URL and expiry, while failures expose only a stable error code. |
| `GET` | `/api/v1/users/data/export/{id}` | Requesting user's session or bearer token | Downloads the encrypted-at-rest JSON export while ready and before its seven-day expiry. |
| `POST` | `/api/v1/users/data/delete` | Regular-user session or bearer token with fresh reauthentication proof | Requires `{ "confirm": true }`; returns `202` and a one-time status capability. Organization owners receive `409 ORG_OWNERSHIP_TRANSFER_REQUIRED`; deletion has a 24-hour cancellation period. |
| `POST` | `/api/v1/users/data/delete/{request_id}/cancel` | Requesting user's session or bearer token with fresh reauthentication proof | Cancels a queued deletion during the 24-hour cooling-off period. |
| `GET`, `DELETE` | `/api/v1/users/notifications` | Regular-user bearer token | Reads the caller's notification history or clears it; security events remain in the audit log. |
| `POST` | `/api/v1/users/notifications/{notification_id}/read` | Regular-user bearer token with write scope | Marks one of the caller's notifications as read. |
| `POST` | `/api/v1/users/notifications/read-all` | Regular-user bearer token with write scope | Marks all of the caller's notifications as read. |
| `GET`, `PATCH` | `/api/v1/users/notifications/preferences` | Regular-user bearer token | Reads or updates event-level WebUI and Email preferences; required security events remain enabled. |
| `GET` | `/api/v1/users/notifications/ws` | Regular-user bearer token | Opens the live notification WebSocket for the authenticated user. |
| `GET` | `/api/v1/users?q={query}` | Public | Searches public profiles with search visibility enabled; queries require at least two characters. |
| `GET` | `/api/v1/users/{username}` | Public | Returns a public profile; private profiles return 404, and email appears only when the user opts in. |
| `GET`, `POST`, `PATCH`, `DELETE` | `/api/v1/users/avatar` | User session or bearer token | Reads the caller's avatar, uploads a raster image (2 MB maximum), rejects external URLs, or resets to Gravatar. |
| `GET`, `POST`, `PATCH`, `DELETE` | `/api/v1/orgs/{slug}/avatar` | Organization member; writes require owner or admin | Reads or uploads an organization avatar, rejects external URLs, or resets it to the built-in default. |
| `GET` | `/uploads/avatars/{owner_type}_{owner_id}_{size}.png` | Public owner, or authenticated owner/member for private profiles | Serves only generated PNG variants; private variants are not cached. |
| `GET`, `POST` | `/api/v1/orgs/{slug}/invites` | Organization owner or admin; session writes require CSRF | Lists pending invitations or sends a new invitation email. Owner may assign `member` or `admin`; admins may assign only `member`. Raw invite tokens are never returned. |
| `DELETE` | `/api/v1/orgs/{slug}/invites/{invite_id}` | Organization owner or admin; session requests require CSRF | Revokes a pending invitation. |
| `GET` | `/api/v1/orgs/{slug}/security/sessions` | Organization owner or admin | Paginated active member sessions with opaque session IDs, usernames, activity timestamps, IP addresses, and user agents; never exposes session tokens. |
| `DELETE` | `/api/v1/orgs/{slug}/security/sessions/{session_id}` | Organization owner or admin | Ends a member session; an organization admin cannot end an owner's session. |
| `DELETE` | `/api/v1/orgs/{slug}/members/me` | Organization member | Leaves the organization; the last owner must transfer ownership first. |
| `POST` | `/api/v1/orgs/invite/accept/{token}` | Verified signed-in user | Accepts an invitation when the account email matches; returns a generic 404 for invalid or consumed tokens. |
| `GET`, `POST` | `/orgs/invite/accept/{token}` | Signed-in user; POST requires CSRF and verified email match | GET renders a confirmation without consuming the invite; POST atomically consumes it and creates membership. |
| `GET` | `/api/v1/server/{admin_path}/email` | Administrator bearer token | Returns outbound SMTP settings with the password redacted. |
| `PATCH` | `/api/v1/server/{admin_path}/email` | Administrator bearer token with write scope | Saves SMTP and sender settings, then tests the relay handshake. Environment overrides retain precedence. |
| `POST` | `/api/v1/server/{admin_path}/email/test` | Administrator bearer token with write scope | Sends the built-in test email to `recipient`, or defaults to the administrator's notification email then primary email; returns `202` with a masked recipient, `422` when no valid recipient exists, `502` on delivery failure, and `503` when SMTP is unavailable. |
| `GET` | `/api/v1/server/{admin_path}/email/templates` | Administrator bearer token | Lists embedded email templates and whether each has a custom override. |
| `GET` | `/api/v1/server/{admin_path}/email/templates/{name}` | Administrator bearer token | Reads a named template as `subject`, `body`, and custom/default status. |
| `PUT` | `/api/v1/server/{admin_path}/email/templates/{name}` | Administrator bearer token with write scope | Saves validated `subject` and `body` fields for one named template. |
| `POST` | `/api/v1/server/{admin_path}/email/templates/{name}/reset` | Administrator bearer token with write scope | Removes the custom override and restores the embedded default. |
| `POST` | `/api/v1/server/{admin_path}/email/templates/{name}/preview` | Administrator bearer token with write scope | Renders submitted `subject` and `body` without saving them. |
| `POST` | `/api/v1/server/{admin_path}/email/templates/{name}/test` | Administrator bearer token with write scope | Sends the submitted `to` address using optional unsaved `subject` and `body`; the subject is prefixed `[TEST]`. |
| `GET`, `POST` | `/api/v1/users/domains` | Regular-user session or bearer token | Lists or adds the caller's custom domains. |
| `GET`, `DELETE` | `/api/v1/users/domains/{domain}` | Regular-user session or bearer token | Reads or removes an owned custom domain. |
| `POST` | `/api/v1/users/domains/{domain}/verify` | Regular-user session or bearer token | Checks the `_verify.{domain}` TXT ownership record. |
| `GET` | `/api/v1/users/domains/{domain}/dns` | Regular-user session or bearer token | Returns verification and routing instructions. |
| `GET`, `POST` | `/api/v1/users/domains/{domain}/ssl` | Regular-user session or bearer token | Reads SSL state or issues a certificate; DNS-01 accepts a Cloudflare API token. |
| `POST` | `/api/v1/users/domains/{domain}/ssl/renew` | Regular-user session or bearer token | Forces renewal using the saved challenge configuration. |
| `PATCH` | `/api/v1/orgs/{slug}` | Organization owner or admin | Updates organization profile settings using the canonical organization resource route. |
| `GET` | `/api/v1/orgs/{slug}/members/{member_id}` | Organization member or caller allowed to view public member listings | Reads a member summary subject to organization and profile visibility; hidden or inaccessible members return `404`. |
| `GET`, `PUT` | `/api/v1/orgs/{slug}/email` | Organization owner or admin | Reads the verified/pending organization email, or sends a verification link for a new email (`202`). |
| `GET`, `PUT` | `/api/v1/orgs/{slug}/email/preferences` | Organization owner or admin | Reads or replaces the seven organization email preferences. PUT requires all seven boolean fields, rejects unknown fields with `400`, and does not accept the locked-on security category. |
| `POST` | `/api/v1/orgs/{slug}/transfer` | Organization owner with current-password confirmation | Transfers ownership to an active member using `user_id`. |
| `GET`, `POST` | `/api/v1/orgs/{slug}/domains` | Organization member with profile management access | Lists or adds organization domains. |
| `GET`, `DELETE` | `/api/v1/orgs/{slug}/domains/{domain}` | Organization member with profile management access | Reads or removes an organization domain. |
| `POST` | `/api/v1/orgs/{slug}/domains/{domain}/verify` | Organization member with profile management access | Checks the ownership TXT record. |
| `GET` | `/api/v1/orgs/{slug}/domains/{domain}/dns` | Organization member with profile management access | Returns verification and routing instructions. |
| `GET`, `POST` | `/api/v1/orgs/{slug}/domains/{domain}/ssl` | Organization member with profile management access | Reads SSL state or issues a certificate. |
| `POST` | `/api/v1/orgs/{slug}/domains/{domain}/ssl/renew` | Organization member with profile management access | Forces renewal using saved challenge settings. |
| `GET` | `/api/v1/server/{admin_path}/domains` | Administrator session | Lists custom domains. |
| `GET`, `DELETE` | `/api/v1/server/{admin_path}/domains/{domain}` | Administrator session; mutations also require CSRF | Reads audit history or force-deletes a domain. |
| `POST` | `/api/v1/server/{admin_path}/domains/{domain}/suspend` | Administrator session + CSRF | Suspends a domain with a required reason. |
| `POST` | `/api/v1/server/{admin_path}/domains/{domain}/unsuspend` | Administrator session + CSRF | Re-enables a suspended domain. |
| `POST` | `/api/v1/server/{admin_path}/domains/{domain}/ssl/renew` | Administrator session + CSRF | Forces certificate renewal. |
| `GET`, `PATCH` | `/api/v1/server/{admin_path}/ssl` | Administrator bearer token; PATCH requires write scope | Reads writable settings and derived certificate status, or partially updates the documented SSL fields. DNS credentials are managed by the separate write-only resource. |
| `POST` | `/api/v1/server/{admin_path}/ssl/renew` | Administrator bearer token with write scope | Renews the app-managed server certificate; success returns `expires_at`, failure returns `502 RENEWAL_FAILED`, and system-managed or user-managed certificates return `409` with their source. |
| `GET`, `PATCH` | `/api/v1/server/{admin_path}/network/tor` | Administrator bearer token; PATCH requires write scope | Reads Tor status and settings or updates settings. |
| `POST` | `/api/v1/server/{admin_path}/network/tor/validate` | Administrator bearer token | Validates Tor settings without saving. |
| `POST` | `/api/v1/server/{admin_path}/network/tor/restart` | Administrator session or write-capable bearer token | Restarts the Tor provider. |
| `POST` | `/api/v1/server/{admin_path}/network/tor/regenerate` | Administrator session or write-capable bearer token | Regenerates the Tor address. |
| `GET`, `POST`, `DELETE` | `/api/v1/server/{admin_path}/network/tor/vanity` | Administrator session or bearer token; mutations require CSRF or write access | Reads, starts, or cancels vanity address generation. |
| `POST` | `/api/v1/server/{admin_path}/network/tor/vanity/apply` | Administrator session or write-capable bearer token | Applies a generated vanity address. |
| `POST` | `/api/v1/server/{admin_path}/network/tor/import` | Administrator session or write-capable bearer token | Imports Tor service keys. |
| `GET`, `PATCH` | `/api/v1/server/{admin_path}/network/i2p` | Administrator bearer token; PATCH requires write scope | Reads I2P status and settings or updates settings. |
| `POST` | `/api/v1/server/{admin_path}/network/i2p/validate` | Administrator bearer token | Validates I2P settings without saving. |
| `POST` | `/api/v1/server/{admin_path}/network/i2p/regenerate` | Administrator session or write-capable bearer token | Regenerates the I2P address. |
| `POST` | `/api/v1/server/{admin_path}/network/i2p/restart` | Administrator session or write-capable bearer token | Restarts the I2P provider. |

`GET /api/v1/` redirects to `/api/v1`. Article IDs contain angle brackets;
URL-encode the Message-ID when placing it in the path. Unknown routes return
404. `/api/swagger` is a compatibility alias for the versioned OpenAPI document.

Custom-domain creation returns a verification TXT value and routing targets.
For DNS-01 certificate issuance, submit `challenge: "dns-01"`,
`provider: "cloudflare"`, and `credentials.api_token`; the token is validated
and encrypted at rest. Wildcard domains require DNS-01. See the
[custom-domain guide](custom-domains.md) for DNS and TLS setup.

Browser reports are append-only operational telemetry and do not write to the
application database. CSP, NEL, and frontend error reports go to `security.log`;
other Reporting API types go to `server.log`. The intake strips URL query
strings, limits free text and stack traces, drops fields outside each report
type's allow-list, and returns no response body. Source IPs are daily hashes by
default. Administrators can review them at
`/server/{admin_path}/reports`; the JSON API accepts administrator sessions or
administrator bearer tokens. Report filters support dates in `YYYY-MM-DD`
format and match the source hash or report origin.

## Responses

Successful JSON responses use the `{ "ok": true, "data": ... }` envelope.
Group and article collections also include `count`.
An article metadata response uses `{ "ok": true, "data": {...},
"body_available": true }`; `body_available` indicates that an archive body
exists, but the API response does not contain the body. Health returns
`status`, `database`, and `uptime_seconds` directly. JSON API errors use
`ok: false`, a machine-readable `error` code, and a safe human-readable
`message`. The GraphQL endpoint uses the GraphQL response format.

## Internal metrics

Metrics routes are internal monitoring endpoints. Every service requires its
own `Authorization: Bearer …` token from its canonical `metrics.*.token` key in
`secrets.yml`; query string credentials are not accepted. The root `/metrics`
alias can be disabled with `metrics.root.enabled: false`.

| Service | Endpoint | Response |
| --- | --- | --- |
| Prometheus | `/server/metrics` or `/server/metrics/prometheus` | Prometheus exposition text |
| Grafana | `/server/metrics/grafana` | Importable Grafana dashboard V2 resource JSON |
| Loki | `/server/metrics/loki` | Read-only delivery status: enabled state, queue depth, last successful delivery time, and a stable failure code; no log content or sink details |

The same services are available under `/api/{api_version}/server/metrics`,
`/api/metrics`, and, when enabled, `/metrics`. Use the matching service token
for every alias.

Prometheus exports HTTP request counts, latency and body sizes; SQL query
counts, duration, errors, and SQLite busy errors; authentication outcomes and
active sessions; custom-domain cache activity; scheduler runs; host and Go
runtime resources; and public group, article, subscription, user, API-token,
and outbound-delivery totals. NNTP peer metrics include current authenticated
peer connections, inbound/outbound article counters, and queued outbound peer
deliveries. System and runtime families follow
`metrics.include_system` and `metrics.include_runtime`.

Group creation accepts JSON like:

```json
{
  "name": "comp.example",
  "description": "Example group",
  "visibility": "public",
  "posting_policy": "open",
  "non_member_policy": "hold",
  "peering_enabled": true,
  "default_delivery_mode": "realtime"
}
```

The server validates group names, description length, visibility (`public` or
`private`), posting policy (`open`, `subscribers_only`, or `moderated`),
non-member policy (`hold`, `reject`, `discard`, or `accept`; defaults to
`hold`), sender address/glob overrides, emergency moderation, and default
delivery mode (`realtime`, `digest`, `nomail`, or `announcement`).
Browser requests use the administrator's `admin_session` cookie and a CSRF
token in the `X-CSRF-Token` header. API clients may use an `adm_` bearer token;
`read` tokens cannot create, update, or delete groups. The configured operator
token also has administrator access.

Group updates accept any non-empty subset of `name`, `description`,
`visibility`, `membership_moderated`, `posting_policy`, `non_member_policy`, `emergency_moderation`,
`hold_senders`, `accept_senders`, `reject_senders`, `discard_senders`,
`peering_enabled`, and `default_delivery_mode`. Supplying a new `name` renames the group while
preserving its article and subscription relationships.
The peer-exchange setting controls inbound peer ingestion and outbound queueing.
For example:

```json
{
  "visibility": "private",
  "posting_policy": "subscribers_only",
  "peering_enabled": false
}
```

## OpenAPI and GraphQL

The OpenAPI JSON document is at `/api/v1/server/swagger`; the interactive
Swagger UI is at `/server/docs/swagger`. The browser GraphQL page is
`/server/docs/graphql` and submits queries to `/api/v1/server/graphql`. Its
native GET form works without JavaScript; JavaScript enhances it with a POST
request and an inline result view.

The read-only GraphQL schema is derived from the same OpenAPI operation IDs,
parameters, and typed `data` response schemas. It contains one field per public
read operation. Operator, owner, token-gated, personalized, state-changing,
binary, document, and transport reads are excluded. The field names are
`apiAutodiscover`, `articlesSearch`, `articlesByMessageId`, `groups`,
`groupsByGroup`, `groupsByGroupArticles`, `orgs`, `orgsBySlug`,
`orgsBySlugMembers`, `orgsBySlugRepos`, `serverAbout`, `serverAuthLdap`,
`serverDpo`, `serverHelp`, `serverHelpMcp`, `serverPrivacy`, `serverSecurity`,
`serverSecurityPolicy`, `serverSecurityThanks`, `serverTerms`, `usersByUsername`,
`usersByUsernameFollowers`, `usersByUsernameFollowing`,
`usersByUsernameRepos`, and `health`. Health is one field; its dynamic checks
and stats maps are sorted lists of named entries. All other arguments use the
OpenAPI path/query parameter types, with required arguments marked non-null.

Execution failures preserve the REST error code and HTTP status in GraphQL
`errors[].extensions.code` and `errors[].extensions.status`. The endpoint
returns GraphQL's standard `data` and `errors` envelope. For example:

```graphql
{
  groups { name description postingPolicy nonMemberPolicy articleHigh articleLow }
  groupsByGroupArticles(group: "comp.example") { messageId subject from date number }
}
```

Private group detail and article-list pages require an active user or administrator session; anonymous requests receive 404. Regular-user registration and account settings use server-rendered pages at
`/server/auth/register` and `/users/*`. Account, privacy, notification, and
appearance forms at `/users/settings`, `/users/settings/privacy`,
`/users/settings/notifications`, and `/users/settings/appearance` work without
JavaScript and require a valid user session plus CSRF token. The `/users/settings`
API returns exactly the seven account fields listed above; timezone is `null`
for Auto-detect, websites must use HTTPS, and PATCH rejects unknown fields.
Notification settings remain on their event-level page and use the
`notifications.webui` and `notifications.email` maps. Required security events
are synthesized as enabled and cannot be disabled.
The server-rendered `/users/consents` page displays append-only account consent
history and saves optional-category choices with CSRF protection. Its API
accepts `PATCH {"consents":{"preferences":true,"analytics":false}}` and
`POST /api/v1/users/consents/import` with a percent-encoded `cookie_consent`
value; both bind entries to the authenticated caller and use the current server
policy version.
The server-rendered `/users/data/export` page supports export requests, status,
download, and deletion cancellation without JavaScript. Sensitive actions require
a password and, when enrolled, a second factor. Deletion requests include a
24-hour cooling-off period; after terminal deletion, the one-time status
capability is submitted in the CSRF-protected form at
`/users/data/requests/{request_id}/status`, never in a URL.
The `/users/notifications` page lists the account's notices and supports
CSRF-protected mark-read, mark-all-read, and clear actions without JavaScript.
The notification API is owner scoped and supports unread filtering with
`?unread=true`. `GET` and `PATCH /api/v1/users/notifications/preferences`
read and update event preferences; for example,
`{"notifications":{"webui":{"profile_updated":false}}}` disables the
optional profile-update notice while leaving required security events enabled.
When JavaScript is available, `/users/notifications` also connects to
`GET /users/notifications/ws` with the signed-in user session and a same-origin
`Origin` header. The API stream is
`GET /api/v1/users/notifications/ws` with a user bearer token. Both streams
carry only the signed-in account's notices and use the notification message
protocol described in the administrator guide; the HTML forms remain the
no-JavaScript fallback.
Public profiles are server-rendered at `/users/{username}` and use the same
visibility and email opt-in rules as the public profile API.
The server-rendered settings page at
`/server/{admin_path}/email` configures outbound SMTP. When the relay handshake
succeeds, verification and password-reset links are delivered by email and
stored as single-use hashed tokens; password-reset links expire after one hour
by default, configurable through `auth.password_reset_ttl`. Without working
SMTP, email is disabled and registration skips verification. Double-opt-in
subscription requests and server-rendered management are available at
`/groups/{group}`, `/server/auth/subscriptions/confirm/{token}`, and
`/users/subscriptions`. Confirmed `realtime` subscriptions use a durable queue
with retry scheduling after send failures. `digest` subscriptions are delivered
as `multipart/digest` emails with retry scheduling. Groups default to daily
delivery and can select rolling weekly or threshold-triggered delivery on the
group administration page. A threshold digest is sent when its article-count
or human-readable size threshold is reached. `nomail` and `announcement`
preferences can be saved. `nomail` keeps the subscription active without
outgoing email; `announcement` sends only articles authored by a group moderator
or server administrator.
Email-command management, email-based moderation, and some routes from the full
administrator API inventory in `AI.md` are not
implemented yet. The admin import API uses format-specific fields: INN accepts
`inn_spool_dir`, `active_file`, `newsgroups_file`, and optional
`peer_config_file`; Mailman 2 accepts
`lists_dir`, `list`, and `skip_archives`; Mailman 3 accepts `database_dsn`,
`mbox_file`, and `list`; mbox accepts `mbox_file`, `group`, and
`create_group`. Optional `group_filter` and `skip_errors` apply where relevant.
Import source files must be regular files under `DATA_DIR/imports`; path
traversal, symlink escapes, client-selected spool roots, and unknown JSON fields
are rejected. Moderated articles are held for web review at
`/groups/{group}/queue`; moderator and server administrator forms approve or
reject them with CSRF protection. Authenticated inbound peer feeds, NEWNEWS-based passive pull,
and queued outbound peer feeds are available. Inbound `newgroup`, `rmgroup`,
and `checkgroups` control messages are held for explicit administrator review
at `/server/{admin_path}/peer-controls`; approval is audited before group
changes are applied. Peer article/byte
limits are configured with `nntp.peer_articles_per_minute` and
`nntp.peer_bytes_per_minute`.
Peer configuration is available at
`/server/{admin_path}/peers` and through the peer API above.
