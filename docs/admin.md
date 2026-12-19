# Administrator access

## First-run setup

On first run, open `/server/{server.admin_path}/setup` (default:
`/server/administration/setup`) and enter the one-time token displayed on the
interactive operator terminal. The server-rendered wizard creates the primary administrator, API
token, configuration, and security settings, then starts an administrator
session. The token digest is stored in `{config_dir}/setup_token.txt`; that
file is removed after setup succeeds. The installation secret is stored in the
primary database's `app_secrets` table and is never written to a key file.
Existing single-instance installations migrate the legacy
`{config_dir}/installation.secret` value into the database before removing the
file. Cluster startup stops if a node-local legacy key conflicts with the
shared database key, preserving encrypted data for operator recovery.

The setup wizard works without JavaScript. If startup has no interactive
terminal, root can run `usenexus --maintenance setup-token` from an interactive
terminal. This atomically replaces the pending token digest, immediately
invalidates the old token, and displays the new token once. Rotation is refused
after setup completes. Keep the token private and complete setup before
exposing the service.

For installed-server recovery, run `usenexus --maintenance setup` as root from
an interactive terminal. Select `credentials` to issue a setup token for
changing the primary administrator password and profile token together, or
select `mfa` to remove that administrator's second factors and revoke their
sessions. Each choice requires typed confirmation. MFA recovery is recorded as
`admin.mfa_disabled`; credential recovery is recorded after the web flow
successfully changes credentials. If the credential token is lost, run the
command again to rotate the pending recovery token.

## Sign-in and MFA

- Sign in at `/server/auth/login` with the primary administrator's username or
  email and password, or the configured operator token. The shared form also
  accepts regular-user credentials. The operator token still requires the
  primary administrator's configured second factor. Sign out from the
  administration page.
- The `admin_session` cookie expires after 30 days absolutely and after 24
  hours of inactivity. Requests extend inactivity expiry but never the
  absolute lifetime.
- An administrator can enroll an authenticator at `/server/auth/totp`.
  Enrollment requires a valid six-digit TOTP code and the pending setup expires
  after ten minutes.
- Enrollment displays ten one-time recovery keys. Save them outside the server;
  the server stores only their hashes.
- Once TOTP is enabled, login accepts an authenticator code or an unused
  recovery key.

## External identity providers

The server-rendered, CSRF-protected configuration pages are available at
`/server/{server.admin_path}/security/auth` and its `oidc`, `ldap`, and `saml`
provider subpages. They let an administrator configure multiple providers,
enable each provider family, test connectivity and identity mapping, and
manage SAML service-provider certificates and metadata. Provider credentials
are encrypted in local secrets storage and are omitted from reads; when
editing a provider, blank credential fields preserve the stored value.

Administrator provider management is also available to administrator bearer
tokens under
`/api/{api_version}/server/{admin_path}/security/auth/{oidc,ldap,saml}/providers`.
Read-scoped tokens can list and inspect redacted provider settings. Creating,
updating, deleting, testing, or changing certificate material requires a
write-capable token. For regular-user sign-in, these providers are offered
only when multi-user mode and the relevant provider family are enabled.
When a provider disables automatic registration, administrators can explicitly
link a pre-existing active local account through the provider identity API.
The operation identifies an account by type and local username and stores the
provider's stable external subject; it never creates or renames the local
account. Existing identity links cannot be reassigned.

## Server administrator accounts

The server-rendered page at `/server/{server.admin_path}/admins` shows only the
signed-in administrator's own username and email plus the aggregate account
count. It does not disclose other administrator identities. The invite link
opens `/server/{server.admin_path}/admins/invite`, where an administrator can
create an invite with a one-hour, six-hour, one-day, two-day, or seven-day
expiry and one to 100 uses; leaving the use limit blank defaults to one, while
zero allows unlimited uses. The link is displayed once. Invitees set a unique
username, email, and password on the server-rendered acceptance page; accepting
an invite creates an active administrator without issuing an API token.

Administrators manage their own username, account email, and notification
email at `/server/{server.admin_path}/{username}/profile`. Address changes
require the current password; account email changes also require TOTP when
enabled. When email verification is active, the prior address remains in use
until the new address is verified. Password changes use the separate
`/profile/password` form and preserve the current browser session while
revoking other administrator sessions. The `/profile/token` form creates or
regenerates the dedicated `profile` API token, preserving its scope and expiry
and showing the new secret once. The matching profile APIs use administrator
Bearer tokens; password changes return 204 and do not revoke API tokens.

The server-rendered `/server/{server.admin_path}/security/locked-accounts`
page lists active user and administrator lockouts and provides a CSRF-protected
form to unlock each account. It works without JavaScript.

## Current administration page

The configured path is `/server/{server.admin_path}` (default:
`/server/administration`). The page lists groups and HTTP, NNTP, NNTPS, SMTP
MX, and TLS-enabled SMTP submission listener addresses, links to health, scheduler tasks, rate-limit
and GeoIP controls, email settings, and the OpenAPI JSON document, and includes
a sign-out form. It also shows cached health status, process uptime, HTTP
request count, HTTP 5xx count for the previous 24 hours, and the five nearest
upcoming scheduled tasks. NNTPS and SMTP profiles show as disabled when they
are disabled in configuration or require TLS while TLS is not enabled.

Administrators can request a graceful restart from the dashboard's CSRF-
protected restart form or by posting to
`/api/v1/server/{server.admin_path}/restart` with a write-capable administrator
token. HTTP requests are drained before the process exits with a restart
status; the installed service manager starts it again.

The SSL settings API can force renewal of the app-managed certificate with
`POST /api/v1/server/{server.admin_path}/ssl/renew`. System-managed
`/etc/letsencrypt` certificates and explicitly configured local certificates
return `409` with the detected source; the app does not replace them.
An unsuccessful scheduled or administrator-requested renewal creates an
administrator notification; manual renewal returns `502 RENEWAL_FAILED` with
a sanitized error class. The SSL settings API accepts partial updates for its
documented writable fields and reports the active certificate source, expiry,
and last renewal attempt without returning certificate or DNS credential
material.

The server-rendered `/server/{server.admin_path}/url` page configures trusted-
proxy domain learning, its sample count and time window, change logging, live
reload, and the fixed public origin used for account activation links. It lists
detected domains and the inferred wildcard. Updates require an administrator
session and CSRF token and apply without a restart. The bearer-authenticated
`GET` and `PATCH /api/v1/server/{server.admin_path}/url/settings` endpoints
expose the same settings; PATCH accepts partial updates and rejects unknown,
readonly, or invalid values.

The administrator-only server information page at
`/server/{server.admin_path}/info` shows the running version, build metadata,
Go version, operating system, architecture, server mode, and database driver.

## Database settings

The server-rendered page at `/server/{server.admin_path}/database` lets an
administrator prepare a database connection change. It supports SQLite,
libSQL, PostgreSQL, MySQL/MariaDB, and SQL Server, including URLs or separate
host, port, database, username, password, token, and TLS settings. Passwords
and libSQL tokens are write-only and stored in `secrets.yml`; a blank field
keeps its saved credential, while an explicit clear action removes it.

The page can test a submitted connection without saving it. Saving writes the
configuration and records only changed key names in the audit log. It does
not migrate data or switch the running connection; the saved connection takes
effect after restart. The API provides `PUT
/api/{api_version}/server/{admin_path}/settings/database` and
`POST /api/{api_version}/server/{admin_path}/settings/database/test` with the
same credential and restart behavior.

## Encryption key rotation

The `/server/{server.admin_path}/security/encryption` page shows whether the
at-rest key is configured, its version, and the latest rotation time. The
rotation form requires the current administrator password, the exact word
`ROTATE`, and a 10–500 character reason. Rotation re-encrypts configured
`enc:v1:` values and AES-encrypted security reports, writes an audit event, and
keeps the previous key wrapped under the replacement for 30 days. A second
rotation is refused during that grace period. In Cluster Mode the operation is
refused while any node reports degraded health or the latest heartbeats do not
provide a healthy majority. The same database transaction stores the wrapped
previous key, audit intent, replacement secret ciphertext, and a
previous-key-wrapped handoff for peers. Nodes report their key version every
30 seconds and atomically update their local key and shared secrets. The
handoff is removed once every non-offline node reports the new key version;
daily security cleanup removes it after the 30-day grace period if an offline
node has not returned.

## Logs and exports

The server-rendered `/server/{server.admin_path}/logs` page lists log entries.
The log settings form at `/server/{server.admin_path}/logs/settings` accepts
the configured formats and custom access-log variables, compression, and
remote syslog settings. Valid changes apply through configuration hot reload
and create a `config.updated` audit event. `POST
/api/{api_version}/server/{admin_path}/logs/settings` is not used; the API
uses `PATCH /api/{api_version}/server/{admin_path}/logs/settings`.

Each log export is available as a download from
`/server/{server.admin_path}/logs/{type}/export` and
`GET /api/{api_version}/server/{admin_path}/logs/{type}/export`. Exports
support text, JSON Lines, and CEF for security logs already written in CEF,
plus UTC time bounds, a case-sensitive substring filter, and a maximum of
100,000 entries and 100 MiB. Exporting is audited without changing the stored
log lines. The Fail2ban page generates a filter and jail file only; the
operator installs and configures them. The server never modifies Fail2ban or
the firewall. A format-test API renders a fixed sample without writing logs
or contacting a remote sink.

The `/server/{server.admin_path}/network` page summarizes configured HTTP,
NNTP, NNTPS, SMTP MX, and TLS-enabled SMTP submission listener addresses, the current network-related
health checks, and links to the Tor, I2P, GeoIP, blocklist, and allowlist
controls. It is a read-only, server-rendered page.

The `/server/{server.admin_path}/security/settings` page configures account
lockout thresholds and durations, automatic IP blocking and escalation,
trusted IP ranges, and the global blocklist policy. It uses an administrator
session, CSRF-protected HTML form, and a redirect after a successful save.
Additional blocklist sources remain managed on the Network → Blocklists page.

The `/server/{server.admin_path}/security/blocked-ips` page lists active and
historical blocks, supports adding an address or CIDR, and provides CSRF-
protected forms to unblock one or more entries, extend a block, make it
permanent, and purge expired blocks. Block details include related audit-log
links. The bearer-token API supports the same lifecycle and CSV or JSON export.

The `/server/{server.admin_path}/footer` page edits the custom footer HTML in
the merged configuration. The editor is a standard CSRF-protected form with a
sanitized preview; submitting an empty value removes the override. The
administrator bearer-token API also exposes GET and PATCH for this setting.

The `/server/{server.admin_path}/announcements` page manages scheduled
site-wide notices. Administrators can enable or disable notices, set their
type, title, plain-text message, UTC display window, and whether visitors can
dismiss them. Forms require the administrator session and CSRF token; changes
are persisted to the file supplying the settings and take effect immediately. The public
pages render active notices without JavaScript.

## Public pages

The server-rendered `/server/{server.admin_path}/pages` editor manages the
operator additions for About and Privacy, the Terms of Service override, and
contact-form settings. Content entries support Markdown, HTML, or plain text
and can provide a default body plus language-specific bodies. Save forms use
the administrator session and CSRF token; resets for Privacy and Terms require
typing the page name. The Help editor remains at
`/server/{server.admin_path}/pages/help`.

The `/server/{server.admin_path}/maintenance` page shows the current health
state, configured server mode, component checks, and operator recovery guidance.
It is read-only and does not provide a maintenance-mode toggle. If the database
is unavailable before the application can initialize, this path serves a
minimal read-only startup status page with the retry count and restart guidance;
it exposes no database data or configuration controls.

The group manager at `/server/{server.admin_path}/groups` lists all public and
private groups and provides standard HTML forms to create, rename, update, and
delete them. Mutations use the administrator session and CSRF token; no
JavaScript is required. Group forms expose name, description, visibility,
moderated-membership setting, posting and non-member policies, peer-exchange setting, and the default
delivery mode for new subscribers (`realtime`, `digest`, `nomail`, or
`announcement`). Non-member policy supports `hold`, `reject`, `discard`, and
`accept`, defaulting to `hold`. Address/glob sender overrides are checked in
hold, accept, reject, discard order; SMTP rejection is returned during the
transaction and never generates a bounce or follow-up email. Emergency
moderation always queues posts.
The same form manages moderated posting, announcement-only posting, reply-to
overrides, per-group retention and message size limits, allowed MIME types,
subject prefixes, footers, and welcome, goodbye, and autoresponse templates.
An empty template disables that message. A zero retention value means
indefinite retention; a zero message limit uses the server default. The API
group response includes these settings, and create/update requests accept them
as group fields.
Autoresponses go only to posting addresses that are not confirmed subscribers;
`Precedence: bulk`, `list`, or `junk` and non-`no` `Auto-Submitted` headers
suppress them to avoid mail loops. The group's subject prefix applies to the
autoresponse subject.
Per-group welcome, goodbye, and autoresponse templates support `{display_name}`
(`display_name`, then username, then email), `{group_name}`, `{list_address}`
(`list+group@domain`), and `{unsubscribe_url}` (the subscription-management
page filtered to that group). Existing `{group}`, `{recipient_email}`,
`{recipient_username}`, `{app_name}`, and `{url}` variables remain supported.
Digest groups can deliver daily, weekly, or when either a configured article
count or total message-size threshold is reached. Message sizes accept
human-readable units such as `1MB`; leaving a threshold at zero disables it.
Group subject prefixes, footers, and reply-to settings also apply to digest
messages.
Realtime article and digest messages include per-group RFC 2369 headers.
Subscribe and email-command unsubscribe still require the recipient to confirm
the emailed link. When a validated public HTTPS origin and active DKIM key for
the configured From domain are available, those messages also include the
RFC 8058 one-click POST endpoint. DKIM signs both `List-Unsubscribe` and
`List-Unsubscribe-Post`. A mail client POST removes only the subscription named
by its signed token and receives an empty 204 response. Opening the URL with a
browser only shows a server-rendered confirmation form; GET never changes
membership. Tokens stop affecting membership when that subscription is removed.
Archive links use the configured or otherwise validated public origin.
Peer ingestion is accepted only from enabled inbound peers over TLS. Peer
wildmat filters and each group's peer-exchange setting control which groups
receive incoming articles and which matching articles enter the durable
outbound push queue. Failed pushes retry through the `peer_feed_retry`
scheduler task. Enabled inbound peers are also pulled with NEWNEWS and ARTICLE.
The `nntp.peer_articles_per_minute` and `nntp.peer_bytes_per_minute` settings
place a temporary hold on a peer connection when its feed exceeds either
limit. Inbound `newgroup`, `rmgroup`, and `checkgroups` messages are held at
`/server/{server.admin_path}/peer-controls` for explicit administrator
approval, rejection, or dismissal. Approved `newgroup` and `rmgroup` commands
apply the requested group lifecycle operation; `checkgroups` adds valid
missing groups without deleting local groups. Every review is recorded in the
audit log. Posts to moderated groups are held at
`/groups/{group}/queue`; moderators or server administrators can approve or
reject them through CSRF-protected forms. Approval publishes the article and
starts subscriber fanout. Administrators can promote and demote active,
verified users through the no-JavaScript forms on the Groups page or the
versioned moderator-management API. Per-origin trust is applied after sender
overrides, while emergency moderation holds every post. Groups may enable
moderated membership; requesters confirm their email before moderators review
their optional reason in this queue. Membership decisions are recorded in the
audit log and approved subscribers receive the normal joined event.

The scheduler page at `/server/{server.admin_path}/scheduler` lists registered
tasks and their last and next run state. Select a task to view its recent run
history and edit its schedule. Run, enable, disable, and schedule changes use
CSRF-protected forms. The versioned administrator scheduler API also supports
schedule and enabled-state changes. `digest_delivery` checks every 15 minutes
for due batches and retries failed SMTP sends. Groups default to daily digests
after 24 hours; administrators can select a rolling weekly window or a
threshold trigger on the group administration page. A threshold digest is sent
when its configured article-count or human-readable size threshold is reached.

Regular-user invitations and account suspension are available at
`/server/{server.admin_path}/users`; the focused invite lifecycle is also
available at `/server/{server.admin_path}/users/invites`. Invite links are
single-use and shown once to the administrator for secure delivery. Invitees
set their own password and provide the email address saved to their account;
when email verification is enabled, they must verify it before signing in.
The `POST /api/v1/groups` operation requires the administrator
session cookie and CSRF token. The administrator bearer-token API also supports listing, previewing, updating,
and resetting embedded account email templates at
`/api/v1/server/{server.admin_path}/email/templates`. The browser editor at
`/server/{server.admin_path}/email/templates/{name}` edits separate subject and
body fields, highlights template variables, offers variable insertion and
autocomplete, and renders a live sample preview as the editor changes. Unknown
variables are identified before saving; preview and Save remain ordinary
server-rendered POST actions without JavaScript. Reset requires typing the
template name. The embedded `maintenance_recovered` template is sent after
self-healing recovery or a successful operator restart, with the cause,
maintenance duration, recovery time, and resulting status. The
API accepts bearer tokens only. Outbound SMTP settings
and test-email controls are available on the browser page at
`/server/{server.admin_path}/email` and through the corresponding email API
routes. SMTP changes are saved before the relay handshake; a failed handshake
keeps the settings and disables email delivery until a later successful check.
The same server-rendered page configures inbound MX, trusted upstream IPv4/IPv6
networks, public-MX or trusted-only mode, STARTTLS and AUTH policy, message
limits, and both authenticated submission profiles. Inbound listener changes
are persisted under `smtp.mx`, `smtp.submission`, and `smtp.smtps` and require a
server restart. Trusted networks match the connection's TCP peer and only
authorize list ingestion; they do not grant relay access. SMTP listener port
environment variables override configured ports at process startup.
Sanitized browser security and network reports are available at
`/server/{server.admin_path}/reports`, with filters for report type, date range,
and source hash or origin. The equivalent JSON API accepts administrator
sessions or administrator bearer tokens. HTTP rate limits are configurable at
`/server/{server.admin_path}/security/ratelimit` and through the
`/api/v1/server/{server.admin_path}/security/ratelimit` API using an `adm_`
Bearer token. Changes apply immediately and are saved with the server
configuration.
Cache settings are managed at `/server/{server.admin_path}/settings/cache`.
The form covers the backend, connection fields, TLS files, pool behavior, key
prefix, TTL, and Redis/Valkey Cluster seeds. URL and password values are
write-only, can be explicitly cleared, and require a restart after changes.
The bearer-authenticated `GET` and `PATCH
/api/v1/server/{server.admin_path}/settings/cache` API returns only credential
status and a redacted URL; changes also require a restart.
Security disclosure reports use the separate `/server/{server.admin_path}/security/reports`
triage page. Its detail form updates status, severity, researcher comment,
disclosure date, and CVE ID. The bearer-only API supports paginated metadata
listing, audited decrypted detail reads, and matching triage updates; list
responses never contain report bodies.

The PGP keypair page is `/server/{server.admin_path}/security/keypair`.
Administrators can download the public key and submit CSRF-protected private
key export, import, rotate, and delete forms. Sensitive actions require the
current admin password, a typed confirmation, and a reason; the audit log
records the action without key material. Rotation stages and signs the new
key, re-encrypts retained reports in one database transaction, and recovers
staged files after a restart. The prior encrypted private key remains available
for 30 days for reports already in transit.

Optional analytics are configured at
`/server/{server.admin_path}/tracking`. Provider scripts are rendered only
after analytics consent, and are omitted for Tor and I2P requests. The
server-rendered page supports saving settings and testing a provider
connection; the generated same-origin script is available at
`/server/tracking.js` only when consent is present.
Organization management, user invitations, and account suspension are
available in the current server UI and API. Backup settings, encrypted password
storage, scheduled backup controls, manual backup creation, listing, download,
and deletion are available at `/server/{server.admin_path}/backup` and through
the matching administrator backup API. The offline CLI restore command is
available as `usenexus --maintenance restore [backup-file]`; it requires the
server to be stopped, an interactive terminal, authorization, and the exact
confirmation `RESTORE`. Encrypted restores require the archive password and a
separately supplied new scheduled-backup password. The authenticated browser
form and administrator API verify restores before entering maintenance, stop
scheduled writers, apply the restore, and request a supervised service restart.
The API body uses `backup_file`, optional `password`, conditional
`scheduled_backup_password`, and `confirm: "RESTORE"`. Remote database restores
preserve the configured connection, seed application tables only when empty,
and independently import archived application secrets only when none exist.
Service-management controls are not available yet. The backup page and settings API expose daily enablement and
schedule, hourly incremental enablement, retention, and import size/count/ratio
limits. API patches accept partial `backup` and `import` objects; encryption
status is derived, and the scheduled password is never returned. Backup archives
include referenced syslog TLS files and external server certificates and keys;
restore places those files under the configuration SSL directory and rewrites
external certificate and key paths in the restored configuration.

GeoIP country settings and operator-authored presets are managed at
`/server/{server.admin_path}/network/geoip` and through the matching
`/api/v1/server/{server.admin_path}/network/geoip` API. Applying a preset only
copies its country codes into the form; the operator reviews and saves the
country policy separately. GeoIP settings and presets are saved with the
server configuration.

Regular-user self-registration is available when `users.registration.mode` is
`open`; `private` disables the public registration page. When an outbound SMTP
relay is configured and passes the startup handshake, registration email is
verified through a one-time link and password resets are delivered by email.
Users can request a username reminder at `/server/auth/username/forgot`; the
server always shows a generic confirmation and sends a reminder only to the
matching verified account address.
Self-service reset links expire after one hour by default;
`auth.password_reset_ttl` configures their lifetime. From a user moderation
detail page, an administrator can send a one-hour reset link to the user's
verified address by entering an audit reason. The administrator never sees the
link or the new password. The action returns a conflict for an unverified
account and does not re-enable a suspended account.
Suspending an account revokes its active sessions. On the next sign-in attempt,
the user sees a suspension notice only after entering the correct password.
Without a working relay, email features are disabled and registration skips
email verification.
NNTP `AUTHINFO` over STARTTLS or NNTPS accepts verified, active regular-user
credentials.

## Notifications

Server-wide alert policy is managed at `/server/{admin_path}/notifications`.
The server-rendered page controls toast position and timing, notification
retention, email event defaults, database and disk alerts, and SSL expiry
alerts. Saving it requires an admin session and CSRF token. The matching
Bearer API is `GET` and `PATCH /api/v1/server/{admin_path}/notifications`;
SMTP credentials are neither returned nor changed by this policy API.
The built-in `database_check` task probes both database handles every minute
and follows the configured failure count and repeat interval. `disk_check`
runs every five minutes, checks the data, log, and backup volumes once each,
and clears its alert state after usage falls at least five percentage points
below the threshold.

Each administrator has a personal notification center at
`/server/{admin_path}/{admin_username}/notifications`. It lists the newest
notifications, supports an unread-only view, and provides server-rendered
actions to mark one or all notifications read. Clearing the center requires a
server-rendered confirmation dialog; security events remain in the audit log.

Personal delivery preferences are managed at
`/server/{admin_path}/{admin_username}/notifications/preferences`. The API
counterpart is documented in the [API reference](api.md).
Other administrators receive an in-app notice when an administrator signs in;
the signing-in account does not receive its own notice. Successful automatic
server certificate renewal also creates an in-app notification.
Using an administrator or user recovery key creates a security notice. When
three or fewer keys remain, each use also reports the remaining count and links
to the regeneration page; regenerating a set resets the warning sequence.
Regular-user sign-ins from an IP address or device not seen in an active session
create a required security alert. When email is configured, the alert uses the
`login_alert` template and the verified notification address or verified
account address.

When JavaScript is available, the page also opens
`GET /server/{admin_path}/{admin_username}/notifications/ws`. The handshake
uses the administrator session and requires a same-origin `Origin` header; it
does not use a CSRF token. Each stream is scoped to that administrator. The
Bearer-authenticated API counterpart is
`GET /api/v1/server/{admin_path}/{admin_username}/notifications/ws`.

The server sends an initial unread count, new notification frames, updated
unread counts, and a ping every 25 seconds. The browser replies with `pong`,
`read`, or `read_all` messages. Unknown or malformed messages close the stream
with code `1008`. The server allows five simultaneous connections per
administrator, limits frames to 64 KiB, and closes an unresponsive connection
after 60 seconds. The page reconnects with exponential backoff and polls the
history endpoint while disconnected. Its regular forms remain available when
JavaScript is disabled.

## Compliance and breach management

The server-rendered dashboard lives at `/server/{admin_path}/compliance`.
Standard toggles, report generation, breach creation, lifecycle actions, and
containment updates use CSRF-protected forms and work without JavaScript.
Breach records are listed at `/server/{admin_path}/compliance/breaches`; each
detail page includes an aggregate affected count and timeline, and the
investigation page is
`/server/{admin_path}/compliance/breaches/{breach_id}/investigate`.
Administrator views never show affected user identities.

The corresponding API is under
`/api/v1/server/{admin_path}/compliance/breaches`. Its only lifecycle is
`detected` → `investigating` → `contained` → `notifying` → `remediated` →
`resolved`; status updates may move forward but never backward. See the
[API reference](api.md) for request fields and responses.

## Custom-domain administration

Review custom domains, status, SSL errors, and audit history at
`/server/{admin_path}/domains`. An administrator can suspend a domain for abuse,
terms, billing, security, or an administrative request; unsuspend it; force
delete it after typing the exact domain name while retaining the audit record;
and force certificate renewal.
These actions are also available through the administrator domain API and
require the active administrator session plus CSRF protection for mutations.
See the [custom-domain guide](custom-domains.md) for user and organization setup.

## Branding and SEO

Manage the site title, page content, social metadata, and search-engine
verification codes at `/server/{admin_path}/branding`; `/server/{admin_path}/seo`
opens the SEO settings directly. Both routes render server-side and accept
CSRF-protected form submissions. Provider codes and custom `name` or `property`
tags are validated before saving, and only non-empty valid verification tags
are rendered in page heads.
